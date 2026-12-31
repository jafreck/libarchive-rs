//! Generic streaming [`ArchiveReader`] state machine, [`ReadFormat`] /
//! [`ReadFormatFactory`] traits, [`ReadContext`], format bidding, option
//! dispatch, and passphrase queue/callback management.
//!
//! Mirrors `libarchive/archive_read.c`, `libarchive/archive_read_private.h`,
//! `libarchive/archive_read_add_passphrase.c`, and
//! `libarchive/archive_read_set_options.c` in 100% safe Rust.

use std::any::TypeId;
use std::borrow::Cow;
use std::collections::VecDeque;
use std::fmt;
use std::io::{self, Read};

use crate::core::codes::{EncryptionStatus, FilterCode, FormatCode, ReadFormatCaps};
use crate::core::error::{
    err_combine, ArchiveError, ArchiveResult, ArchiveStatus, ARCHIVE_ERRNO_FILE_FORMAT,
    ARCHIVE_ERRNO_MISC, ARCHIVE_ERRNO_PROGRAMMER,
};
use crate::core::options::{
    set_either_option, set_option as core_set_option, set_options as core_set_options,
    HasArchiveBase, OptionOutcome,
};
use crate::core::state::{ArchiveBase, ArchiveMagic, ArchiveMetadata, ArchiveState};
use crate::disk::write_disk::ArchiveWriteDisk;
use crate::entry::entry::ArchiveEntry;
use crate::filters::chain::{FilterChain, FilterChainBuilder};
use crate::filters::traits::{
    FilterHeaderMetadata, FilterLimits, ReadFilterBidder, ReadSource, ReadStream, SeekWhence,
};
use rustix::io::Errno;

// ---------------------------------------------------------------------------
// FilterStream: single-lifetime streaming + filter-metadata abstraction
// ---------------------------------------------------------------------------

/// Extended streaming read interface combining [`ReadStream`] I/O with
/// filter-pipeline inspection metadata.
///
/// Implemented for [`FilterChain`] so [`ReadContext`] can operate with a
/// single lifetime parameter.
pub trait FilterStream: ReadStream + Send {
    /// Total number of filter layers (including the bottom `none` source).
    fn filter_count(&self) -> usize;

    /// Filter code at libarchive index `index` (`0` = innermost/top, `-1` = outermost/raw).
    fn filter_code(&self, index: i32) -> Option<FilterCode>;

    /// Filter name at libarchive index `index` (`0` = innermost/top, `-1` = outermost/raw).
    fn filter_name(&self, index: i32) -> Option<&str>;

    /// Logical bytes read from filter layer `index`.
    fn filter_bytes(&self, index: i32) -> Option<u64>;

    /// Active filter codes in top-to-bottom order, omitting [`FilterCode::None`].
    fn active_filter_codes(&self) -> Vec<FilterCode>;

    /// Active filter names in top-to-bottom order, omitting `"none"`.
    fn active_filter_names(&self) -> Vec<&str>;

    /// Total raw bytes read from the bottom source.
    fn raw_bytes_read(&self) -> u64;

    /// Optional header metadata discovered by the topmost filter (e.g., gzip `FNAME`/`MTIME`).
    fn header_metadata(&self) -> Option<FilterHeaderMetadata>;

    /// Advance by up to `max_len` bytes without copying into a caller buffer;
    /// retrieve the bytes via [`Self::last_slice`].
    fn take_slice(&mut self, max_len: usize) -> ArchiveResult<usize>;

    /// Borrow the bytes taken by the most recent [`Self::take_slice`] call.
    fn last_slice(&self) -> &[u8];
}

impl FilterStream for FilterChain<'_> {
    #[inline]
    fn filter_count(&self) -> usize {
        FilterChain::filter_count(self)
    }

    #[inline]
    fn filter_code(&self, index: i32) -> Option<FilterCode> {
        FilterChain::filter_code(self, index)
    }

    #[inline]
    fn filter_name(&self, index: i32) -> Option<&str> {
        FilterChain::filter_name(self, index)
    }

    #[inline]
    fn filter_bytes(&self, index: i32) -> Option<u64> {
        FilterChain::filter_bytes(self, index)
    }

    #[inline]
    fn active_filter_codes(&self) -> Vec<FilterCode> {
        FilterChain::active_filter_codes(self)
    }

    #[inline]
    fn active_filter_names(&self) -> Vec<&str> {
        FilterChain::active_filter_names(self)
    }

    #[inline]
    fn raw_bytes_read(&self) -> u64 {
        FilterChain::raw_bytes_read(self)
    }

    #[inline]
    fn header_metadata(&self) -> Option<FilterHeaderMetadata> {
        FilterChain::header_metadata(self)
    }

    #[inline]
    fn take_slice(&mut self, max_len: usize) -> ArchiveResult<usize> {
        FilterChain::take_slice(self, max_len)
    }

    #[inline]
    fn last_slice(&self) -> &[u8] {
        FilterChain::last_slice(self)
    }
}

// ---------------------------------------------------------------------------
// Passphrase queue & callback (`archive_read_add_passphrase.c`)
// ---------------------------------------------------------------------------

/// Passphrase wrapper that zeroes its underlying byte buffer on drop.
#[derive(Clone)]
struct SecretPassphrase {
    bytes: Vec<u8>,
}

impl SecretPassphrase {
    fn new(passphrase: &str) -> Self {
        Self {
            bytes: passphrase.as_bytes().to_vec(),
        }
    }

    fn as_str(&self) -> &str {
        // Safety invariant: always constructed from valid `&str`.
        std::str::from_utf8(&self.bytes).unwrap_or("")
    }
}

impl Drop for SecretPassphrase {
    fn drop(&mut self) {
        self.bytes.fill(0);
        std::hint::black_box(&self.bytes);
    }
}

impl fmt::Debug for SecretPassphrase {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretPassphrase([REDACTED])")
    }
}

/// Passphrase callback type matching `archive_passphrase_callback`.
pub type PassphraseCallback<'a> = Box<dyn FnMut() -> Option<String> + Send + 'a>;

/// Internal trait allowing [`ReadContext`] to access passphrases without
/// introducing a second lifetime parameter.
pub trait PassphraseProvider: Send {
    /// Reset candidate cursor at the start of decrypting a new entry
    /// (`__archive_read_reset_passphrase`).
    fn reset_passphrase(&mut self);

    /// Yield the next passphrase candidate from the ring or callback
    /// (`__archive_read_next_passphrase`).
    fn next_passphrase(&mut self) -> Option<&str>;
}

/// Passphrase candidate ring and optional interactive callback matching
/// `libarchive/archive_read_add_passphrase.c`.
///
/// The most recently successful passphrase remains at the front of the queue so
/// subsequent entries try it first. All stored passphrases are zeroed on drop.
pub struct PassphraseStore<'a> {
    list: VecDeque<SecretPassphrase>,
    candidate: i64,
    callback: Option<PassphraseCallback<'a>>,
}

impl Default for PassphraseStore<'_> {
    fn default() -> Self {
        Self::new()
    }
}

impl<'a> PassphraseStore<'a> {
    /// Create an empty passphrase store.
    pub fn new() -> Self {
        Self {
            list: VecDeque::new(),
            candidate: -1,
            callback: None,
        }
    }

    /// Append a non-empty passphrase to the tail of the candidate queue.
    pub fn add(&mut self, passphrase: &str) -> ArchiveResult<()> {
        if passphrase.is_empty() {
            return Err(ArchiveError::failed(
                ARCHIVE_ERRNO_MISC,
                "Empty passphrase is unacceptable",
            ));
        }
        self.list.push_back(SecretPassphrase::new(passphrase));
        Ok(())
    }

    /// Install a callback invoked when all queued passphrases have been tried.
    pub fn set_callback<F>(&mut self, callback: F)
    where
        F: FnMut() -> Option<String> + Send + 'a,
    {
        self.callback = Some(Box::new(callback));
    }

    /// Number of passphrases currently stored.
    #[inline]
    pub fn len(&self) -> usize {
        self.list.len()
    }

    /// Returns `true` if no passphrases are stored.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.list.is_empty()
    }
}

impl PassphraseProvider for PassphraseStore<'_> {
    fn reset_passphrase(&mut self) {
        self.candidate = -1;
    }

    fn next_passphrase(&mut self) -> Option<&str> {
        let mut have_candidate = false;

        if self.candidate < 0 {
            self.candidate = self.list.len() as i64;
            have_candidate = !self.list.is_empty();
        } else if self.candidate > 1 {
            self.candidate -= 1;
            if let Some(front) = self.list.pop_front() {
                self.list.push_back(front);
            }
            have_candidate = !self.list.is_empty();
        } else if self.candidate == 1 {
            // All queued candidates were tried without success.
            self.candidate = 0;
            if self.list.len() > 1 {
                if let Some(front) = self.list.pop_front() {
                    self.list.push_back(front);
                }
            }
        }

        if have_candidate {
            return self.list.front().map(SecretPassphrase::as_str);
        }

        if let Some(cb) = self.callback.as_mut() {
            if let Some(pass) = cb() {
                self.list.push_front(SecretPassphrase::new(&pass));
                self.candidate = 1;
                return self.list.front().map(SecretPassphrase::as_str);
            }
        }

        None
    }
}

// ---------------------------------------------------------------------------
// ReadDataStatus & DataBlock
// ---------------------------------------------------------------------------

/// Outcome returned by [`ReadFormat::read_data`] for a single entry data block.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReadDataStatus {
    /// A block of `len` bytes was written into the caller-supplied buffer at
    /// logical entry offset `offset` (`ARCHIVE_OK`).
    ///
    /// `len` may be `0` when reporting a sparse hole up to `offset`.
    Data { offset: i64, len: usize },
    /// A zero-copy block of `len` bytes was taken directly from the active
    /// [`ReadContext`] stream via [`ReadContext::take_slice`] at logical entry
    /// offset `offset` (`ARCHIVE_OK`).
    StreamSlice { offset: i64, len: usize },
    /// A block of `len` bytes was written at `offset` with a non-fatal warning
    /// recorded in [`ReadContext`] (`ARCHIVE_WARN`).
    Warn { offset: i64, len: usize },
    /// End of payload for the current entry (`ARCHIVE_EOF`).
    ///
    /// If `offset` exceeds the end of previously returned data, callers such as
    /// [`ArchiveReader::read_data`] and [`ArchiveReader::read_data_into_fd`]
    /// treat the gap as a trailing sparse hole of zeros up to `offset`.
    Eof { offset: i64 },
}

/// Borrowed data block returned by [`ArchiveReader::read_data_block_raw`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DataBlock<'a> {
    /// Entry payload bytes at logical byte `offset` with status `Ok` or `Warn`.
    Data {
        data: &'a [u8],
        offset: i64,
        status: ArchiveStatus,
    },
    /// End of data for the current entry, carrying the final logical `offset`.
    Eof { offset: i64 },
}

// ---------------------------------------------------------------------------
// ReadContext: passed to ReadFormat methods
// ---------------------------------------------------------------------------

/// Streaming context passed into [`ReadFormat`] callbacks during bidding,
/// header parsing, and payload reading.
pub struct ReadContext<'a> {
    base: &'a mut ArchiveBase,
    stream: &'a mut dyn FilterStream,
    passphrases: &'a mut dyn PassphraseProvider,
    header_position: i64,
    entry_bytes_declared: Option<i64>,
}

impl<'a> ReadContext<'a> {
    /// Construct a new [`ReadContext`]. Primarily used internally by
    /// [`ArchiveReader`] and in format-crate unit tests.
    pub fn new(
        base: &'a mut ArchiveBase,
        stream: &'a mut dyn FilterStream,
        passphrases: &'a mut dyn PassphraseProvider,
        header_position: i64,
        entry_bytes_declared: Option<i64>,
    ) -> Self {
        Self {
            base,
            stream,
            passphrases,
            header_position,
            entry_bytes_declared,
        }
    }

    // -- Format & error metadata --

    /// Set the active format code and display name (e.g., `FormatCode::TAR_USTAR`,
    /// `"POSIX ustar format"`).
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

    /// Current active format name.
    #[inline]
    pub fn format_name(&self) -> Option<&str> {
        self.base.format_name()
    }

    /// Record an errno and diagnostic message on the archive handle
    /// (`archive_set_error`).
    pub fn set_error(&mut self, errno: i32, message: impl Into<String>) {
        self.base.set_error(errno, message);
    }

    /// Clear the stored error state (`archive_clear_error`).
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

    // -- Reader state queries --

    /// Uncompressed stream byte offset where the current header began.
    #[inline]
    pub const fn header_position(&self) -> i64 {
        self.header_position
    }

    /// Number of entries read so far.
    #[inline]
    pub fn file_count(&self) -> i32 {
        self.base.file_count()
    }

    /// Whether the current data read originated from POSIX-style
    /// [`ArchiveReader::read_data`].
    #[inline]
    pub fn is_posix_read(&self) -> bool {
        self.base.read_data_is_posix_read()
    }

    /// Byte count requested by the caller in [`ArchiveReader::read_data`].
    #[inline]
    pub fn read_data_requested(&self) -> usize {
        self.base.read_data_requested()
    }

    /// Declared size of the current entry, if known.
    #[inline]
    pub const fn entry_bytes_declared(&self) -> Option<i64> {
        self.entry_bytes_declared
    }

    // -- Filter pipeline queries --

    /// Number of filter layers in the active pipeline (including `"none"`).
    #[inline]
    pub fn filter_count(&self) -> usize {
        self.stream.filter_count()
    }

    /// Filter code at libarchive index `index` (`0` = innermost, `-1` = outermost).
    #[inline]
    pub fn filter_code(&self, index: i32) -> Option<FilterCode> {
        self.stream.filter_code(index)
    }

    /// Filter name at libarchive index `index`.
    #[inline]
    pub fn filter_name(&self, index: i32) -> Option<&str> {
        self.stream.filter_name(index)
    }

    /// Bytes processed by filter layer `index`.
    #[inline]
    pub fn filter_bytes(&self, index: i32) -> Option<u64> {
        self.stream.filter_bytes(index)
    }

    /// Optional header metadata discovered by the topmost filter layer
    /// (e.g., gzip `FNAME`/`MTIME` or RPM metadata).
    #[inline]
    pub fn filter_header_metadata(&self) -> Option<FilterHeaderMetadata> {
        self.stream.header_metadata()
    }

    /// Apply any header metadata supplied by the topmost filter layer onto
    /// `entry` (mirrors `__archive_read_header()` in `archive_read.c`).
    pub fn apply_filter_header(&self, entry: &mut ArchiveEntry) {
        if let Some(meta) = self.stream.header_metadata() {
            if let Some(pathname) = meta.pathname.as_deref() {
                entry.set_pathname_bytes(pathname);
            }
            if let Some(mtime) = meta.mtime {
                entry.set_mtime(mtime, meta.mtime_nsec);
            }
            if let Some(mode) = meta.mode {
                entry.set_mode(mode);
            }
            if let Some(filetype) = meta.filetype {
                entry.set_filetype(filetype);
            }
        }
    }

    // -- Passphrase access --

    /// Reset passphrase iteration for a new encrypted entry
    /// (`__archive_read_reset_passphrase`).
    #[inline]
    pub fn reset_passphrase(&mut self) {
        self.passphrases.reset_passphrase();
    }

    /// Retrieve the next candidate passphrase (`__archive_read_next_passphrase`).
    #[inline]
    pub fn next_passphrase(&mut self) -> Option<&str> {
        self.passphrases.next_passphrase()
    }

    // -- Convenience stream helpers --

    /// Advance the stream by up to `max_len` bytes without copying into a
    /// caller buffer; borrow the taken bytes via [`Self::last_slice`] or return
    /// [`ReadDataStatus::StreamSlice`].
    #[inline]
    pub fn take_slice(&mut self, max_len: usize) -> ArchiveResult<usize> {
        self.stream.take_slice(max_len)
    }

    /// Borrow the byte slice produced by the most recent [`Self::take_slice`] call.
    #[inline]
    pub fn last_slice(&self) -> &[u8] {
        self.stream.last_slice()
    }

    /// Read exactly `dst.len()` bytes from the stream, returning a fatal
    /// truncated-input error if EOF is reached prematurely.
    pub fn read_exact(&mut self, mut dst: &mut [u8]) -> ArchiveResult<()> {
        let total = dst.len();
        let mut read_so_far = 0usize;
        while !dst.is_empty() {
            let n = self.stream.read_into(dst)?;
            if n == 0 {
                return Err(ArchiveError::fatal(
                    ARCHIVE_ERRNO_MISC,
                    format!(
                        "Truncated input file (needed {total} bytes, only {read_so_far} available)"
                    ),
                ));
            }
            read_so_far += n;
            dst = &mut dst[n..];
        }
        Ok(())
    }
}

impl ReadStream for ReadContext<'_> {
    #[inline]
    fn peek(&mut self, min: usize) -> ArchiveResult<&[u8]> {
        self.stream.peek(min)
    }

    #[inline]
    fn consume(&mut self, amount: u64) -> ArchiveResult<u64> {
        self.stream.consume(amount)
    }

    #[inline]
    fn skip(&mut self, amount: u64) -> ArchiveResult<u64> {
        self.stream.skip(amount)
    }

    #[inline]
    fn read_into(&mut self, dst: &mut [u8]) -> ArchiveResult<usize> {
        self.stream.read_into(dst)
    }

    #[inline]
    fn can_skip(&self) -> bool {
        self.stream.can_skip()
    }

    #[inline]
    fn can_seek(&self) -> bool {
        self.stream.can_seek()
    }

    #[inline]
    fn seek(&mut self, offset: i64, whence: SeekWhence) -> ArchiveResult<u64> {
        self.stream.seek(offset, whence)
    }

    #[inline]
    fn position(&self) -> u64 {
        self.stream.position()
    }

    #[inline]
    fn is_eof(&self) -> bool {
        self.stream.is_eof()
    }
}

impl Read for ReadContext<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.stream.read_into(buf).map_err(io::Error::from)
    }
}

// ---------------------------------------------------------------------------
// ReadFormat & ReadFormatFactory traits (trait inversion for format crates)
// ---------------------------------------------------------------------------

/// Format-specific streaming archive reader trait implemented by independent
/// format crates (`tar`, `cpio`, `ar`, `zip`, `7zip`, `iso9660`, `mtree`,
/// `xar`, `warc`, `rar`, `rar5`, `cab`, `lha`, `raw`, `empty`).
pub trait ReadFormat: Send + 'static {
    /// Canonical format module name used for option dispatch (e.g., `"tar"`,
    /// `"zip"`, `"iso9660"`).
    ///
    /// Multiple distinct format handlers may share the same option module name
    /// (for example, streamable and seekable ZIP readers both use `"zip"`).
    fn name(&self) -> &str;

    /// Handler-specific registration identifier paired with
    /// [`Self::handler_type_id`] to deduplicate
    /// [`ArchiveReader::register_format`] calls.
    ///
    /// Defaults to [`Self::name`]. Distinct concrete `ReadFormat` types
    /// automatically have distinct handler identities even when they share a
    /// [`Self::name`]. A single parameterized type registering multiple
    /// distinct handlers under one option module name should override this
    /// method to return a distinct identifier per variant.
    fn registration_id(&self) -> &str {
        self.name()
    }

    /// Concrete Rust [`TypeId`] of this format handler, paired with
    /// [`Self::registration_id`] to establish handler identity during format
    /// registration.
    fn handler_type_id(&self) -> TypeId {
        TypeId::of::<Self>()
    }

    /// Inspect the stream via `ctx.peek()` / `ctx.seek()` and return a bid
    /// score (`0` = not recognized, `> 0` = recognized confidence, `< 0` =
    /// explicit mismatch).
    ///
    /// If the bidder moves the stream position away from `0`, [`ArchiveReader`]
    /// automatically seeks back to `0` afterwards (matching `bid_format()` in
    /// `archive_read.c`).
    fn bid(&mut self, ctx: &mut ReadContext<'_>, best_bid: i32) -> ArchiveResult<i32>;

    /// Whether this format accepts format-specific options.
    ///
    /// Formats that return `false` are skipped during option dispatch just like
    /// `format->options == NULL` in `archive_read_set_options.c`.
    fn supports_options(&self) -> bool {
        true
    }

    /// Apply a format-specific option `(key, value)`.
    ///
    /// Return `Ok(OptionOutcome::UnknownOption)` for unrecognized keys, or
    /// `Err(ArchiveError::failed(...))` / `Ok(OptionOutcome::Failed)` for
    /// invalid values.
    fn set_option(&mut self, _key: &str, _value: Option<&str>) -> ArchiveResult<OptionOutcome> {
        Ok(OptionOutcome::UnknownOption)
    }

    /// Parse the next entry header from `ctx` into `entry`.
    ///
    /// Return:
    /// - `Ok(ArchiveStatus::Ok)` or `Ok(ArchiveStatus::Warn)` on success.
    /// - `Ok(ArchiveStatus::Eof)` at end of archive.
    /// - `Ok(ArchiveStatus::Retry)` to invite an immediate retry.
    /// - `Err(err)` with `ArchiveStatus::Failed` for a recoverable malformed
    ///   header (transitions reader to `DATA_RECOVERY`), or `Fatal` for an
    ///   unrecoverable stream error.
    fn read_header(
        &mut self,
        ctx: &mut ReadContext<'_>,
        entry: &mut ArchiveEntry,
    ) -> ArchiveResult<ArchiveStatus>;

    /// Read the next block of payload data for the current entry into `buf`.
    ///
    /// Formats may either resize/overwrite `buf` and fill `buf[..len]` or clear
    /// and append bytes into `buf`, returning the logical `offset` and valid
    /// byte count `len` in [`ReadDataStatus`].
    fn read_data(
        &mut self,
        ctx: &mut ReadContext<'_>,
        buf: &mut Vec<u8>,
    ) -> ArchiveResult<ReadDataStatus>;

    /// Skip all remaining payload data for the current entry.
    ///
    /// Default implementation drains via [`Self::read_data`]. Formats with
    /// known entry lengths should override this to advance `ctx` directly.
    fn read_data_skip(&mut self, ctx: &mut ReadContext<'_>) -> ArchiveResult<ArchiveStatus> {
        let mut scratch = Vec::new();
        loop {
            match self.read_data(ctx, &mut scratch)? {
                ReadDataStatus::Data { .. } | ReadDataStatus::StreamSlice { .. } => continue,
                ReadDataStatus::Warn { .. } => return Ok(ArchiveStatus::Warn),
                ReadDataStatus::Eof { .. } => return Ok(ArchiveStatus::Ok),
            }
        }
    }

    /// Seek within the current entry's payload (`archive_seek_data`).
    fn seek_data(
        &mut self,
        _ctx: &mut ReadContext<'_>,
        _offset: i64,
        _whence: SeekWhence,
    ) -> ArchiveResult<i64> {
        Err(ArchiveError::failed(
            ARCHIVE_ERRNO_MISC,
            "Cannot seek data with this format",
        ))
    }

    /// Capability flags supported by this format reader
    /// (`ARCHIVE_READ_FORMAT_CAPS_*`).
    fn capabilities(&self) -> ReadFormatCaps {
        ReadFormatCaps::NONE
    }

    /// Report whether encrypted entries have been observed
    /// (`archive_read_has_encrypted_entries`).
    fn has_encrypted_entries(&self) -> EncryptionStatus {
        EncryptionStatus::DontKnow
    }

    /// Release format-specific resources on close/free.
    fn cleanup(&mut self) -> ArchiveResult<()> {
        Ok(())
    }
}

/// Stateless factory for instantiating a [`ReadFormat`] implementation.
///
/// Enables format registries and `support_format_all` / `support_format_by_code`
/// in higher-level facade crates without tight coupling.
pub trait ReadFormatFactory: Send + Sync {
    /// Canonical format module name (e.g., `"tar"`, `"zip"`).
    fn name(&self) -> &'static str;

    /// Base format family code (e.g., `FormatCode::TAR`, `FormatCode::ZIP`).
    fn format_code(&self) -> FormatCode;

    /// Construct a fresh [`ReadFormat`] instance.
    fn create(&self) -> Box<dyn ReadFormat>;

    /// Unique handler identity `(TypeId, registration_id)` matching the
    /// [`ReadFormat`] returned by [`Self::create`]. Used to deduplicate lazy
    /// registrations without allocating a format instance.
    fn handler_key(&self) -> Option<(TypeId, &'static str)> {
        None
    }

    /// Optional stateless bidding probe executed before allocating via
    /// [`Self::create`].
    ///
    /// Returning `Ok(Some(score))` avoids instantiating the format unless it
    /// wins bidding. Returning `Ok(None)` falls back to `self.create()` +
    /// `ReadFormat::bid()`.
    fn stateless_bid(
        &self,
        _ctx: &mut ReadContext<'_>,
        _best_bid: i32,
    ) -> ArchiveResult<Option<i32>> {
        Ok(None)
    }
}

pub(crate) enum FormatSlot {
    Lazy(&'static dyn ReadFormatFactory),
    Instantiated(Box<dyn ReadFormat>),
}

impl FormatSlot {
    #[inline]
    fn name(&self) -> &str {
        match self {
            Self::Lazy(factory) => factory.name(),
            Self::Instantiated(fmt) => fmt.name(),
        }
    }

    #[inline]
    fn handler_key(&self) -> Option<(TypeId, &str)> {
        match self {
            Self::Lazy(factory) => factory.handler_key(),
            Self::Instantiated(fmt) => Some((fmt.handler_type_id(), fmt.registration_id())),
        }
    }

    #[inline]
    fn materialize(&mut self) -> &mut dyn ReadFormat {
        if let Self::Lazy(factory) = *self {
            *self = Self::Instantiated(factory.create());
        }
        match self {
            Self::Instantiated(fmt) => fmt.as_mut(),
            Self::Lazy(_) => unreachable!(),
        }
    }

    #[inline]
    fn as_instantiated(&self) -> Option<&dyn ReadFormat> {
        match self {
            Self::Instantiated(fmt) => Some(fmt.as_ref()),
            Self::Lazy(_) => None,
        }
    }

    #[inline]
    fn as_instantiated_mut(&mut self) -> Option<&mut dyn ReadFormat> {
        match self {
            Self::Instantiated(fmt) => Some(fmt.as_mut()),
            Self::Lazy(_) => None,
        }
    }
}

// ---------------------------------------------------------------------------
// Progress callback type for extract / extract2
// ---------------------------------------------------------------------------

pub(crate) type ProgressCallback<'a> = Box<dyn FnMut() + Send + 'a>;

// ---------------------------------------------------------------------------
// ArchiveReader state machine
// ---------------------------------------------------------------------------

/// Generic streaming archive reader state machine matching `struct archive_read`
/// in `libarchive/archive_read.c`.
///
/// Supports multi-layer filter auto-bidding or explicit filter chains,
/// independent pluggable [`ReadFormat`] modules, O(1)-memory streaming reads,
/// sparse-aware data extraction, passphrase rings/callbacks, and option
/// dispatch.
pub struct ArchiveReader<'a> {
    pub(crate) base: ArchiveBase,
    pub(crate) entry: ArchiveEntry,
    pub(crate) filter_builder: Option<FilterChainBuilder>,
    pub(crate) filter_chain: Option<FilterChain<'a>>,
    pub(crate) preset_factories: Option<&'static [&'static dyn ReadFormatFactory]>,
    pub(crate) formats: Vec<FormatSlot>,
    pub(crate) forced_format: Option<Box<dyn ReadFormat>>,
    pub(crate) active_format: Option<ActiveFormat>,
    pub(crate) header_position: i64,
    pub(crate) entry_bytes_declared: Option<i64>,
    pub(crate) passphrases: PassphraseStore<'a>,
    pub(crate) skip_file: Option<(u64, i64)>,
    pub(crate) extract_disk: Option<ArchiveWriteDisk>,
    pub(crate) extract_progress: Option<ProgressCallback<'a>>,

    // Reusable O(1)-memory block buffer and `read_data()` cursor state.
    pub(crate) data_buf: Vec<u8>,
    pub(crate) data_block_from_stream: bool,
    pub(crate) data_block_pos: usize,
    pub(crate) data_block_len: usize,
    pub(crate) last_data_end_offset: i64,
    pub(crate) pending_eof_emitted: bool,
    pub(crate) format_cleaned: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ActiveFormat {
    Forced,
    Registered(usize),
}

impl Default for ArchiveReader<'_> {
    fn default() -> Self {
        Self::new()
    }
}

impl<'a> ArchiveReader<'a> {
    /// Allocate and initialize a new [`ArchiveReader`] in [`ArchiveState::NEW`]
    /// (`archive_read_new`).
    pub fn new() -> Self {
        Self::with_limits(FilterLimits::default())
    }

    /// Construct a new [`ArchiveReader`] with explicit [`FilterLimits`].
    pub fn with_limits(limits: FilterLimits) -> Self {
        Self {
            base: ArchiveBase::new(ArchiveMagic::Read),
            entry: ArchiveEntry::new(),
            filter_builder: Some(FilterChainBuilder::new().with_limits(limits)),
            filter_chain: None,
            preset_factories: None,
            formats: Vec::new(),
            forced_format: None,
            active_format: None,
            header_position: 0,
            entry_bytes_declared: None,
            passphrases: PassphraseStore::new(),
            skip_file: None,
            extract_disk: None,
            extract_progress: None,
            data_buf: Vec::new(),
            data_block_from_stream: false,
            data_block_pos: 0,
            data_block_len: 0,
            last_data_end_offset: 0,
            pending_eof_emitted: false,
            format_cleaned: false,
        }
    }

    /// Update [`FilterLimits`] before opening the stream.
    pub fn set_filter_limits(&mut self, limits: FilterLimits) -> ArchiveResult<()> {
        self.base.check_magic(
            ArchiveMagic::Read,
            ArchiveState::NEW,
            "archive_read_set_filter_limits",
        )?;
        if let Some(builder) = self.filter_builder.take() {
            self.filter_builder = Some(builder.with_limits(limits));
        }
        Ok(())
    }

    /// Return the current lifecycle [`ArchiveState`].
    #[inline]
    pub const fn state(&self) -> ArchiveState {
        self.base.state()
    }

    /// Borrow the underlying [`ArchiveBase`].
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

    /// Set the stored errno and message (`archive_set_error`).
    #[inline]
    pub fn set_error(&mut self, errno: i32, message: impl Into<String>) {
        self.base.set_error(errno, message);
    }

    /// Detected format code (`archive_format`).
    #[inline]
    pub const fn format(&self) -> FormatCode {
        self.base.format()
    }

    /// Detected format name (`archive_format_name`).
    #[inline]
    pub fn format_name(&self) -> Option<&str> {
        self.base.format_name()
    }

    /// Number of archive entries read so far (`archive_file_count`).
    #[inline]
    pub const fn file_count(&self) -> i32 {
        self.base.file_count()
    }

    /// Uncompressed stream offset where the most recently read header started
    /// (`archive_read_header_position`).
    pub fn header_position(&mut self) -> ArchiveResult<i64> {
        self.base.check_magic(
            ArchiveMagic::Read,
            ArchiveState::ANY,
            "archive_read_header_position",
        )?;
        Ok(self.header_position)
    }

    /// Uncompressed stream offset of the last header (infallible accessor).
    #[inline]
    pub const fn header_position_unchecked(&self) -> i64 {
        self.header_position
    }

    /// Declared uncompressed byte size of the current entry, if set in its header.
    #[inline]
    pub const fn entry_bytes_declared(&self) -> Option<i64> {
        self.entry_bytes_declared
    }

    /// Active filter codes in libarchive top-to-bottom order, omitting `"none"`.
    pub fn active_filter_codes(&self) -> Vec<FilterCode> {
        self.filter_chain
            .as_ref()
            .map_or_else(Vec::new, FilterChain::active_filter_codes)
    }

    /// Active filter names in libarchive top-to-bottom order, omitting `"none"`.
    pub fn active_filter_names(&self) -> Vec<&str> {
        self.filter_chain
            .as_ref()
            .map_or_else(Vec::new, FilterChain::active_filter_names)
    }

    /// Optional header metadata discovered by the topmost active filter layer.
    pub fn filter_header_metadata(&self) -> Option<FilterHeaderMetadata> {
        self.filter_chain
            .as_ref()
            .and_then(FilterChain::header_metadata)
    }

    /// Borrow the active format reader, if one has been selected.
    fn active_format_ref(&self) -> Option<&dyn ReadFormat> {
        match self.active_format? {
            ActiveFormat::Forced => self.forced_format.as_deref(),
            ActiveFormat::Registered(idx) => {
                self.formats.get(idx).and_then(FormatSlot::as_instantiated)
            }
        }
    }

    /// Materialize any deferred static preset factories into `self.formats`.
    fn materialize_preset_slots(&mut self) {
        if let Some(preset) = self.preset_factories.take() {
            self.formats.reserve(preset.len());
            for &factory in preset {
                self.formats.push(FormatSlot::Lazy(factory));
            }
        }
    }

    /// Capabilities bitmask of the active format reader
    /// (`archive_read_format_capabilities`).
    pub fn format_capabilities(&self) -> ReadFormatCaps {
        self.active_format_ref()
            .map_or(ReadFormatCaps::NONE, ReadFormat::capabilities)
    }

    /// Report whether encrypted entries exist in the archive
    /// (`archive_read_has_encrypted_entries`).
    pub fn has_encrypted_entries(&self) -> EncryptionStatus {
        let caps = self.format_capabilities();
        let supports_encryption =
            caps.intersects(ReadFormatCaps::ENCRYPT_DATA | ReadFormatCaps::ENCRYPT_METADATA);
        if !supports_encryption {
            return EncryptionStatus::Unsupported;
        }
        self.active_format_ref().map_or(
            EncryptionStatus::DontKnow,
            ReadFormat::has_encrypted_entries,
        )
    }

    // -----------------------------------------------------------------------
    // Filter registration (delegating to FilterChainBuilder in NEW state)
    // -----------------------------------------------------------------------

    fn builder_mut(&mut self, function: &str) -> ArchiveResult<&mut FilterChainBuilder> {
        self.base
            .check_magic(ArchiveMagic::Read, ArchiveState::NEW, function)?;
        self.filter_builder.as_mut().ok_or_else(|| {
            let err = ArchiveError::programmer("Filter builder already consumed");
            self.base.record_error(&err);
            err
        })
    }

    /// Register a custom [`ReadFilterBidder`] for automatic filter detection.
    pub fn support_filter(&mut self, bidder: Box<dyn ReadFilterBidder>) -> ArchiveResult<()> {
        self.builder_mut("archive_read_support_filter")?
            .support_filter(bidder);
        Ok(())
    }

    /// Enable the `none` pass-through read filter (`archive_read_support_filter_none`).
    pub fn support_filter_none(&mut self) -> ArchiveResult<ArchiveStatus> {
        self.builder_mut("archive_read_support_filter_none")?
            .support_filter_none()
    }

    /// Enable a built-in read filter bidder by [`FilterCode`]
    /// (`archive_read_support_filter_by_code`).
    pub fn support_filter_by_code(&mut self, code: FilterCode) -> ArchiveResult<ArchiveStatus> {
        let res = self
            .builder_mut("archive_read_support_filter_by_code")?
            .support_filter_by_code(code);
        if let Err(ref err) = res {
            self.base.record_error(err);
        }
        res
    }

    /// Enable all built-in read filter bidders (`archive_read_support_filter_all`).
    pub fn support_filter_all(&mut self) -> ArchiveResult<ArchiveStatus> {
        self.builder_mut("archive_read_support_filter_all")?
            .support_filter_all()
    }

    /// Enable the `gzip` read filter bidder.
    #[inline]
    pub fn support_filter_gzip(&mut self) -> ArchiveResult<ArchiveStatus> {
        self.support_filter_by_code(FilterCode::Gzip)
    }

    /// Enable the `bzip2` read filter bidder.
    #[inline]
    pub fn support_filter_bzip2(&mut self) -> ArchiveResult<ArchiveStatus> {
        self.support_filter_by_code(FilterCode::Bzip2)
    }

    /// Enable the Unix `compress` (`.Z`) read filter bidder.
    #[inline]
    pub fn support_filter_compress(&mut self) -> ArchiveResult<ArchiveStatus> {
        self.support_filter_by_code(FilterCode::Compress)
    }

    /// Enable the legacy `lzma` read filter bidder.
    #[inline]
    pub fn support_filter_lzma(&mut self) -> ArchiveResult<ArchiveStatus> {
        self.support_filter_by_code(FilterCode::Lzma)
    }

    /// Enable the `xz` read filter bidder.
    #[inline]
    pub fn support_filter_xz(&mut self) -> ArchiveResult<ArchiveStatus> {
        self.support_filter_by_code(FilterCode::Xz)
    }

    /// Enable the `uu` (and `begin-base64`) read filter bidder.
    #[inline]
    pub fn support_filter_uu(&mut self) -> ArchiveResult<ArchiveStatus> {
        self.support_filter_by_code(FilterCode::Uu)
    }

    /// Enable the `b64` read filter bidder.
    #[inline]
    pub fn support_filter_b64(&mut self) -> ArchiveResult<ArchiveStatus> {
        self.support_filter_by_code(FilterCode::B64)
    }

    /// Enable the `rpm` lead/header read filter bidder.
    #[inline]
    pub fn support_filter_rpm(&mut self) -> ArchiveResult<ArchiveStatus> {
        self.support_filter_by_code(FilterCode::Rpm)
    }

    /// Enable the `lzip` read filter bidder.
    #[inline]
    pub fn support_filter_lzip(&mut self) -> ArchiveResult<ArchiveStatus> {
        self.support_filter_by_code(FilterCode::Lzip)
    }

    /// Enable the `lrzip` magic-detection stub bidder (returns `Warn`).
    #[inline]
    pub fn support_filter_lrzip(&mut self) -> ArchiveResult<ArchiveStatus> {
        self.support_filter_by_code(FilterCode::Lrzip)
    }

    /// Enable the `lzop` read filter bidder.
    #[inline]
    pub fn support_filter_lzop(&mut self) -> ArchiveResult<ArchiveStatus> {
        self.support_filter_by_code(FilterCode::Lzop)
    }

    /// Enable the `grzip` magic-detection stub bidder (returns `Warn`).
    #[inline]
    pub fn support_filter_grzip(&mut self) -> ArchiveResult<ArchiveStatus> {
        self.support_filter_by_code(FilterCode::Grzip)
    }

    /// Enable the `lz4` read filter bidder.
    #[inline]
    pub fn support_filter_lz4(&mut self) -> ArchiveResult<ArchiveStatus> {
        self.support_filter_by_code(FilterCode::Lz4)
    }

    /// Enable the `zstd` read filter bidder.
    #[inline]
    pub fn support_filter_zstd(&mut self) -> ArchiveResult<ArchiveStatus> {
        self.support_filter_by_code(FilterCode::Zstd)
    }

    /// Register an external-program read filter stub (never spawns binaries).
    pub fn support_filter_program(
        &mut self,
        command: impl Into<String>,
    ) -> ArchiveResult<ArchiveStatus> {
        self.builder_mut("archive_read_support_filter_program")?
            .support_filter_program(command)
    }

    /// Register a signature-gated external-program read filter stub (never
    /// spawns binaries).
    pub fn support_filter_program_signature(
        &mut self,
        command: impl Into<String>,
        signature: &[u8],
    ) -> ArchiveResult<ArchiveStatus> {
        let res = self
            .builder_mut("archive_read_support_filter_program_signature")?
            .support_filter_program_signature(command, signature);
        if let Err(ref err) = res {
            self.base.record_error(err);
        }
        res
    }

    /// Explicitly append a read filter bidder, bypassing automatic filter
    /// bidding (`archive_read_append_filter`).
    pub fn append_filter(&mut self, bidder: Box<dyn ReadFilterBidder>) -> ArchiveResult<()> {
        self.builder_mut("archive_read_append_filter")?
            .append_filter(bidder);
        Ok(())
    }

    /// Explicitly append a built-in read filter by [`FilterCode`], bypassing
    /// automatic filter bidding (`archive_read_append_filter`).
    pub fn append_filter_by_code(&mut self, code: FilterCode) -> ArchiveResult<ArchiveStatus> {
        let res = self
            .builder_mut("archive_read_append_filter")?
            .append_filter_by_code(code);
        if let Err(ref err) = res {
            self.base.record_error(err);
        }
        res
    }

    /// Explicitly append an external-program read filter stub (never spawns
    /// binaries).
    pub fn append_filter_program(
        &mut self,
        command: impl Into<String>,
    ) -> ArchiveResult<ArchiveStatus> {
        self.builder_mut("archive_read_append_filter_program")?
            .append_filter_program(command)
    }

    /// Explicitly append a signature-gated external-program read filter stub
    /// (never spawns binaries).
    pub fn append_filter_program_signature(
        &mut self,
        command: impl Into<String>,
        signature: &[u8],
    ) -> ArchiveResult<ArchiveStatus> {
        let res = self
            .builder_mut("archive_read_append_filter_program_signature")?
            .append_filter_program_signature(command, signature);
        if let Err(ref err) = res {
            self.base.record_error(err);
        }
        res
    }

    // -----------------------------------------------------------------------
    // Format registration & explicit format selection
    // -----------------------------------------------------------------------

    /// Register a [`ReadFormat`] for automatic format bidding
    /// (`__archive_read_register_format`).
    ///
    /// Deduplicates by handler identity (`(handler_type_id, registration_id)`)
    /// rather than option module [`ReadFormat::name`], matching upstream
    /// libarchive deduplicating by bid function pointer so multiple distinct
    /// handlers (such as streamable and seekable ZIP readers) can share an
    /// option module name while repeated registration of the same handler
    /// returns `Ok(ArchiveStatus::Warn)`.
    pub fn register_format(&mut self, format: Box<dyn ReadFormat>) -> ArchiveResult<ArchiveStatus> {
        self.base.check_magic(
            ArchiveMagic::Read,
            ArchiveState::NEW,
            "__archive_read_register_format",
        )?;
        self.materialize_preset_slots();
        let key = (format.handler_type_id(), format.registration_id());
        if self.formats.iter_mut().any(|existing| {
            if let Some(existing_key) = existing.handler_key() {
                existing_key == key
            } else {
                let fmt = existing.materialize();
                (fmt.handler_type_id(), fmt.registration_id()) == key
            }
        }) {
            return Ok(ArchiveStatus::Warn);
        }
        self.formats.push(FormatSlot::Instantiated(format));
        Ok(ArchiveStatus::Ok)
    }

    /// Lazily register a `'static` [`ReadFormatFactory`] without allocating
    /// its [`ReadFormat`] instance until needed for bidding, options, or reading.
    pub fn register_static_format_factory(
        &mut self,
        factory: &'static dyn ReadFormatFactory,
    ) -> ArchiveResult<ArchiveStatus> {
        self.base.check_magic(
            ArchiveMagic::Read,
            ArchiveState::NEW,
            "__archive_read_register_format",
        )?;
        if let Some(key) = factory.handler_key() {
            self.materialize_preset_slots();
            if self.formats.iter_mut().any(|existing| {
                if let Some(existing_key) = existing.handler_key() {
                    existing_key == key
                } else {
                    let fmt = existing.materialize();
                    (fmt.handler_type_id(), fmt.registration_id()) == key
                }
            }) {
                return Ok(ArchiveStatus::Warn);
            }
            self.formats.push(FormatSlot::Lazy(factory));
            return Ok(ArchiveStatus::Ok);
        }
        self.register_format(factory.create())
    }

    /// Lazily register a deduplicated static slice of [`ReadFormatFactory`]
    /// entries with zero heap allocation on a fresh reader (used by
    /// `support_format_all`).
    pub fn register_static_format_preset(
        &mut self,
        factories: &'static [&'static dyn ReadFormatFactory],
    ) -> ArchiveResult<ArchiveStatus> {
        self.base.check_magic(
            ArchiveMagic::Read,
            ArchiveState::NEW,
            "__archive_read_register_format",
        )?;
        if self.formats.is_empty() && self.preset_factories.is_none() {
            self.preset_factories = Some(factories);
            return Ok(ArchiveStatus::Ok);
        }
        for &factory in factories {
            let _ = self.register_static_format_factory(factory)?;
        }
        Ok(ArchiveStatus::Ok)
    }

    /// Instantiate and register a format from a [`ReadFormatFactory`].
    pub fn register_format_factory(
        &mut self,
        factory: &dyn ReadFormatFactory,
    ) -> ArchiveResult<ArchiveStatus> {
        self.register_format(factory.create())
    }

    /// Force a specific [`ReadFormat`], bypassing bidding across other formats
    /// (`archive_read_set_format`).
    ///
    /// At open time, `format.bid(ctx, -1)` is still invoked; returning `< 0`
    /// fails open with `"Registered format does not match"`.
    pub fn set_format(&mut self, format: Box<dyn ReadFormat>) -> ArchiveResult<ArchiveStatus> {
        self.base.check_magic(
            ArchiveMagic::Read,
            ArchiveState::NEW,
            "archive_read_set_format",
        )?;
        self.forced_format = Some(format);
        Ok(ArchiveStatus::Ok)
    }

    /// Force a specific format instantiated from a [`ReadFormatFactory`].
    pub fn set_format_from_factory(
        &mut self,
        factory: &dyn ReadFormatFactory,
    ) -> ArchiveResult<ArchiveStatus> {
        self.set_format(factory.create())
    }

    // -----------------------------------------------------------------------
    // Passphrase configuration (`archive_read_add_passphrase.c`)
    // -----------------------------------------------------------------------

    /// Add a candidate decryption passphrase (`archive_read_add_passphrase`).
    pub fn add_passphrase(&mut self, passphrase: &str) -> ArchiveResult<ArchiveStatus> {
        self.base.check_magic(
            ArchiveMagic::Read,
            ArchiveState::NEW,
            "archive_read_add_passphrase",
        )?;
        if let Err(err) = self.passphrases.add(passphrase) {
            self.base.record_error(&err);
            return Err(err);
        }
        Ok(ArchiveStatus::Ok)
    }

    /// Set a fallback callback queried when stored passphrases are exhausted
    /// (`archive_read_set_passphrase_callback`).
    pub fn set_passphrase_callback<F>(&mut self, callback: F) -> ArchiveResult<ArchiveStatus>
    where
        F: FnMut() -> Option<String> + Send + 'a,
    {
        self.base.check_magic(
            ArchiveMagic::Read,
            ArchiveState::NEW,
            "archive_read_set_passphrase_callback",
        )?;
        self.passphrases.set_callback(callback);
        Ok(ArchiveStatus::Ok)
    }

    // -----------------------------------------------------------------------
    // Option dispatch (`archive_read_set_options.c`)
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

        let mut rv = OptionOutcome::UnknownOption;
        let mut any_failed = false;
        let mut matched_modules = 0usize;

        self.materialize_preset_slots();

        for fmt in self.forced_format.iter_mut() {
            if !fmt.supports_options() || fmt.name().is_empty() {
                continue;
            }
            if let Some(m) = module {
                if fmt.name() != m {
                    continue;
                }
                matched_modules += 1;
            }

            match fmt.set_option(opt_name, value) {
                Ok(OptionOutcome::Fatal) => return OptionOutcome::Fatal,
                Ok(OptionOutcome::Ok) => {
                    rv = OptionOutcome::Ok;
                }
                Ok(OptionOutcome::Failed) => {
                    any_failed = true;
                }
                Ok(OptionOutcome::UnknownOption) | Ok(OptionOutcome::UnknownModule) => {}
                Err(err) => {
                    self.base.record_error(&err);
                    if err.is_fatal() {
                        return OptionOutcome::Fatal;
                    }
                    any_failed = true;
                }
            }
        }

        for slot in &mut self.formats {
            if let Some(m) = module {
                if slot.name() != m {
                    continue;
                }
            }
            let fmt = slot.materialize();
            if !fmt.supports_options() || fmt.name().is_empty() {
                continue;
            }
            if module.is_some() {
                matched_modules += 1;
            }

            match fmt.set_option(opt_name, value) {
                Ok(OptionOutcome::Fatal) => return OptionOutcome::Fatal,
                Ok(OptionOutcome::Ok) => {
                    rv = OptionOutcome::Ok;
                }
                Ok(OptionOutcome::Failed) => {
                    any_failed = true;
                }
                Ok(OptionOutcome::UnknownOption) | Ok(OptionOutcome::UnknownModule) => {}
                Err(err) => {
                    self.base.record_error(&err);
                    if err.is_fatal() {
                        return OptionOutcome::Fatal;
                    }
                    any_failed = true;
                }
            }
        }

        if module.is_some() && matched_modules == 0 {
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

    fn dispatch_filter_option(
        &mut self,
        module: Option<&str>,
        _option: Option<&str>,
        _value: Option<&str>,
    ) -> OptionOutcome {
        if module.is_some() {
            OptionOutcome::UnknownModule
        } else {
            OptionOutcome::UnknownOption
        }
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

    /// Set a single format-specific option (`archive_read_set_format_option`).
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
            ArchiveMagic::Read,
            "archive_read_set_format_option",
            Self::dispatch_format_option,
        )
    }

    /// Set a single filter-specific option (`archive_read_set_filter_option`).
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
            ArchiveMagic::Read,
            "archive_read_set_filter_option",
            Self::dispatch_filter_option,
        )
    }

    /// Set a single format or filter option (`archive_read_set_option`).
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
            ArchiveMagic::Read,
            "archive_read_set_option",
            Self::dispatch_either_option,
        )
    }

    /// Parse and apply a comma-separated option string (`archive_read_set_options`).
    pub fn set_options(&mut self, options: Option<&str>) -> ArchiveResult<ArchiveStatus> {
        core_set_options(
            self,
            options,
            ArchiveMagic::Read,
            "archive_read_set_options",
            Self::dispatch_either_option,
        )
    }

    // -----------------------------------------------------------------------
    // Opening & format bidding (`archive_read_open1`, `choose_format`)
    // -----------------------------------------------------------------------

    /// Open a raw [`ReadSource`], construct the read filter chain, and bid /
    /// select the archive format (`archive_read_open1`).
    pub fn open_source(
        &mut self,
        source: Box<dyn ReadSource + 'a>,
    ) -> ArchiveResult<ArchiveStatus> {
        self.base
            .check_magic(ArchiveMagic::Read, ArchiveState::NEW, "archive_read_open")?;
        self.base.clear_error();
        self.base.set_state(ArchiveState::OPEN);

        let Some(builder) = self.filter_builder.take() else {
            let err = ArchiveError::fatal(
                ARCHIVE_ERRNO_PROGRAMMER,
                "No filter builder available for archive_read_open",
            );
            self.base.record_error(&err);
            return Err(err);
        };

        let chain = match builder.open(source) {
            Ok(chain) => chain,
            Err(err) => {
                let fatal_err = if err.is_fatal() {
                    err
                } else {
                    err.with_status(ArchiveStatus::Fatal)
                };
                self.base.record_error(&fatal_err);
                self.base.set_state(ArchiveState::FATAL);
                return Err(fatal_err);
            }
        };
        self.filter_chain = Some(chain);

        if let Err(err) = self.select_format() {
            self.close_filter_chain_ignore_err();
            self.active_format = None;
            let fatal_err = if err.is_fatal() {
                err
            } else {
                err.with_status(ArchiveStatus::Fatal)
            };
            self.base.record_error(&fatal_err);
            self.base.set_state(ArchiveState::FATAL);
            return Err(fatal_err);
        }

        self.base.set_state(ArchiveState::HEADER);
        Ok(ArchiveStatus::Ok)
    }

    fn bid_single_format(
        base: &mut ArchiveBase,
        chain: &mut FilterChain<'a>,
        passphrases: &mut PassphraseStore<'a>,
        format: &mut dyn ReadFormat,
        best_bid: i32,
    ) -> ArchiveResult<i32> {
        let bid_res = {
            let mut ctx = ReadContext::new(base, chain, passphrases, 0, None);
            format.bid(&mut ctx, best_bid)
        };
        let bid = match bid_res {
            Ok(score) => score,
            Err(err) => {
                if err.is_fatal() {
                    return Err(err);
                }
                // Non-fatal bid error behaves as mismatch unless fatal; still
                // fall through so the stream is rewound to offset 0.
                -1
            }
        };

        if chain.position() != 0 {
            if let Err(err) = chain.seek(0, SeekWhence::Start) {
                return Err(err.with_status(ArchiveStatus::Fatal));
            }
        }
        Ok(bid)
    }

    fn select_format(&mut self) -> ArchiveResult<()> {
        let Some(chain) = self.filter_chain.as_mut() else {
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_PROGRAMMER,
                "Filter chain not initialized",
            ));
        };

        if let Some(forced) = self.forced_format.as_mut() {
            let bid = Self::bid_single_format(
                &mut self.base,
                chain,
                &mut self.passphrases,
                forced.as_mut(),
                -1,
            )?;
            if bid < 0 {
                return Err(ArchiveError::file_format(
                    "Registered format does not match",
                ));
            }
            self.active_format = Some(ActiveFormat::Forced);
            return Ok(());
        }

        if let Some(preset) = self.preset_factories.take() {
            if self.formats.is_empty() {
                if preset.is_empty() {
                    return Err(ArchiveError::file_format("No formats registered"));
                }
                let mut best_bid = -1i32;
                let mut best_factory: Option<&'static dyn ReadFormatFactory> = None;
                let mut best_instance: Option<Box<dyn ReadFormat>> = None;

                for &factory in preset {
                    let stateless_res = {
                        let mut ctx =
                            ReadContext::new(&mut self.base, chain, &mut self.passphrases, 0, None);
                        factory.stateless_bid(&mut ctx, best_bid)
                    };
                    let (bid, maybe_inst) = match stateless_res {
                        Ok(Some(score)) => {
                            if chain.position() != 0 {
                                if let Err(err) = chain.seek(0, SeekWhence::Start) {
                                    return Err(err.with_status(ArchiveStatus::Fatal));
                                }
                            }
                            (score, None)
                        }
                        Ok(None) => {
                            let mut inst = factory.create();
                            let score = Self::bid_single_format(
                                &mut self.base,
                                chain,
                                &mut self.passphrases,
                                inst.as_mut(),
                                best_bid,
                            )?;
                            (score, Some(inst))
                        }
                        Err(err) => {
                            if err.is_fatal() {
                                return Err(err);
                            }
                            if chain.position() != 0 {
                                if let Err(seek_err) = chain.seek(0, SeekWhence::Start) {
                                    return Err(seek_err.with_status(ArchiveStatus::Fatal));
                                }
                            }
                            (-1, None)
                        }
                    };
                    if bid > best_bid || (best_factory.is_none() && best_instance.is_none()) {
                        best_bid = bid;
                        if let Some(inst) = maybe_inst {
                            best_instance = Some(inst);
                            best_factory = None;
                        } else {
                            best_factory = Some(factory);
                            best_instance = None;
                        }
                    }
                }

                if best_bid < 1 {
                    return Err(ArchiveError::file_format("Unrecognized archive format"));
                }
                let winner = match (best_instance, best_factory) {
                    (Some(inst), _) => inst,
                    (None, Some(factory)) => factory.create(),
                    (None, None) => {
                        return Err(ArchiveError::file_format("No formats registered"));
                    }
                };
                self.formats.push(FormatSlot::Instantiated(winner));
                self.active_format = Some(ActiveFormat::Registered(0));
                return Ok(());
            }
            self.formats.reserve(preset.len());
            for &factory in preset {
                self.formats.push(FormatSlot::Lazy(factory));
            }
        }

        if self.formats.is_empty() {
            return Err(ArchiveError::file_format("No formats registered"));
        }

        let mut best_bid = -1i32;
        let mut best_slot: Option<usize> = None;

        for (idx, slot) in self.formats.iter_mut().enumerate() {
            let bid = match slot {
                FormatSlot::Lazy(factory) => {
                    let factory = *factory;
                    let stateless_res = {
                        let mut ctx =
                            ReadContext::new(&mut self.base, chain, &mut self.passphrases, 0, None);
                        factory.stateless_bid(&mut ctx, best_bid)
                    };
                    match stateless_res {
                        Ok(Some(score)) => {
                            if chain.position() != 0 {
                                if let Err(err) = chain.seek(0, SeekWhence::Start) {
                                    return Err(err.with_status(ArchiveStatus::Fatal));
                                }
                            }
                            score
                        }
                        Ok(None) => {
                            let fmt = slot.materialize();
                            Self::bid_single_format(
                                &mut self.base,
                                chain,
                                &mut self.passphrases,
                                fmt,
                                best_bid,
                            )?
                        }
                        Err(err) => {
                            if err.is_fatal() {
                                return Err(err);
                            }
                            if chain.position() != 0 {
                                if let Err(seek_err) = chain.seek(0, SeekWhence::Start) {
                                    return Err(seek_err.with_status(ArchiveStatus::Fatal));
                                }
                            }
                            -1
                        }
                    }
                }
                FormatSlot::Instantiated(fmt) => Self::bid_single_format(
                    &mut self.base,
                    chain,
                    &mut self.passphrases,
                    fmt.as_mut(),
                    best_bid,
                )?,
            };
            if bid > best_bid || best_slot.is_none() {
                best_bid = bid;
                best_slot = Some(idx);
            }
        }

        let Some(winner) = best_slot else {
            return Err(ArchiveError::file_format("No formats registered"));
        };
        if best_bid < 1 {
            return Err(ArchiveError::file_format("Unrecognized archive format"));
        }

        self.formats[winner].materialize();
        self.active_format = Some(ActiveFormat::Registered(winner));
        Ok(())
    }

    // -----------------------------------------------------------------------
    // Reading entry headers (`next_header_into`, `next_header`, `next_header_ref`)
    // -----------------------------------------------------------------------

    /// Advance to the next archive entry and populate `entry`
    /// (`archive_read_next_header2`).
    ///
    /// - If the previous entry's body was not completely read (or its header
    ///   failed in [`ArchiveState::DATA_RECOVERY`]), any remaining payload is
    ///   skipped first.
    /// - Returns `Ok(ArchiveStatus::Ok)` or `Ok(ArchiveStatus::Warn)` when an
    ///   entry header was parsed (state becomes [`ArchiveState::DATA`]).
    /// - Returns `Ok(ArchiveStatus::Eof)` at end of archive (state becomes
    ///   [`ArchiveState::EOF`]).
    /// - Returns `Ok(ArchiveStatus::Retry)` if the format requested a retry.
    /// - Returns `Err(err)` with `ArchiveStatus::Failed` on a recoverable bad
    ///   header (state becomes [`ArchiveState::DATA_RECOVERY`]), or `Fatal` on
    ///   an unrecoverable error (state becomes [`ArchiveState::FATAL`]).
    pub fn next_header_into(&mut self, entry: &mut ArchiveEntry) -> ArchiveResult<ArchiveStatus> {
        self.base.check_magic(
            ArchiveMagic::Read,
            ArchiveState::HEADER | ArchiveState::DATA | ArchiveState::DATA_RECOVERY,
            "archive_read_next_header",
        )?;

        entry.clear();
        self.base.clear_error();

        let mut skip_status = ArchiveStatus::Ok;
        let mut skip_error: Option<ArchiveError> = None;

        if self
            .base
            .state()
            .intersects(ArchiveState::DATA | ArchiveState::DATA_RECOVERY)
        {
            match self.read_data_skip() {
                Ok(ArchiveStatus::Eof) => {
                    let err =
                        ArchiveError::fatal(Errno::IO.raw_os_error(), "Premature end-of-file");
                    self.base.record_error(&err);
                    self.base.set_state(ArchiveState::FATAL);
                    return Err(err);
                }
                Ok(st) => {
                    skip_status = st;
                }
                Err(err) => {
                    if err.is_fatal() {
                        self.base.record_error(&err);
                        self.base.set_state(ArchiveState::FATAL);
                        return Err(err);
                    }
                    skip_status = err.status();
                    if err.status() <= ArchiveStatus::Failed {
                        skip_error = Some(err);
                    }
                }
            }
        }

        let header_pos = self
            .filter_chain
            .as_ref()
            .map_or(0, |c| i64::try_from(c.position()).unwrap_or(i64::MAX));
        self.header_position = header_pos;

        let read_res = {
            let Some(active) = self.active_format else {
                let err = ArchiveError::programmer("No active archive format selected");
                self.base.record_error(&err);
                self.base.set_state(ArchiveState::FATAL);
                return Err(err);
            };
            let Some(chain) = self.filter_chain.as_mut() else {
                let err = ArchiveError::programmer("Filter chain not open");
                self.base.record_error(&err);
                self.base.set_state(ArchiveState::FATAL);
                return Err(err);
            };
            let fmt: &mut dyn ReadFormat = match active {
                ActiveFormat::Forced => match self.forced_format.as_deref_mut() {
                    Some(f) => f,
                    None => {
                        let err = ArchiveError::programmer("Forced format missing");
                        self.base.record_error(&err);
                        self.base.set_state(ArchiveState::FATAL);
                        return Err(err);
                    }
                },
                ActiveFormat::Registered(idx) => {
                    match self
                        .formats
                        .get_mut(idx)
                        .and_then(FormatSlot::as_instantiated_mut)
                    {
                        Some(f) => f,
                        None => {
                            let err =
                                ArchiveError::programmer("Registered format index out of bounds");
                            self.base.record_error(&err);
                            self.base.set_state(ArchiveState::FATAL);
                            return Err(err);
                        }
                    }
                }
            };
            let mut ctx = ReadContext::new(
                &mut self.base,
                chain,
                &mut self.passphrases,
                header_pos,
                None,
            );
            fmt.read_header(&mut ctx, entry)
        };

        self.reset_read_data_state();

        match read_res {
            Ok(ArchiveStatus::Eof) => {
                self.base.set_state(ArchiveState::EOF);
                self.entry_bytes_declared = None;
                Ok(ArchiveStatus::Eof)
            }
            Ok(ArchiveStatus::Ok) => {
                self.base.increment_file_count();
                self.base.set_state(ArchiveState::DATA);
                self.entry_bytes_declared = if entry.size_is_set() {
                    Some(entry.size())
                } else {
                    None
                };
                if let Some(err) = skip_error {
                    self.base.record_error(&err);
                    return Err(err);
                }
                Ok(err_combine(skip_status, ArchiveStatus::Ok))
            }
            Ok(ArchiveStatus::Warn) => {
                self.base.increment_file_count();
                self.base.set_state(ArchiveState::DATA);
                self.entry_bytes_declared = if entry.size_is_set() {
                    Some(entry.size())
                } else {
                    None
                };
                if let Some(err) = skip_error {
                    if err.status() < ArchiveStatus::Warn {
                        self.base.record_error(&err);
                        return Err(err);
                    }
                }
                Ok(err_combine(skip_status, ArchiveStatus::Warn))
            }
            Ok(ArchiveStatus::Retry) => {
                self.base.increment_file_count();
                self.entry_bytes_declared = None;
                if let Some(err) = skip_error {
                    if err.status() < ArchiveStatus::Retry {
                        self.base.record_error(&err);
                        return Err(err);
                    }
                }
                Ok(err_combine(skip_status, ArchiveStatus::Retry))
            }
            Ok(ArchiveStatus::Failed) => {
                self.base.increment_file_count();
                self.base.set_state(ArchiveState::DATA_RECOVERY);
                self.entry_bytes_declared = None;
                let err = ArchiveError::failed(
                    if self.base.errno() != 0 {
                        self.base.errno()
                    } else {
                        ARCHIVE_ERRNO_FILE_FORMAT
                    },
                    self.base
                        .error_string()
                        .unwrap_or("Failed to parse archive header"),
                );
                Err(err)
            }
            Ok(ArchiveStatus::Fatal) => {
                self.base.increment_file_count();
                self.base.set_state(ArchiveState::FATAL);
                self.entry_bytes_declared = None;
                let err = ArchiveError::fatal(
                    if self.base.errno() != 0 {
                        self.base.errno()
                    } else {
                        ARCHIVE_ERRNO_FILE_FORMAT
                    },
                    self.base
                        .error_string()
                        .unwrap_or("Fatal error parsing archive header"),
                );
                Err(err)
            }
            Err(err) => {
                self.base.record_error(&err);
                match err.status() {
                    ArchiveStatus::Warn => {
                        self.base.increment_file_count();
                        self.base.set_state(ArchiveState::DATA);
                        self.entry_bytes_declared = if entry.size_is_set() {
                            Some(entry.size())
                        } else {
                            None
                        };
                        if let Some(se) = skip_error {
                            if se.status() < ArchiveStatus::Warn {
                                self.base.record_error(&se);
                                return Err(se);
                            }
                        }
                        Ok(err_combine(skip_status, ArchiveStatus::Warn))
                    }
                    ArchiveStatus::Retry => {
                        self.base.increment_file_count();
                        self.entry_bytes_declared = None;
                        if let Some(se) = skip_error {
                            if se.status() < ArchiveStatus::Retry {
                                self.base.record_error(&se);
                                return Err(se);
                            }
                        }
                        Ok(err_combine(skip_status, ArchiveStatus::Retry))
                    }
                    ArchiveStatus::Failed => {
                        self.base.increment_file_count();
                        self.base.set_state(ArchiveState::DATA_RECOVERY);
                        self.entry_bytes_declared = None;
                        Err(err)
                    }
                    ArchiveStatus::Fatal | ArchiveStatus::Ok | ArchiveStatus::Eof => {
                        self.base.increment_file_count();
                        self.base.set_state(ArchiveState::FATAL);
                        self.entry_bytes_declared = None;
                        Err(err.with_status(ArchiveStatus::Fatal))
                    }
                }
            }
        }
    }

    /// Convenience wrapper allocating a fresh [`ArchiveEntry`] and advancing to
    /// the next entry.
    ///
    /// Returns `Ok(None)` at EOF, `Ok(Some((entry, status)))` for `Ok`/`Warn`/
    /// `Retry`, or `Err(err)` for `Failed`/`Fatal`.
    pub fn next_header(&mut self) -> ArchiveResult<Option<(ArchiveEntry, ArchiveStatus)>> {
        let mut entry = ArchiveEntry::new();
        match self.next_header_into(&mut entry)? {
            ArchiveStatus::Eof => Ok(None),
            status => Ok(Some((entry, status))),
        }
    }

    /// Advance into the internal reusable [`ArchiveEntry`] and return a shared
    /// reference to it (matching `archive_read_next_header`).
    pub fn next_header_ref(&mut self) -> ArchiveResult<Option<(&ArchiveEntry, ArchiveStatus)>> {
        let mut entry = std::mem::take(&mut self.entry);
        let res = self.next_header_into(&mut entry);
        self.entry = entry;
        match res? {
            ArchiveStatus::Eof => Ok(None),
            status => Ok(Some((&self.entry, status))),
        }
    }

    /// Borrow the last entry populated by [`Self::next_header_ref`].
    #[inline]
    pub const fn current_entry(&self) -> &ArchiveEntry {
        &self.entry
    }

    // -----------------------------------------------------------------------
    // Reading entry data (`read_data_block`, `read_data`, `read_data_skip`, `seek_data`)
    // -----------------------------------------------------------------------

    pub(crate) fn reset_read_data_state(&mut self) {
        self.base.reset_read_data();
        self.data_block_from_stream = false;
        self.data_block_pos = 0;
        self.data_block_len = 0;
        self.last_data_end_offset = 0;
        self.pending_eof_emitted = false;
    }

    /// Low-level block reader returning [`DataBlock`] with explicit trailing-EOF
    /// offset and status preservation (`archive_read_data_block`).
    pub fn read_data_block_raw(&mut self) -> ArchiveResult<DataBlock<'_>> {
        self.base.check_magic(
            ArchiveMagic::Read,
            ArchiveState::DATA,
            "archive_read_data_block",
        )?;

        let res = {
            let Some(active) = self.active_format else {
                let err = ArchiveError::programmer(
                    "Internal error: No format->read_data function registered",
                );
                self.base.record_error(&err);
                self.base.set_state(ArchiveState::FATAL);
                return Err(err);
            };
            let Some(chain) = self.filter_chain.as_mut() else {
                let err = ArchiveError::programmer("Filter chain not open");
                self.base.record_error(&err);
                self.base.set_state(ArchiveState::FATAL);
                return Err(err);
            };
            let fmt: &mut dyn ReadFormat = match active {
                ActiveFormat::Forced => match self.forced_format.as_deref_mut() {
                    Some(f) => f,
                    None => {
                        let err = ArchiveError::programmer("Forced format missing");
                        self.base.record_error(&err);
                        self.base.set_state(ArchiveState::FATAL);
                        return Err(err);
                    }
                },
                ActiveFormat::Registered(idx) => {
                    match self
                        .formats
                        .get_mut(idx)
                        .and_then(FormatSlot::as_instantiated_mut)
                    {
                        Some(f) => f,
                        None => {
                            let err = ArchiveError::programmer("Registered format missing");
                            self.base.record_error(&err);
                            self.base.set_state(ArchiveState::FATAL);
                            return Err(err);
                        }
                    }
                }
            };
            let mut ctx = ReadContext::new(
                &mut self.base,
                chain,
                &mut self.passphrases,
                self.header_position,
                self.entry_bytes_declared,
            );
            fmt.read_data(&mut ctx, &mut self.data_buf)
        };

        match res {
            Ok(ReadDataStatus::Data { offset, len }) => {
                if len > self.data_buf.len() {
                    let err = ArchiveError::programmer(
                        "Format read_data returned length exceeding buffer size",
                    );
                    self.base.record_error(&err);
                    self.base.set_state(ArchiveState::FATAL);
                    return Err(err);
                }
                self.data_block_from_stream = false;
                self.data_block_pos = 0;
                self.data_block_len = len;
                let end_off = offset.saturating_add(i64::try_from(len).unwrap_or(i64::MAX));
                if end_off > self.last_data_end_offset {
                    self.last_data_end_offset = end_off;
                }
                Ok(DataBlock::Data {
                    data: &self.data_buf[..len],
                    offset,
                    status: ArchiveStatus::Ok,
                })
            }
            Ok(ReadDataStatus::StreamSlice { offset, len }) => {
                let slice_len = self
                    .filter_chain
                    .as_ref()
                    .map_or(0, |c| c.last_slice().len());
                if len > slice_len {
                    let err = ArchiveError::programmer(
                        "Format read_data returned stream slice length exceeding available slice",
                    );
                    self.base.record_error(&err);
                    self.base.set_state(ArchiveState::FATAL);
                    return Err(err);
                }
                self.data_block_from_stream = true;
                self.data_block_pos = 0;
                self.data_block_len = len;
                let end_off = offset.saturating_add(i64::try_from(len).unwrap_or(i64::MAX));
                if end_off > self.last_data_end_offset {
                    self.last_data_end_offset = end_off;
                }
                let data = self
                    .filter_chain
                    .as_ref()
                    .map_or(&[][..], |c| &c.last_slice()[..len]);
                Ok(DataBlock::Data {
                    data,
                    offset,
                    status: ArchiveStatus::Ok,
                })
            }
            Ok(ReadDataStatus::Warn { offset, len }) => {
                if len > self.data_buf.len() {
                    let err = ArchiveError::programmer(
                        "Format read_data returned length exceeding buffer size",
                    );
                    self.base.record_error(&err);
                    self.base.set_state(ArchiveState::FATAL);
                    return Err(err);
                }
                self.data_block_from_stream = false;
                self.data_block_pos = 0;
                self.data_block_len = len;
                let end_off = offset.saturating_add(i64::try_from(len).unwrap_or(i64::MAX));
                if end_off > self.last_data_end_offset {
                    self.last_data_end_offset = end_off;
                }
                Ok(DataBlock::Data {
                    data: &self.data_buf[..len],
                    offset,
                    status: ArchiveStatus::Warn,
                })
            }
            Ok(ReadDataStatus::Eof { offset }) => {
                self.data_block_from_stream = false;
                self.data_block_pos = 0;
                self.data_block_len = 0;
                Ok(DataBlock::Eof { offset })
            }
            Err(err) => {
                self.base.record_error(&err);
                if err.is_fatal() {
                    self.base.set_state(ArchiveState::FATAL);
                }
                Err(err)
            }
        }
    }

    /// Read the next block of payload data for the current entry
    /// (`archive_read_data_block`).
    ///
    /// Returns:
    /// - `Ok(Some((bytes, offset)))` — next block of data at logical `offset`.
    ///   Sparse trailing holes are surfaced once as `Ok(Some((&[], end_offset)))`
    ///   before returning `Ok(None)`.
    /// - `Ok(None)` — end of entry payload (`ARCHIVE_EOF`).
    /// - `Err(err)` — warning or error while decoding the entry.
    pub fn read_data_block(&mut self) -> ArchiveResult<Option<(&[u8], i64)>> {
        if self.pending_eof_emitted {
            self.base.check_magic(
                ArchiveMagic::Read,
                ArchiveState::DATA,
                "archive_read_data_block",
            )?;
            return Ok(None);
        }

        let prev_end = self.last_data_end_offset;
        match self.read_data_block_raw()? {
            DataBlock::Data {
                data,
                offset,
                status,
            } => {
                let len = data.len();
                if status == ArchiveStatus::Warn {
                    let err = ArchiveError::warn(
                        if self.base.errno() != 0 {
                            self.base.errno()
                        } else {
                            ARCHIVE_ERRNO_MISC
                        },
                        self.base.error_string().unwrap_or("Warning reading data"),
                    );
                    return Err(err);
                }
                let bytes = if self.data_block_from_stream {
                    self.filter_chain
                        .as_ref()
                        .map_or(&[][..], |c| &c.last_slice()[..len])
                } else {
                    &self.data_buf[..len]
                };
                Ok(Some((bytes, offset)))
            }
            DataBlock::Eof { offset } => {
                self.pending_eof_emitted = true;
                if offset > prev_end {
                    self.last_data_end_offset = offset;
                    Ok(Some((&[], offset)))
                } else {
                    Ok(None)
                }
            }
        }
    }

    /// Read sequential entry data into `buf`, automatically zero-filling sparse
    /// holes (matches `archive_read_data()` in `archive_read.c`).
    ///
    /// Do not interleave calls to [`Self::read_data`] and
    /// [`Self::read_data_block`] on the same entry.
    pub fn read_data(&mut self, buf: &mut [u8]) -> ArchiveResult<usize> {
        self.base
            .check_magic(ArchiveMagic::Read, ArchiveState::DATA, "archive_read_data")?;

        let mut bytes_read = 0usize;
        let mut dest_pos = 0usize;

        while dest_pos < buf.len() {
            let remaining_space = buf.len() - dest_pos;

            if self.base.read_data_offset() == self.base.read_data_output_offset()
                && self.base.read_data_remaining() == 0
            {
                if self.pending_eof_emitted {
                    self.base.set_read_data_is_posix_read(false);
                    self.base.set_read_data_requested(0);
                    return Ok(bytes_read);
                }

                self.base.set_read_data_is_posix_read(true);
                self.base.set_read_data_requested(remaining_space);

                let block = self.read_data_block_raw();
                match block {
                    Ok(DataBlock::Data {
                        data,
                        offset,
                        status,
                    }) => {
                        let len = data.len();
                        self.base.set_read_data_offset(offset);
                        self.base.set_read_data_remaining(len);
                        self.data_block_pos = 0;
                        self.data_block_len = len;
                        if status != ArchiveStatus::Ok {
                            self.base.set_read_data_is_posix_read(false);
                            self.base.set_read_data_requested(0);
                            let err = ArchiveError::new(
                                status,
                                if self.base.errno() != 0 {
                                    self.base.errno()
                                } else {
                                    ARCHIVE_ERRNO_MISC
                                },
                                self.base.error_string().unwrap_or("Error reading data"),
                            );
                            return Err(err);
                        }
                    }
                    Ok(DataBlock::Eof { offset }) => {
                        self.pending_eof_emitted = true;
                        self.base.set_read_data_remaining(0);
                        self.data_block_pos = 0;
                        self.data_block_len = 0;
                        let out_off = self.base.read_data_output_offset();
                        if offset > out_off {
                            self.base.set_read_data_offset(offset);
                        } else {
                            self.base.set_read_data_is_posix_read(false);
                            self.base.set_read_data_requested(0);
                            return Ok(bytes_read);
                        }
                    }
                    Err(err) => {
                        self.base.set_read_data_is_posix_read(false);
                        self.base.set_read_data_requested(0);
                        return Err(err);
                    }
                }
            }

            let data_off = self.base.read_data_offset();
            let out_off = self.base.read_data_output_offset();

            if data_off < out_off {
                self.base.set_read_data_is_posix_read(false);
                self.base.set_read_data_requested(0);
                let err = ArchiveError::retry(
                    ARCHIVE_ERRNO_FILE_FORMAT,
                    "Encountered out-of-order sparse blocks",
                );
                self.base.record_error(&err);
                return Err(err);
            }

            // Fill sparse hole with zero bytes if output offset lags data offset.
            if out_off < data_off {
                let gap = (i128::from(data_off) - i128::from(out_off)) as u128;
                let pad_len = gap.min(remaining_space as u128) as usize;
                buf[dest_pos..dest_pos + pad_len].fill(0);
                dest_pos += pad_len;
                bytes_read += pad_len;
                self.base
                    .set_read_data_output_offset(out_off.saturating_add(pad_len as i64));
            }

            // Copy buffered payload bytes if output space remains.
            let space_left = buf.len() - dest_pos;
            let avail = self.base.read_data_remaining();
            if space_left > 0 && avail > 0 {
                let copy_len = avail.min(space_left);
                let src_end = self.data_block_pos + copy_len;
                let src = if self.data_block_from_stream {
                    self.filter_chain
                        .as_ref()
                        .map_or(&[][..], FilterChain::last_slice)
                } else {
                    &self.data_buf
                };
                buf[dest_pos..dest_pos + copy_len]
                    .copy_from_slice(&src[self.data_block_pos..src_end]);
                dest_pos += copy_len;
                bytes_read += copy_len;
                self.data_block_pos = src_end;
                self.base.set_read_data_remaining(avail - copy_len);
                self.base.set_read_data_output_offset(
                    self.base
                        .read_data_output_offset()
                        .saturating_add(copy_len as i64),
                );
                self.base.set_read_data_offset(
                    self.base.read_data_offset().saturating_add(copy_len as i64),
                );
            }
        }

        self.base.set_read_data_is_posix_read(false);
        self.base.set_read_data_requested(0);
        Ok(bytes_read)
    }

    /// Skip all remaining payload bytes for the current entry
    /// (`archive_read_data_skip`).
    pub fn read_data_skip(&mut self) -> ArchiveResult<ArchiveStatus> {
        self.base.check_magic(
            ArchiveMagic::Read,
            ArchiveState::DATA | ArchiveState::DATA_RECOVERY,
            "archive_read_data_skip",
        )?;

        let res = {
            let Some(active) = self.active_format else {
                let err = ArchiveError::programmer("No active format registered");
                self.base.record_error(&err);
                self.base.set_state(ArchiveState::FATAL);
                return Err(err);
            };
            let Some(chain) = self.filter_chain.as_mut() else {
                let err = ArchiveError::programmer("Filter chain not open");
                self.base.record_error(&err);
                self.base.set_state(ArchiveState::FATAL);
                return Err(err);
            };
            let fmt: &mut dyn ReadFormat = match active {
                ActiveFormat::Forced => match self.forced_format.as_deref_mut() {
                    Some(f) => f,
                    None => {
                        let err = ArchiveError::programmer("Forced format missing");
                        self.base.record_error(&err);
                        self.base.set_state(ArchiveState::FATAL);
                        return Err(err);
                    }
                },
                ActiveFormat::Registered(idx) => {
                    match self
                        .formats
                        .get_mut(idx)
                        .and_then(FormatSlot::as_instantiated_mut)
                    {
                        Some(f) => f,
                        None => {
                            let err = ArchiveError::programmer("Registered format missing");
                            self.base.record_error(&err);
                            self.base.set_state(ArchiveState::FATAL);
                            return Err(err);
                        }
                    }
                }
            };
            let mut ctx = ReadContext::new(
                &mut self.base,
                chain,
                &mut self.passphrases,
                self.header_position,
                self.entry_bytes_declared,
            );
            fmt.read_data_skip(&mut ctx)
        };

        self.reset_read_data_state();

        match res {
            Ok(ArchiveStatus::Eof) | Ok(ArchiveStatus::Ok) => {
                self.base.set_state(ArchiveState::HEADER);
                Ok(ArchiveStatus::Ok)
            }
            Ok(ArchiveStatus::Fatal) => {
                self.base.set_state(ArchiveState::FATAL);
                let err = ArchiveError::fatal(
                    if self.base.errno() != 0 {
                        self.base.errno()
                    } else {
                        ARCHIVE_ERRNO_MISC
                    },
                    self.base
                        .error_string()
                        .unwrap_or("Fatal error skipping entry data"),
                );
                self.base.record_error(&err);
                Err(err)
            }
            Ok(ArchiveStatus::Failed) => {
                self.base.set_state(ArchiveState::HEADER);
                let err = ArchiveError::failed(
                    if self.base.errno() != 0 {
                        self.base.errno()
                    } else {
                        ARCHIVE_ERRNO_MISC
                    },
                    self.base
                        .error_string()
                        .unwrap_or("Failed to skip entry data"),
                );
                self.base.record_error(&err);
                Err(err)
            }
            Ok(other) => {
                self.base.set_state(ArchiveState::HEADER);
                Ok(other)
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

    /// Seek within the current entry's payload (`archive_seek_data`).
    pub fn seek_data(&mut self, offset: i64, whence: SeekWhence) -> ArchiveResult<i64> {
        self.base.check_magic(
            ArchiveMagic::Read,
            ArchiveState::DATA,
            "archive_seek_data_block",
        )?;

        let res = {
            let Some(active) = self.active_format else {
                let err = ArchiveError::programmer("No active format registered");
                self.base.record_error(&err);
                self.base.set_state(ArchiveState::FATAL);
                return Err(err);
            };
            let Some(chain) = self.filter_chain.as_mut() else {
                let err = ArchiveError::programmer("Filter chain not open");
                self.base.record_error(&err);
                self.base.set_state(ArchiveState::FATAL);
                return Err(err);
            };
            let fmt: &mut dyn ReadFormat = match active {
                ActiveFormat::Forced => match self.forced_format.as_deref_mut() {
                    Some(f) => f,
                    None => {
                        let err = ArchiveError::programmer("Forced format missing");
                        self.base.record_error(&err);
                        self.base.set_state(ArchiveState::FATAL);
                        return Err(err);
                    }
                },
                ActiveFormat::Registered(idx) => {
                    match self
                        .formats
                        .get_mut(idx)
                        .and_then(FormatSlot::as_instantiated_mut)
                    {
                        Some(f) => f,
                        None => {
                            let err = ArchiveError::programmer("Registered format missing");
                            self.base.record_error(&err);
                            self.base.set_state(ArchiveState::FATAL);
                            return Err(err);
                        }
                    }
                }
            };
            let mut ctx = ReadContext::new(
                &mut self.base,
                chain,
                &mut self.passphrases,
                self.header_position,
                self.entry_bytes_declared,
            );
            fmt.seek_data(&mut ctx, offset, whence)
        };

        match res {
            Ok(new_pos) => {
                self.base.set_read_data_offset(new_pos);
                self.base.set_read_data_output_offset(new_pos);
                self.base.set_read_data_remaining(0);
                self.data_block_pos = 0;
                self.data_block_len = 0;
                self.last_data_end_offset = new_pos;
                self.pending_eof_emitted = false;
                Ok(new_pos)
            }
            Err(err) => {
                self.base.record_error(&err);
                if err.is_fatal() {
                    self.base.set_state(ArchiveState::FATAL);
                }
                Err(err)
            }
        }
    }

    // -----------------------------------------------------------------------
    // Closing & cleanup (`archive_read_close`, `archive_read_free`)
    // -----------------------------------------------------------------------

    fn close_filter_chain_ignore_err(&mut self) {
        if let Some(chain) = self.filter_chain.as_mut() {
            let _ = chain.close();
        }
    }

    fn cleanup_formats(&mut self) -> ArchiveResult<()> {
        if self.format_cleaned {
            return Ok(());
        }
        self.format_cleaned = true;
        let mut first_err: Option<ArchiveError> = None;
        for fmt in self.forced_format.iter_mut().map(Box::as_mut).chain(
            self.formats
                .iter_mut()
                .filter_map(FormatSlot::as_instantiated_mut),
        ) {
            if let Err(err) = fmt.cleanup() {
                if first_err
                    .as_ref()
                    .is_none_or(|prev| err.status() < prev.status())
                {
                    first_err = Some(err);
                }
            }
        }
        match first_err {
            Some(err) => Err(err),
            None => Ok(()),
        }
    }

    /// Close the archive, all filter layers, registered formats, and any
    /// internal [`ArchiveWriteDisk`] extractor (`archive_read_close`).
    pub fn close(&mut self) -> ArchiveResult<()> {
        self.base.check_magic(
            ArchiveMagic::Read,
            ArchiveState::ANY | ArchiveState::FATAL,
            "archive_read_close",
        )?;
        if self.base.state() == ArchiveState::CLOSED {
            return Ok(());
        }
        self.base.clear_error();
        self.base.set_state(ArchiveState::CLOSED);

        let mut worst_err: Option<ArchiveError> = None;

        if let Some(chain) = self.filter_chain.as_mut() {
            if let Err(err) = chain.close() {
                worst_err = Some(err);
            }
        }

        if let Err(err) = self.cleanup_formats() {
            if worst_err
                .as_ref()
                .is_none_or(|prev| err.status() < prev.status())
            {
                worst_err = Some(err);
            }
        }

        if let Some(mut ad) = self.extract_disk.take() {
            if let Err(err) = ad.close() {
                if worst_err
                    .as_ref()
                    .is_none_or(|prev| err.status() < prev.status())
                {
                    worst_err = Some(err);
                }
            }
        }

        if let Some(err) = worst_err {
            self.base.record_error(&err);
            return Err(err);
        }
        Ok(())
    }
}

impl Drop for ArchiveReader<'_> {
    fn drop(&mut self) {
        if self.base.state() != ArchiveState::CLOSED {
            let _ = self.close();
        } else if let Some(mut ad) = self.extract_disk.take() {
            let _ = ad.close();
        }
    }
}

impl HasArchiveBase for ArchiveReader<'_> {
    #[inline]
    fn archive_base(&self) -> &ArchiveBase {
        &self.base
    }

    #[inline]
    fn archive_base_mut(&mut self) -> &mut ArchiveBase {
        &mut self.base
    }
}

impl ArchiveMetadata for ArchiveReader<'_> {
    #[inline]
    fn archive_base(&self) -> &ArchiveBase {
        &self.base
    }

    fn filter_count(&self) -> usize {
        self.filter_chain
            .as_ref()
            .map_or(0, FilterChain::filter_count)
    }

    fn filter_bytes(&self, n: isize) -> i64 {
        let Ok(idx) = i32::try_from(n) else {
            return -1;
        };
        self.filter_chain
            .as_ref()
            .and_then(|c| c.filter_bytes(idx))
            .and_then(|v| i64::try_from(v).ok())
            .unwrap_or(-1)
    }

    fn filter_code(&self, n: isize) -> FilterCode {
        let Ok(idx) = i32::try_from(n) else {
            return FilterCode::None;
        };
        self.filter_chain
            .as_ref()
            .and_then(|c| c.filter_code(idx))
            .unwrap_or(FilterCode::None)
    }

    fn filter_name(&self, n: isize) -> &str {
        let Ok(idx) = i32::try_from(n) else {
            return "none";
        };
        self.filter_chain
            .as_ref()
            .and_then(|c| c.filter_name(idx))
            .unwrap_or("none")
    }
}

impl Read for ArchiveReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.read_data(buf).map_err(io::Error::from)
    }
}

// ---------------------------------------------------------------------------
// Unit tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::filters::gzip::GzipWriteFilter;
    use crate::filters::none::VecWriteSink;
    use crate::filters::traits::WriteFilter;

    /// Simple mock archive format for testing bidding, header/data state
    /// machine, sparse blocks, options, passphrases, and seeking.
    ///
    /// Wire format:
    /// - 4-byte magic `"MOCK"`
    /// - Repeated entries:
    ///   - 1-byte kind: `0` = EOF, `1` = normal entry, `2` = warn header,
    ///     `3` = failed header (with 4-byte body len to skip), `4` = sparse entry
    ///   - 2-byte big-endian name len + name bytes
    ///   - 4-byte big-endian payload len + payload bytes
    struct MockFormat {
        name: &'static str,
        magic: [u8; 4],
        bid_score: i32,
        seek_during_bid: bool,
        opt_flag: Option<String>,
        remaining: usize,
        offset: i64,
        sparse_mode: bool,
        sparse_emitted: bool,
        eof_trailing_offset: Option<i64>,
        encrypted: bool,
        last_passphrase: Option<String>,
        cleaned_up: bool,
    }

    impl MockFormat {
        fn new(name: &'static str, magic: [u8; 4], bid_score: i32) -> Self {
            Self {
                name,
                magic,
                bid_score,
                seek_during_bid: false,
                opt_flag: None,
                remaining: 0,
                offset: 0,
                sparse_mode: false,
                sparse_emitted: false,
                eof_trailing_offset: None,
                encrypted: false,
                last_passphrase: None,
                cleaned_up: false,
            }
        }
    }

    impl ReadFormat for MockFormat {
        fn name(&self) -> &str {
            self.name
        }

        fn bid(&mut self, ctx: &mut ReadContext<'_>, _best_bid: i32) -> ArchiveResult<i32> {
            if self.seek_during_bid && ctx.can_seek() {
                let _ = ctx.seek(0, SeekWhence::End)?;
                // Intentionally leave cursor away from 0 to verify engine resets to 0.
                return Ok(self.bid_score);
            }
            let Some(head) = ctx.peek_exact(4)? else {
                return Ok(0);
            };
            if head[..4] == self.magic {
                Ok(self.bid_score)
            } else {
                Ok(0)
            }
        }

        fn set_option(&mut self, key: &str, value: Option<&str>) -> ArchiveResult<OptionOutcome> {
            match key {
                "mode" => match value {
                    Some("bad") => Err(ArchiveError::failed(
                        ARCHIVE_ERRNO_MISC,
                        "Invalid mock mode",
                    )),
                    Some("fatal") => {
                        Err(ArchiveError::fatal(ARCHIVE_ERRNO_MISC, "Fatal mock option"))
                    }
                    Some(v) => {
                        self.opt_flag = Some(v.to_owned());
                        Ok(OptionOutcome::Ok)
                    }
                    None => {
                        self.opt_flag = None;
                        Ok(OptionOutcome::Ok)
                    }
                },
                "flag" => {
                    self.opt_flag = value.map(ToOwned::to_owned);
                    Ok(OptionOutcome::Ok)
                }
                _ => Ok(OptionOutcome::UnknownOption),
            }
        }

        fn read_header(
            &mut self,
            ctx: &mut ReadContext<'_>,
            entry: &mut ArchiveEntry,
        ) -> ArchiveResult<ArchiveStatus> {
            if ctx.position() == 0 {
                let mut m = [0u8; 4];
                ctx.read_exact(&mut m)?;
                if m != self.magic {
                    return Err(ArchiveError::file_format("Bad mock magic"));
                }
                ctx.set_format(FormatCode::TAR_USTAR, "mock archive");
            }

            let mut kind = [0u8; 1];
            let n = ctx.read_into(&mut kind)?;
            if n == 0 || kind[0] == 0 {
                return Ok(ArchiveStatus::Eof);
            }

            let mut name_len_buf = [0u8; 2];
            ctx.read_exact(&mut name_len_buf)?;
            let name_len = u16::from_be_bytes(name_len_buf) as usize;
            let mut name = vec![0u8; name_len];
            ctx.read_exact(&mut name)?;

            let mut data_len_buf = [0u8; 4];
            ctx.read_exact(&mut data_len_buf)?;
            let data_len = u32::from_be_bytes(data_len_buf) as usize;

            entry.set_pathname_bytes(&name);
            entry.set_filetype(crate::entry::AE_IFREG);
            entry.set_perm(0o644);
            self.remaining = data_len;
            self.offset = 0;
            self.sparse_mode = false;
            self.sparse_emitted = false;
            self.eof_trailing_offset = None;

            match kind[0] {
                1 => {
                    entry.set_size(data_len as i64);
                    Ok(ArchiveStatus::Ok)
                }
                2 => {
                    entry.set_size(data_len as i64);
                    ctx.set_error(ARCHIVE_ERRNO_FILE_FORMAT, "non-fatal header warning");
                    Ok(ArchiveStatus::Warn)
                }
                3 => {
                    // Bad header that still has `data_len` body bytes to skip in DATA_RECOVERY.
                    Err(ArchiveError::file_format_failed("corrupted entry header"))
                }
                4 => {
                    // Sparse entry: 10-byte leading hole, payload at offset 10,
                    // trailing hole up to offset 10 + data_len + 6.
                    self.sparse_mode = true;
                    self.offset = 10;
                    self.eof_trailing_offset = Some(10 + data_len as i64 + 6);
                    entry.set_size(10 + data_len as i64 + 6);
                    Ok(ArchiveStatus::Ok)
                }
                5 => {
                    // Encrypted entry: pull passphrase from context.
                    self.encrypted = true;
                    ctx.reset_passphrase();
                    self.last_passphrase = ctx.next_passphrase().map(ToOwned::to_owned);
                    entry.set_size(data_len as i64);
                    Ok(ArchiveStatus::Ok)
                }
                _ => Err(ArchiveError::file_format("unknown entry kind")),
            }
        }

        fn read_data(
            &mut self,
            ctx: &mut ReadContext<'_>,
            buf: &mut Vec<u8>,
        ) -> ArchiveResult<ReadDataStatus> {
            if self.remaining == 0 {
                let eof_off = self.eof_trailing_offset.unwrap_or(self.offset);
                return Ok(ReadDataStatus::Eof { offset: eof_off });
            }
            let want = self.remaining.min(8);
            if buf.len() < want {
                buf.resize(want, 0);
            }
            let n = ctx.read_into(&mut buf[..want])?;
            if n == 0 {
                return Err(ArchiveError::file_format("Truncated entry body"));
            }
            let off = self.offset;
            self.offset += n as i64;
            self.remaining -= n;
            Ok(ReadDataStatus::Data {
                offset: off,
                len: n,
            })
        }

        fn read_data_skip(&mut self, ctx: &mut ReadContext<'_>) -> ArchiveResult<ArchiveStatus> {
            if self.remaining > 0 {
                ctx.consume(self.remaining as u64)?;
                self.remaining = 0;
            }
            Ok(ArchiveStatus::Ok)
        }

        fn capabilities(&self) -> ReadFormatCaps {
            ReadFormatCaps::ENCRYPT_DATA
        }

        fn has_encrypted_entries(&self) -> EncryptionStatus {
            if self.encrypted {
                EncryptionStatus::Encrypted
            } else {
                EncryptionStatus::Unencrypted
            }
        }

        fn cleanup(&mut self) -> ArchiveResult<()> {
            self.cleaned_up = true;
            Ok(())
        }
    }

    struct MockFactory;

    impl ReadFormatFactory for MockFactory {
        fn name(&self) -> &'static str {
            "mock"
        }

        fn format_code(&self) -> FormatCode {
            FormatCode::TAR
        }

        fn create(&self) -> Box<dyn ReadFormat> {
            Box::new(MockFormat::new("mock", *b"MOCK", 32))
        }
    }

    fn build_mock_archive(entries: &[(u8, &str, &[u8])]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(b"MOCK");
        for &(kind, name, data) in entries {
            out.push(kind);
            out.extend_from_slice(&(name.len() as u16).to_be_bytes());
            out.extend_from_slice(name.as_bytes());
            out.extend_from_slice(&(data.len() as u32).to_be_bytes());
            out.extend_from_slice(data);
        }
        out.push(0); // EOF marker
        out
    }

    #[test]
    fn reader_bidding_and_streaming_lifecycle() {
        let data = build_mock_archive(&[
            (1, "hello.txt", b"Hello, streaming world!"),
            (2, "warn.txt", b"ignored payload"),
            (3, "bad.txt", b"skip-me-in-recovery"),
            (1, "after.txt", b"OK!"),
        ]);

        let mut reader = ArchiveReader::new();
        assert_eq!(reader.state(), ArchiveState::NEW);
        // Duplicate format registration returns Warn.
        assert_eq!(
            reader.register_format_factory(&MockFactory).unwrap(),
            ArchiveStatus::Ok
        );
        assert_eq!(
            reader.register_format_factory(&MockFactory).unwrap(),
            ArchiveStatus::Warn
        );
        // Lower-scoring competing bidder loses to higher-scoring MockFactory.
        reader
            .register_format(Box::new(MockFormat::new("weak", *b"MOCK", 10)))
            .unwrap();

        reader.open_memory(&data).unwrap();
        assert_eq!(reader.state(), ArchiveState::HEADER);
        assert_eq!(reader.filter_count(), 1);
        assert_eq!(reader.filter_code(0), FilterCode::None);
        assert_eq!(reader.filter_name(0), "none");
        assert!(reader.active_filter_names().is_empty());

        // Entry 1: normal read_data()
        let (e1, st1) = reader.next_header().unwrap().unwrap();
        assert_eq!(st1, ArchiveStatus::Ok);
        assert_eq!(e1.pathname(), Some("hello.txt"));
        assert_eq!(reader.state(), ArchiveState::DATA);
        assert_eq!(reader.format(), FormatCode::TAR_USTAR);
        assert_eq!(reader.format_name(), Some("mock archive"));
        assert_eq!(reader.file_count(), 1);
        assert_eq!(reader.entry_bytes_declared(), Some(23));

        let mut body = Vec::new();
        reader.read_to_end(&mut body).unwrap();
        assert_eq!(body, b"Hello, streaming world!");

        // Entry 2: warn header; don't read body -> next_header implicitly skips it.
        let (e2, st2) = reader.next_header().unwrap().unwrap();
        assert_eq!(st2, ArchiveStatus::Warn);
        assert_eq!(e2.pathname(), Some("warn.txt"));
        assert_eq!(reader.error_string(), Some("non-fatal header warning"));

        // Entry 3: failed header -> transitions to DATA_RECOVERY; read_data blocked.
        let err3 = reader.next_header().unwrap_err();
        assert_eq!(err3.status(), ArchiveStatus::Failed);
        assert_eq!(reader.state(), ArchiveState::DATA_RECOVERY);

        // Reading data in DATA_RECOVERY must fail with fatal state error? Wait:
        // let's test recovery directly first, and test bad-state on a separate reader!
        let (e4, st4) = reader.next_header().unwrap().unwrap();
        assert_eq!(st4, ArchiveStatus::Ok);
        assert_eq!(e4.pathname(), Some("after.txt"));
        let mut body4 = [0u8; 8];
        let n4 = reader.read_data(&mut body4).unwrap();
        assert_eq!(&body4[..n4], b"OK!");

        // EOF
        assert!(reader.next_header().unwrap().is_none());
        assert_eq!(reader.state(), ArchiveState::EOF);
        assert_eq!(reader.file_count(), 4);

        reader.close().unwrap();
        assert_eq!(reader.state(), ArchiveState::CLOSED);
        // Double close is idempotent.
        reader.close().unwrap();
    }

    #[test]
    fn sparse_zero_fill_and_trailing_holes_in_read_data_and_blocks() {
        let data = build_mock_archive(&[(4, "sparse.bin", b"ABCD")]);

        // Test via read_data (zero-fills leading 10 + trailing 6 zeros).
        let mut r1 = ArchiveReader::new();
        r1.register_format_factory(&MockFactory).unwrap();
        r1.open_memory(&data).unwrap();
        let (entry, _) = r1.next_header().unwrap().unwrap();
        assert_eq!(entry.size(), 20);

        // Read in small 3-byte chunks to exercise partial hole & data splitting.
        let mut out = Vec::new();
        let mut chunk = [0u8; 3];
        loop {
            let n = r1.read_data(&mut chunk).unwrap();
            if n == 0 {
                break;
            }
            out.extend_from_slice(&chunk[..n]);
        }
        let mut expected = vec![0u8; 10];
        expected.extend_from_slice(b"ABCD");
        expected.extend_from_slice(&[0u8; 6]);
        assert_eq!(out, expected);

        // Test via read_data_block (surfaces data at offset 10 + trailing hole at offset 20).
        let mut r2 = ArchiveReader::new();
        r2.register_format_factory(&MockFactory).unwrap();
        r2.open_memory(&data).unwrap();
        let _ = r2.next_header().unwrap().unwrap();
        let b1 = r2.read_data_block().unwrap().unwrap();
        assert_eq!(b1, (&b"ABCD"[..], 10));
        let b2 = r2.read_data_block().unwrap().unwrap();
        assert_eq!(b2, (&[][..], 20));
        assert!(r2.read_data_block().unwrap().is_none());
    }

    #[test]
    fn multi_layer_filter_chain_over_mock_format() {
        let raw = build_mock_archive(&[(1, "compressed.txt", b"gzipped payload")]);

        // Compress with gzip twice to test stacked filter layers!
        let compress_once = |input: &[u8]| -> Vec<u8> {
            let mut sink = VecWriteSink::new();
            let mut gz = GzipWriteFilter::new();
            gz.open(&mut sink).unwrap();
            gz.write(input, &mut sink).unwrap();
            gz.finish(&mut sink).unwrap();
            sink.into_inner()
        };
        let double_gz = compress_once(&compress_once(&raw));

        let mut reader = ArchiveReader::new();
        reader.support_filter_all().unwrap();
        reader.register_format_factory(&MockFactory).unwrap();
        reader.open_memory(&double_gz).unwrap();

        assert_eq!(reader.filter_count(), 3);
        assert_eq!(reader.active_filter_names(), vec!["gzip", "gzip"]);
        assert_eq!(reader.filter_code(0), FilterCode::Gzip);
        assert_eq!(reader.filter_code(1), FilterCode::Gzip);
        assert_eq!(reader.filter_code(2), FilterCode::None);
        assert_eq!(reader.filter_code(-1), FilterCode::None);

        let (entry, st) = reader.next_header().unwrap().unwrap();
        assert_eq!(st, ArchiveStatus::Ok);
        assert_eq!(entry.pathname(), Some("compressed.txt"));
        let mut body = Vec::new();
        reader.read_to_end(&mut body).unwrap();
        assert_eq!(body, b"gzipped payload");
        assert!(reader.position_uncompressed() > 0);
        assert!(reader.position_compressed() > 0);
    }

    #[test]
    fn bidder_seeking_resets_stream_position_to_zero() {
        let data = build_mock_archive(&[(1, "a.txt", b"123")]);

        let mut seeker = MockFormat::new("seeker", *b"XXXX", 5);
        seeker.seek_during_bid = true;

        let mut reader = ArchiveReader::new();
        reader.register_format(Box::new(seeker)).unwrap();
        reader.register_format_factory(&MockFactory).unwrap();
        reader.open_memory(&data).unwrap();

        let (entry, _) = reader.next_header().unwrap().unwrap();
        assert_eq!(entry.pathname(), Some("a.txt"));
    }

    #[test]
    fn forced_format_and_error_cases() {
        let data = build_mock_archive(&[(1, "x", b"y")]);

        // No formats registered -> fatal error
        let mut r_empty = ArchiveReader::new();
        let err = r_empty.open_memory(&data).unwrap_err();
        assert!(err.is_fatal());
        assert_eq!(err.message(), "No formats registered");
        assert_eq!(r_empty.state(), ArchiveState::FATAL);

        // Unrecognized format -> fatal error
        let mut r_unrec = ArchiveReader::new();
        r_unrec.register_format_factory(&MockFactory).unwrap();
        let err2 = r_unrec.open_memory(b"NOT_AN_ARCHIVE").unwrap_err();
        assert!(err2.is_fatal());
        assert_eq!(err2.message(), "Unrecognized archive format");

        // Forced format bypasses other bidders
        let mut r_forced = ArchiveReader::new();
        r_forced
            .set_format(Box::new(MockFormat::new("mock", *b"MOCK", 1)))
            .unwrap();
        r_forced.open_memory(&data).unwrap();
        let (entry, _) = r_forced.next_header().unwrap().unwrap();
        assert_eq!(entry.pathname(), Some("x"));

        // Forced format returning < 0 fails with "Registered format does not match"
        struct RejectFormat;
        impl ReadFormat for RejectFormat {
            fn name(&self) -> &str {
                "reject"
            }
            fn bid(&mut self, _: &mut ReadContext<'_>, _: i32) -> ArchiveResult<i32> {
                Ok(-1)
            }
            fn read_header(
                &mut self,
                _: &mut ReadContext<'_>,
                _: &mut ArchiveEntry,
            ) -> ArchiveResult<ArchiveStatus> {
                Ok(ArchiveStatus::Eof)
            }
            fn read_data(
                &mut self,
                _: &mut ReadContext<'_>,
                _: &mut Vec<u8>,
            ) -> ArchiveResult<ReadDataStatus> {
                Ok(ReadDataStatus::Eof { offset: 0 })
            }
        }
        let mut r_rej = ArchiveReader::new();
        r_rej.set_format(Box::new(RejectFormat)).unwrap();
        let err3 = r_rej.open_memory(&data).unwrap_err();
        assert!(err3.is_fatal());
        assert_eq!(err3.message(), "Registered format does not match");
    }

    #[test]
    fn options_dispatch_matches_libarchive_semantics() {
        let mut reader = ArchiveReader::new();
        reader.register_format_factory(&MockFactory).unwrap();

        // Valid qualified and unqualified options
        assert_eq!(
            reader.set_options(Some("mock:mode=fast,!flag")).unwrap(),
            ArchiveStatus::Ok
        );

        // Unknown module fails unless __ignore_wrong_module_name__ is present
        let err = reader.set_options(Some("unknown:foo=1")).unwrap_err();
        assert_eq!(err.message(), "Unknown module name: `unknown'");

        assert_eq!(
            reader
                .set_options(Some("__ignore_wrong_module_name__,unknown:foo=1,mock:flag"))
                .unwrap(),
            ArchiveStatus::Ok
        );

        // Unknown option fails with Undefined option
        let err = reader
            .set_option(Some("mock"), Some("bogus"), Some("1"))
            .unwrap_err();
        assert_eq!(err.message(), "Undefined option: `mock:bogus=1'");

        // Filter option always fails as unknown module/option on read side
        let err = reader
            .set_filter_option(Some("gzip"), Some("level"), Some("9"))
            .unwrap_err();
        assert_eq!(err.message(), "Unknown module name: `gzip'");

        // Invalid value for qualified option fails immediately with format's error
        let err = reader.set_options(Some("mock:mode=bad")).unwrap_err();
        assert_eq!(err.status(), ArchiveStatus::Failed);
        assert_eq!(err.message(), "Invalid mock mode");

        // Fatal option marks archive FATAL
        let err = reader.set_options(Some("mock:mode=fatal")).unwrap_err();
        assert!(err.is_fatal());
        assert_eq!(reader.state(), ArchiveState::FATAL);
    }

    #[test]
    fn passphrase_queue_rotation_and_callback() {
        let mut store = PassphraseStore::new();
        assert!(store.add("").is_err());
        store.add("first").unwrap();
        store.add("second").unwrap();
        store.add("third").unwrap();

        let mut cb_calls = 0usize;
        store.set_callback(move || {
            cb_calls += 1;
            if cb_calls == 1 {
                Some("from-cb".to_owned())
            } else {
                None
            }
        });

        // Entry 1: "first" fails, "second" succeeds -> "second" stays at head!
        store.reset_passphrase();
        assert_eq!(store.next_passphrase(), Some("first"));
        assert_eq!(store.next_passphrase(), Some("second"));

        // Entry 2: "second" is tried first!
        store.reset_passphrase();
        assert_eq!(store.next_passphrase(), Some("second"));
        assert_eq!(store.next_passphrase(), Some("third"));
        assert_eq!(store.next_passphrase(), Some("first"));
        // All 3 failed -> callback invoked and inserted at head
        assert_eq!(store.next_passphrase(), Some("from-cb"));
        // Exhausted callback returns None
        assert_eq!(store.next_passphrase(), None);

        // Entry 3: "from-cb" is now in the queue (rotated after failing) and still cached
        store.reset_passphrase();
        let mut seen = Vec::new();
        while let Some(p) = store.next_passphrase() {
            seen.push(p.to_owned());
        }
        assert_eq!(seen.len(), 4);
        assert!(seen.contains(&"from-cb".to_owned()));
    }

    #[test]
    fn encrypted_entry_capabilities_and_passphrase_integration() {
        let data = build_mock_archive(&[(5, "secret.txt", b"hidden")]);
        let mut reader = ArchiveReader::new();
        reader.register_format_factory(&MockFactory).unwrap();
        assert!(reader.add_passphrase("").is_err());
        reader.add_passphrase("hunter2").unwrap();
        reader.open_memory(&data).unwrap();

        assert_eq!(reader.format_capabilities(), ReadFormatCaps::ENCRYPT_DATA);
        assert_eq!(
            reader.has_encrypted_entries(),
            EncryptionStatus::Unencrypted
        );

        let (entry, _) = reader.next_header().unwrap().unwrap();
        assert_eq!(entry.pathname(), Some("secret.txt"));
        assert_eq!(reader.has_encrypted_entries(), EncryptionStatus::Encrypted);
    }

    #[test]
    fn data_recovery_blocks_read_data_and_out_of_order_sparse_returns_retry() {
        // 1. DATA_RECOVERY blocks read_data() and transitions to FATAL.
        let data = build_mock_archive(&[(3, "bad.txt", b"payload")]);
        let mut r = ArchiveReader::new();
        r.register_format_factory(&MockFactory).unwrap();
        r.open_memory(&data).unwrap();
        assert_eq!(r.next_header().unwrap_err().status(), ArchiveStatus::Failed);
        assert_eq!(r.state(), ArchiveState::DATA_RECOVERY);
        let mut buf = [0u8; 4];
        let state_err = r.read_data(&mut buf).unwrap_err();
        assert!(state_err.is_fatal());
        assert_eq!(r.state(), ArchiveState::FATAL);

        // 2. Out-of-order sparse blocks return Retry in read_data().
        struct OutOfOrderFormat {
            step: usize,
        }
        impl ReadFormat for OutOfOrderFormat {
            fn name(&self) -> &str {
                "ooo"
            }
            fn bid(&mut self, _: &mut ReadContext<'_>, _: i32) -> ArchiveResult<i32> {
                Ok(50)
            }
            fn read_header(
                &mut self,
                _: &mut ReadContext<'_>,
                entry: &mut ArchiveEntry,
            ) -> ArchiveResult<ArchiveStatus> {
                if self.step > 0 {
                    return Ok(ArchiveStatus::Eof);
                }
                entry.set_pathname("ooo.bin");
                Ok(ArchiveStatus::Ok)
            }
            fn read_data(
                &mut self,
                _: &mut ReadContext<'_>,
                buf: &mut Vec<u8>,
            ) -> ArchiveResult<ReadDataStatus> {
                self.step += 1;
                match self.step {
                    1 => {
                        buf.clear();
                        buf.extend_from_slice(b"ABCD");
                        Ok(ReadDataStatus::Data { offset: 10, len: 4 })
                    }
                    2 => {
                        buf.clear();
                        buf.extend_from_slice(b"XY");
                        Ok(ReadDataStatus::Data { offset: 5, len: 2 })
                    }
                    _ => Ok(ReadDataStatus::Eof { offset: 14 }),
                }
            }
            fn seek_data(
                &mut self,
                _: &mut ReadContext<'_>,
                offset: i64,
                _: SeekWhence,
            ) -> ArchiveResult<i64> {
                Ok(offset)
            }
        }

        let mut r2 = ArchiveReader::new();
        r2.register_format(Box::new(OutOfOrderFormat { step: 0 }))
            .unwrap();
        r2.open_memory(b"x").unwrap();
        let (entry_ref, _) = r2.next_header_ref().unwrap().unwrap();
        assert_eq!(entry_ref.pathname(), Some("ooo.bin"));
        assert_eq!(r2.header_position().unwrap(), 0);
        let mut first = [0u8; 14];
        assert_eq!(r2.read_data(&mut first).unwrap(), 14);
        assert_eq!(&first[10..14], b"ABCD");
        let mut second = [0u8; 4];
        let ooo_err = r2.read_data(&mut second).unwrap_err();
        assert_eq!(ooo_err.status(), ArchiveStatus::Retry);
        assert!(ooo_err.message().contains("out-of-order"));
        // seek_data updates offsets cleanly
        assert_eq!(r2.seek_data(14, SeekWhence::Start).unwrap(), 14);
    }

    #[test]
    fn append_filter_by_code_and_filter_header_metadata() {
        let raw = build_mock_archive(&[(1, "inner.txt", b"hello")]);
        let mut sink = VecWriteSink::new();
        let mut gz = GzipWriteFilter::new();
        gz.open(&mut sink).unwrap();
        gz.write(&raw, &mut sink).unwrap();
        gz.finish(&mut sink).unwrap();
        let gz_bytes = sink.into_inner();

        let mut reader = ArchiveReader::new();
        assert_eq!(
            reader.append_filter_by_code(FilterCode::Gzip).unwrap(),
            ArchiveStatus::Ok
        );
        reader.register_format_factory(&MockFactory).unwrap();
        reader.open_memory(&gz_bytes).unwrap();
        assert_eq!(reader.active_filter_codes(), vec![FilterCode::Gzip]);
        let (entry, _) = reader.next_header().unwrap().unwrap();
        assert_eq!(entry.pathname(), Some("inner.txt"));
    }

    #[test]
    fn read_data_handles_eof_offset_less_than_output_and_prevents_reentry() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;

        struct ZeroOffsetEofFormat {
            emitted_data: bool,
            eof_offset: i64,
            eof_calls: Arc<AtomicUsize>,
        }

        impl ReadFormat for ZeroOffsetEofFormat {
            fn name(&self) -> &str {
                "zero-eof"
            }

            fn bid(&mut self, _: &mut ReadContext<'_>, _: i32) -> ArchiveResult<i32> {
                Ok(50)
            }

            fn read_header(
                &mut self,
                _: &mut ReadContext<'_>,
                entry: &mut ArchiveEntry,
            ) -> ArchiveResult<ArchiveStatus> {
                if self.emitted_data {
                    return Ok(ArchiveStatus::Eof);
                }
                entry.set_pathname("file.bin");
                Ok(ArchiveStatus::Ok)
            }

            fn read_data(
                &mut self,
                _: &mut ReadContext<'_>,
                buf: &mut Vec<u8>,
            ) -> ArchiveResult<ReadDataStatus> {
                if !self.emitted_data {
                    self.emitted_data = true;
                    buf.clear();
                    buf.extend_from_slice(b"hello");
                    return Ok(ReadDataStatus::Data { offset: 0, len: 5 });
                }
                self.eof_calls.fetch_add(1, Ordering::Relaxed);
                Ok(ReadDataStatus::Eof {
                    offset: self.eof_offset,
                })
            }
        }

        // 1. Format returning Eof { offset: 0 } after yielding 5 bytes must return EOF
        // cleanly without Retry and without calling read_data() again after EOF.
        let eof_calls_1 = Arc::new(AtomicUsize::new(0));
        let mut r1 = ArchiveReader::new();
        r1.register_format(Box::new(ZeroOffsetEofFormat {
            emitted_data: false,
            eof_offset: 0,
            eof_calls: Arc::clone(&eof_calls_1),
        }))
        .unwrap();
        r1.open_memory(b"x").unwrap();
        let _ = r1.next_header().unwrap().unwrap();
        let mut buf = [0u8; 16];
        assert_eq!(r1.read_data(&mut buf).unwrap(), 5);
        assert_eq!(&buf[..5], b"hello");
        assert_eq!(r1.read_data(&mut buf).unwrap(), 0);
        assert_eq!(r1.read_data(&mut buf).unwrap(), 0);
        assert_eq!(eof_calls_1.load(Ordering::Relaxed), 1);

        // 2. Trailing sparse hole filled across exact-sized caller buffers must not
        // re-invoke fmt.read_data() after EOF.
        let eof_calls_2 = Arc::new(AtomicUsize::new(0));
        let mut r2 = ArchiveReader::new();
        r2.register_format(Box::new(ZeroOffsetEofFormat {
            emitted_data: false,
            eof_offset: 9,
            eof_calls: Arc::clone(&eof_calls_2),
        }))
        .unwrap();
        r2.open_memory(b"x").unwrap();
        let _ = r2.next_header().unwrap().unwrap();
        let mut exact = [0u8; 9];
        assert_eq!(r2.read_data(&mut exact).unwrap(), 9);
        assert_eq!(&exact, b"hello\0\0\0\0");
        assert_eq!(r2.read_data(&mut exact).unwrap(), 0);
        assert_eq!(eof_calls_2.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn bidder_nonfatal_error_after_seek_still_rewinds_to_zero() {
        struct SeekThenFailBidder;

        impl ReadFormat for SeekThenFailBidder {
            fn name(&self) -> &str {
                "seek-then-fail"
            }

            fn bid(&mut self, ctx: &mut ReadContext<'_>, _best_bid: i32) -> ArchiveResult<i32> {
                assert!(ctx.can_seek());
                let end = ctx.seek(0, SeekWhence::End)?;
                assert!(end > 0);
                Err(ArchiveError::failed(
                    ARCHIVE_ERRNO_MISC,
                    "non-fatal bid failure after seeking to EOF",
                ))
            }

            fn read_header(
                &mut self,
                _: &mut ReadContext<'_>,
                _: &mut ArchiveEntry,
            ) -> ArchiveResult<ArchiveStatus> {
                Ok(ArchiveStatus::Eof)
            }

            fn read_data(
                &mut self,
                _: &mut ReadContext<'_>,
                _: &mut Vec<u8>,
            ) -> ArchiveResult<ReadDataStatus> {
                Ok(ReadDataStatus::Eof { offset: 0 })
            }
        }

        let data = build_mock_archive(&[(1, "rewound.txt", b"payload")]);
        let mut reader = ArchiveReader::new();
        reader
            .register_format(Box::new(SeekThenFailBidder))
            .unwrap();
        reader.register_format_factory(&MockFactory).unwrap();
        reader.open_memory(&data).unwrap();

        let (entry, _) = reader.next_header().unwrap().unwrap();
        assert_eq!(entry.pathname(), Some("rewound.txt"));
        let mut out = Vec::new();
        reader.read_to_end(&mut out).unwrap();
        assert_eq!(out, b"payload");
    }

    #[test]
    fn read_data_skip_failed_and_err_retry_honor_result_contract() {
        #[derive(Clone, Copy)]
        enum SkipBehavior {
            OkFailedWithMsg,
            OkFailedNoMsg,
            ErrFailed,
            ErrWarn,
        }

        #[derive(Clone, Copy)]
        enum SecondHeaderBehavior {
            Ok,
            Warn,
            OkRetry,
            ErrRetry,
            Eof,
        }

        struct SkipBehaviorFormat {
            step: usize,
            skip: SkipBehavior,
            second: SecondHeaderBehavior,
        }

        impl ReadFormat for SkipBehaviorFormat {
            fn name(&self) -> &str {
                "skip-behavior"
            }

            fn bid(&mut self, _: &mut ReadContext<'_>, _: i32) -> ArchiveResult<i32> {
                Ok(50)
            }

            fn read_header(
                &mut self,
                ctx: &mut ReadContext<'_>,
                entry: &mut ArchiveEntry,
            ) -> ArchiveResult<ArchiveStatus> {
                self.step += 1;
                if self.step == 1 {
                    entry.set_pathname("first.txt");
                    entry.set_size(4);
                    return Ok(ArchiveStatus::Ok);
                }
                entry.set_pathname("second.txt");
                match self.second {
                    SecondHeaderBehavior::Ok => Ok(ArchiveStatus::Ok),
                    SecondHeaderBehavior::Warn => {
                        ctx.set_error(ARCHIVE_ERRNO_FILE_FORMAT, "header warning");
                        Ok(ArchiveStatus::Warn)
                    }
                    SecondHeaderBehavior::OkRetry => Ok(ArchiveStatus::Retry),
                    SecondHeaderBehavior::ErrRetry => {
                        Err(ArchiveError::retry(ARCHIVE_ERRNO_MISC, "header retry"))
                    }
                    SecondHeaderBehavior::Eof => Ok(ArchiveStatus::Eof),
                }
            }

            fn read_data(
                &mut self,
                _: &mut ReadContext<'_>,
                _: &mut Vec<u8>,
            ) -> ArchiveResult<ReadDataStatus> {
                Ok(ReadDataStatus::Eof { offset: 0 })
            }

            fn read_data_skip(
                &mut self,
                ctx: &mut ReadContext<'_>,
            ) -> ArchiveResult<ArchiveStatus> {
                match self.skip {
                    SkipBehavior::OkFailedWithMsg => {
                        ctx.set_error(ARCHIVE_ERRNO_FILE_FORMAT, "skip failed with msg");
                        Ok(ArchiveStatus::Failed)
                    }
                    SkipBehavior::OkFailedNoMsg => Ok(ArchiveStatus::Failed),
                    SkipBehavior::ErrFailed => Err(ArchiveError::failed(
                        ARCHIVE_ERRNO_FILE_FORMAT,
                        "skip failed err",
                    )),
                    SkipBehavior::ErrWarn => Err(ArchiveError::warn(
                        ARCHIVE_ERRNO_FILE_FORMAT,
                        "skip warn err",
                    )),
                }
            }
        }

        // 1. Direct read_data_skip converts Ok(ArchiveStatus::Failed) -> Err(Failed), state HEADER.
        for (skip, expected_errno, expected_msg) in [
            (
                SkipBehavior::OkFailedWithMsg,
                ARCHIVE_ERRNO_FILE_FORMAT,
                "skip failed with msg",
            ),
            (
                SkipBehavior::OkFailedNoMsg,
                ARCHIVE_ERRNO_MISC,
                "Failed to skip entry data",
            ),
        ] {
            let mut r = ArchiveReader::new();
            r.register_format(Box::new(SkipBehaviorFormat {
                step: 0,
                skip,
                second: SecondHeaderBehavior::Eof,
            }))
            .unwrap();
            r.open_memory(b"x").unwrap();
            let _ = r.next_header().unwrap().unwrap();
            let err = r.read_data_skip().unwrap_err();
            assert_eq!(err.status(), ArchiveStatus::Failed);
            assert_eq!(err.errno(), expected_errno);
            assert_eq!(err.message(), expected_msg);
            assert_eq!(r.state(), ArchiveState::HEADER);
            assert_eq!(r.errno(), expected_errno);
            assert_eq!(r.error_string(), Some(expected_msg));
        }

        // 2. Implicit skip Ok(ArchiveStatus::Failed) in next_header / next_header_ref
        // must return Err(Failed) for Ok/Warn/OkRetry/ErrRetry, and Ok(None) for Eof.
        for (second, expected_state) in [
            (SecondHeaderBehavior::Ok, ArchiveState::DATA),
            (SecondHeaderBehavior::Warn, ArchiveState::DATA),
            (SecondHeaderBehavior::OkRetry, ArchiveState::HEADER),
            (SecondHeaderBehavior::ErrRetry, ArchiveState::HEADER),
        ] {
            let mut r = ArchiveReader::new();
            r.register_format(Box::new(SkipBehaviorFormat {
                step: 0,
                skip: SkipBehavior::OkFailedWithMsg,
                second,
            }))
            .unwrap();
            r.open_memory(b"x").unwrap();
            let _ = r.next_header().unwrap().unwrap();
            let err = r.next_header().unwrap_err();
            assert_eq!(err.status(), ArchiveStatus::Failed);
            assert_eq!(err.message(), "skip failed with msg");
            assert_eq!(r.state(), expected_state);
            assert_eq!(r.error_string(), Some("skip failed with msg"));
        }

        // next_header_ref also returns Err(Failed) rather than Ok(Some((_, Failed))).
        {
            let mut r = ArchiveReader::new();
            r.register_format(Box::new(SkipBehaviorFormat {
                step: 0,
                skip: SkipBehavior::OkFailedWithMsg,
                second: SecondHeaderBehavior::Ok,
            }))
            .unwrap();
            r.open_memory(b"x").unwrap();
            let _ = r.next_header_ref().unwrap().unwrap();
            let err = r.next_header_ref().unwrap_err();
            assert_eq!(err.status(), ArchiveStatus::Failed);
            assert_eq!(err.message(), "skip failed with msg");
        }

        // EOF always wins over non-fatal skip failure.
        {
            let mut r = ArchiveReader::new();
            r.register_format(Box::new(SkipBehaviorFormat {
                step: 0,
                skip: SkipBehavior::OkFailedWithMsg,
                second: SecondHeaderBehavior::Eof,
            }))
            .unwrap();
            r.open_memory(b"x").unwrap();
            let _ = r.next_header().unwrap().unwrap();
            assert!(r.next_header().unwrap().is_none());
            assert_eq!(r.state(), ArchiveState::EOF);
        }

        // 3. Implicit skip Err(Failed) followed by read_header Err(Retry) returns Err(skip_error).
        {
            let mut r = ArchiveReader::new();
            r.register_format(Box::new(SkipBehaviorFormat {
                step: 0,
                skip: SkipBehavior::ErrFailed,
                second: SecondHeaderBehavior::ErrRetry,
            }))
            .unwrap();
            r.open_memory(b"x").unwrap();
            let _ = r.next_header().unwrap().unwrap();
            let err = r.next_header().unwrap_err();
            assert_eq!(err.status(), ArchiveStatus::Failed);
            assert_eq!(err.message(), "skip failed err");
            assert_eq!(r.state(), ArchiveState::HEADER);
            assert_eq!(r.error_string(), Some("skip failed err"));
        }

        // 4. Implicit skip Err(Warn) followed by Ok or Err(Retry) returns Ok(Warn).
        for second in [SecondHeaderBehavior::Ok, SecondHeaderBehavior::ErrRetry] {
            let mut r = ArchiveReader::new();
            r.register_format(Box::new(SkipBehaviorFormat {
                step: 0,
                skip: SkipBehavior::ErrWarn,
                second,
            }))
            .unwrap();
            r.open_memory(b"x").unwrap();
            let _ = r.next_header().unwrap().unwrap();
            let (_, st) = r.next_header().unwrap().unwrap();
            assert_eq!(st, ArchiveStatus::Warn);
        }
    }

    #[test]
    fn register_format_deduplicates_by_handler_identity_not_option_name() {
        use std::sync::{Arc, Mutex};

        struct SharedNameStreamable {
            seen_opt: Arc<Mutex<Option<String>>>,
        }

        impl ReadFormat for SharedNameStreamable {
            fn name(&self) -> &str {
                "zip"
            }

            fn bid(&mut self, ctx: &mut ReadContext<'_>, _best_bid: i32) -> ArchiveResult<i32> {
                let Some(head) = ctx.peek_exact(2)? else {
                    return Ok(0);
                };
                Ok(if head.starts_with(b"PK") { 29 } else { 0 })
            }

            fn set_option(
                &mut self,
                key: &str,
                value: Option<&str>,
            ) -> ArchiveResult<OptionOutcome> {
                if key == "hdrcharset" {
                    *self.seen_opt.lock().unwrap() = value.map(ToOwned::to_owned);
                    return Ok(OptionOutcome::Ok);
                }
                Ok(OptionOutcome::UnknownOption)
            }

            fn read_header(
                &mut self,
                ctx: &mut ReadContext<'_>,
                entry: &mut ArchiveEntry,
            ) -> ArchiveResult<ArchiveStatus> {
                if ctx.file_count() > 0 {
                    return Ok(ArchiveStatus::Eof);
                }
                entry.set_pathname("streamable.txt");
                Ok(ArchiveStatus::Ok)
            }

            fn read_data(
                &mut self,
                _: &mut ReadContext<'_>,
                _: &mut Vec<u8>,
            ) -> ArchiveResult<ReadDataStatus> {
                Ok(ReadDataStatus::Eof { offset: 0 })
            }
        }

        struct SharedNameSeekable {
            seen_opt: Arc<Mutex<Option<String>>>,
        }

        impl ReadFormat for SharedNameSeekable {
            fn name(&self) -> &str {
                "zip"
            }

            fn bid(&mut self, ctx: &mut ReadContext<'_>, _best_bid: i32) -> ArchiveResult<i32> {
                if !ctx.can_seek() {
                    return Ok(0);
                }
                let Some(head) = ctx.peek_exact(2)? else {
                    return Ok(0);
                };
                Ok(if head.starts_with(b"PK") { 32 } else { 0 })
            }

            fn set_option(
                &mut self,
                key: &str,
                value: Option<&str>,
            ) -> ArchiveResult<OptionOutcome> {
                if key == "hdrcharset" {
                    *self.seen_opt.lock().unwrap() = value.map(ToOwned::to_owned);
                    return Ok(OptionOutcome::Ok);
                }
                Ok(OptionOutcome::UnknownOption)
            }

            fn read_header(
                &mut self,
                ctx: &mut ReadContext<'_>,
                entry: &mut ArchiveEntry,
            ) -> ArchiveResult<ArchiveStatus> {
                if ctx.file_count() > 0 {
                    return Ok(ArchiveStatus::Eof);
                }
                entry.set_pathname("seekable.txt");
                Ok(ArchiveStatus::Ok)
            }

            fn read_data(
                &mut self,
                _: &mut ReadContext<'_>,
                _: &mut Vec<u8>,
            ) -> ArchiveResult<ReadDataStatus> {
                Ok(ReadDataStatus::Eof { offset: 0 })
            }
        }

        // 1. Two distinct concrete ReadFormat types sharing option module name "zip"
        // both register cleanly, receive shared "zip:*" options, and reject repeats.
        let stream_opt = Arc::new(Mutex::new(None));
        let seek_opt = Arc::new(Mutex::new(None));
        let mut reader = ArchiveReader::new();

        assert_eq!(
            reader
                .register_format(Box::new(SharedNameStreamable {
                    seen_opt: Arc::clone(&stream_opt),
                }))
                .unwrap(),
            ArchiveStatus::Ok
        );
        assert_eq!(
            reader
                .register_format(Box::new(SharedNameSeekable {
                    seen_opt: Arc::clone(&seek_opt),
                }))
                .unwrap(),
            ArchiveStatus::Ok
        );
        // Re-registering either concrete handler returns Warn.
        assert_eq!(
            reader
                .register_format(Box::new(SharedNameStreamable {
                    seen_opt: Arc::new(Mutex::new(None)),
                }))
                .unwrap(),
            ArchiveStatus::Warn
        );
        assert_eq!(
            reader
                .register_format(Box::new(SharedNameSeekable {
                    seen_opt: Arc::new(Mutex::new(None)),
                }))
                .unwrap(),
            ArchiveStatus::Warn
        );

        assert_eq!(
            reader.set_options(Some("zip:hdrcharset=UTF-8")).unwrap(),
            ArchiveStatus::Ok
        );
        assert_eq!(stream_opt.lock().unwrap().as_deref(), Some("UTF-8"));
        assert_eq!(seek_opt.lock().unwrap().as_deref(), Some("UTF-8"));

        // Seekable memory stream picks the higher-bidding seekable handler.
        reader.open_memory(b"PK\x03\x04").unwrap();
        let (entry, _) = reader.next_header().unwrap().unwrap();
        assert_eq!(entry.pathname(), Some("seekable.txt"));

        // Non-seekable stream falls back to the streamable handler.
        let mut non_seek_reader = ArchiveReader::new();
        non_seek_reader
            .register_format(Box::new(SharedNameStreamable {
                seen_opt: Arc::new(Mutex::new(None)),
            }))
            .unwrap();
        non_seek_reader
            .register_format(Box::new(SharedNameSeekable {
                seen_opt: Arc::new(Mutex::new(None)),
            }))
            .unwrap();
        let cursor = std::io::Cursor::new(&b"PK\x03\x04"[..]);
        non_seek_reader
            .open_source(Box::new(crate::filters::none::IoReadSource::new(cursor)))
            .unwrap();
        let (entry2, _) = non_seek_reader.next_header().unwrap().unwrap();
        assert_eq!(entry2.pathname(), Some("streamable.txt"));

        // 2. A single parameterized ReadFormat type can also register multiple
        // handlers under one option module name by overriding registration_id().
        struct ParameterizedSharedName {
            reg_id: &'static str,
            seen_opt: Arc<Mutex<Option<String>>>,
        }

        impl ReadFormat for ParameterizedSharedName {
            fn name(&self) -> &str {
                "zip"
            }

            fn registration_id(&self) -> &str {
                self.reg_id
            }

            fn bid(&mut self, _: &mut ReadContext<'_>, _: i32) -> ArchiveResult<i32> {
                Ok(10)
            }

            fn set_option(
                &mut self,
                key: &str,
                value: Option<&str>,
            ) -> ArchiveResult<OptionOutcome> {
                if key == "ignorecrc32" {
                    *self.seen_opt.lock().unwrap() = Some(value.unwrap_or("1").to_owned());
                    return Ok(OptionOutcome::Ok);
                }
                Ok(OptionOutcome::UnknownOption)
            }

            fn read_header(
                &mut self,
                _: &mut ReadContext<'_>,
                _: &mut ArchiveEntry,
            ) -> ArchiveResult<ArchiveStatus> {
                Ok(ArchiveStatus::Eof)
            }

            fn read_data(
                &mut self,
                _: &mut ReadContext<'_>,
                _: &mut Vec<u8>,
            ) -> ArchiveResult<ReadDataStatus> {
                Ok(ReadDataStatus::Eof { offset: 0 })
            }
        }

        let opt_a = Arc::new(Mutex::new(None));
        let opt_b = Arc::new(Mutex::new(None));
        let mut r_param = ArchiveReader::new();
        assert_eq!(
            r_param
                .register_format(Box::new(ParameterizedSharedName {
                    reg_id: "zip_streamable",
                    seen_opt: Arc::clone(&opt_a),
                }))
                .unwrap(),
            ArchiveStatus::Ok
        );
        assert_eq!(
            r_param
                .register_format(Box::new(ParameterizedSharedName {
                    reg_id: "zip_seekable",
                    seen_opt: Arc::clone(&opt_b),
                }))
                .unwrap(),
            ArchiveStatus::Ok
        );
        assert_eq!(
            r_param
                .register_format(Box::new(ParameterizedSharedName {
                    reg_id: "zip_streamable",
                    seen_opt: Arc::new(Mutex::new(None)),
                }))
                .unwrap(),
            ArchiveStatus::Warn
        );
        assert_eq!(
            r_param.set_options(Some("zip:ignorecrc32=1")).unwrap(),
            ArchiveStatus::Ok
        );
        assert_eq!(opt_a.lock().unwrap().as_deref(), Some("1"));
        assert_eq!(opt_b.lock().unwrap().as_deref(), Some("1"));
    }
}
