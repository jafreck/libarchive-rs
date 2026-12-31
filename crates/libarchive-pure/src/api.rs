//! Ergonomic, idiomatic Rust streaming API over the `libarchive-pure` engine.
//!
//! Provides:
//! - [`Reader`] and [`ReaderBuilder`] for streaming archive reading with
//!   [`Entry`] (implementing [`std::io::Read`]), [`Entries`] (implementing
//!   [`Iterator`]), and safe TOCTOU-free [`Reader::extract_to`] /
//!   [`Reader::extract_all`].
//! - [`Writer`] and [`WriterBuilder`] for streaming archive creation with
//!   [`EntryWriter`] (implementing [`std::io::Write`]) and one-call helpers
//!   ([`Writer::append_bytes`], [`Writer::append_entry`],
//!   [`Writer::append_reader`], [`Writer::append_file`], [`Writer::append_dir`],
//!   [`Writer::append_dir_all`], [`Writer::append_symlink`],
//!   [`Writer::append_hardlink`]).

use std::fmt;
use std::fs::File;
use std::io::{self, Read, Seek, Write};
use std::ops::Deref;
use std::os::fd::AsFd;
use std::path::Path;

use crate::core::codes::{ExtractFlags, FilterCode, FormatCode};
use crate::core::error::{ArchiveError, ArchiveResult, ArchiveStatus};
use crate::disk::lookup::ReadLookupTable;
use crate::disk::read_entry::{entry_from_file, EntryFromFileOptions};
use crate::disk::write_disk::ArchiveWriteDisk;
use crate::engine::{ArchiveReader, ArchiveWriter, FilterLimits, OpenOptions};
use crate::entry::ArchiveEntry;
use crate::ext::write_set_format_filter_by_ext;
use crate::read_formats::{read_set_format, support_format_all, support_format_by_code};
use crate::write_formats::{write_set_format, write_set_format_by_name};

/// Default block size used when opening files by path (10 KiB, matching tar/libarchive).
const DEFAULT_OPEN_BLOCK_SIZE: usize = 10_240;

/// Streaming buffer size used by [`Writer::append_reader`] and [`Writer::append_file`].
const STREAM_COPY_BUF_SIZE: usize = 64 * 1024;

// ===========================================================================
// ReaderBuilder & Reader
// ===========================================================================

enum ReadFormatSpec {
    All { include_raw: bool },
    Supported(Vec<FormatCode>),
    Forced(FormatCode),
}

enum ReadFilterSpec {
    All,
    Selected(Vec<FilterCode>),
}

/// Builder for configuring and opening a streaming [`Reader`].
///
/// By default, enables all compiled-in archive formats (except `raw`) and all
/// decompression filters.
#[must_use = "builders do nothing unless opened via .open(), .from_bytes(), etc."]
pub struct ReaderBuilder<'a> {
    format: ReadFormatSpec,
    filters: ReadFilterSpec,
    limits: Option<FilterLimits>,
    block_size: usize,
    passphrases: Vec<String>,
    passphrase_cb: Option<Box<dyn FnMut() -> Option<String> + Send + 'a>>,
    options: Vec<(Option<String>, String, Option<String>)>,
    raw_options: Vec<String>,
}

impl Default for ReaderBuilder<'_> {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for ReaderBuilder<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReaderBuilder")
            .field("block_size", &self.block_size)
            .field("has_limits", &self.limits.is_some())
            .field("passphrase_count", &self.passphrases.len())
            .field("has_passphrase_callback", &self.passphrase_cb.is_some())
            .finish()
    }
}

impl<'a> ReaderBuilder<'a> {
    /// Create a new builder with default auto-detection (all formats and filters).
    pub fn new() -> Self {
        Self {
            format: ReadFormatSpec::All { include_raw: false },
            filters: ReadFilterSpec::All,
            limits: None,
            block_size: DEFAULT_OPEN_BLOCK_SIZE,
            passphrases: Vec::new(),
            passphrase_cb: None,
            options: Vec::new(),
            raw_options: Vec::new(),
        }
    }

    /// Force a specific archive format, bypassing format auto-detection.
    pub fn format(mut self, code: FormatCode) -> Self {
        self.format = ReadFormatSpec::Forced(code);
        self
    }

    /// Restrict auto-detection to one or more explicitly enabled formats.
    ///
    /// Calling this multiple times adds each format to the candidate set.
    pub fn support_format(mut self, code: FormatCode) -> Self {
        match &mut self.format {
            ReadFormatSpec::Supported(list) => list.push(code),
            _ => self.format = ReadFormatSpec::Supported(vec![code]),
        }
        self
    }

    /// Enable the raw pass-through format alongside standard formats.
    ///
    /// Requires the `cpio-ar` Cargo feature.
    #[cfg(feature = "cpio-ar")]
    pub fn support_raw(mut self) -> Self {
        match &mut self.format {
            ReadFormatSpec::All { include_raw } => *include_raw = true,
            ReadFormatSpec::Supported(list) => list.push(FormatCode::RAW),
            ReadFormatSpec::Forced(_) => {
                self.format = ReadFormatSpec::All { include_raw: true };
            }
        }
        self
    }

    /// Restrict decompression to one or more explicitly enabled filters.
    ///
    /// Calling this multiple times adds each filter to the candidate set.
    pub fn filter(mut self, code: FilterCode) -> Self {
        match &mut self.filters {
            ReadFilterSpec::Selected(list) => list.push(code),
            ReadFilterSpec::All => self.filters = ReadFilterSpec::Selected(vec![code]),
        }
        self
    }

    /// Add a passphrase candidate for encrypted archives (e.g., ZIP AES / RAR / 7z).
    pub fn passphrase(mut self, passphrase: impl Into<String>) -> Self {
        self.passphrases.push(passphrase.into());
        self
    }

    /// Register a callback invoked lazily when an encrypted archive needs a passphrase.
    pub fn passphrase_callback<F>(mut self, callback: F) -> Self
    where
        F: FnMut() -> Option<String> + Send + 'a,
    {
        self.passphrase_cb = Some(Box::new(callback));
        self
    }

    /// Set a module-specific or global read option (e.g., `("zip", "hdrcharset", Some("UTF-8"))`).
    pub fn option(
        mut self,
        module: Option<&str>,
        key: impl Into<String>,
        value: Option<&str>,
    ) -> Self {
        self.options.push((
            module.map(str::to_owned),
            key.into(),
            value.map(str::to_owned),
        ));
        self
    }

    /// Set a libarchive comma-separated options string (e.g., `"hdrcharset=UTF-8"`).
    pub fn options(mut self, options: impl Into<String>) -> Self {
        self.raw_options.push(options.into());
        self
    }

    /// Configure decompression security limits (e.g., max filter layers and ratio guard).
    pub fn filter_limits(mut self, limits: FilterLimits) -> Self {
        self.limits = Some(limits);
        self
    }

    /// Override the I/O read block size used when opening files or stdin.
    pub fn block_size(mut self, bytes: usize) -> Self {
        self.block_size = bytes.max(1);
        self
    }

    fn build_unopened(self) -> ArchiveResult<(ArchiveReader<'a>, usize)> {
        let mut raw = match self.limits {
            Some(limits) => ArchiveReader::with_limits(limits),
            None => ArchiveReader::new(),
        };

        match self.filters {
            ReadFilterSpec::All => {
                raw.support_filter_all()?;
            }
            ReadFilterSpec::Selected(codes) => {
                for code in codes {
                    raw.support_filter_by_code(code)?;
                }
            }
        }

        match self.format {
            ReadFormatSpec::All { include_raw } => {
                support_format_all(&mut raw)?;
                #[cfg(feature = "cpio-ar")]
                if include_raw {
                    crate::read_formats::support_format_raw(&mut raw)?;
                }
                #[cfg(not(feature = "cpio-ar"))]
                let _ = include_raw;
            }
            ReadFormatSpec::Supported(codes) => {
                for code in codes {
                    support_format_by_code(&mut raw, code)?;
                }
            }
            ReadFormatSpec::Forced(code) => {
                read_set_format(&mut raw, code)?;
            }
        }

        for pass in &self.passphrases {
            raw.add_passphrase(pass)?;
        }
        if let Some(cb) = self.passphrase_cb {
            raw.set_passphrase_callback(cb)?;
        }
        for (module, key, val) in &self.options {
            raw.set_option(module.as_deref(), Some(key.as_str()), val.as_deref())?;
        }
        for opt_str in &self.raw_options {
            raw.set_options(Some(opt_str))?;
        }

        Ok((raw, self.block_size))
    }

    /// Open an archive file from a filesystem path.
    pub fn open(self, path: impl AsRef<Path>) -> ArchiveResult<Reader<'a>> {
        let (mut raw, block_size) = self.build_unopened()?;
        raw.open_filename_with_options(
            Some(path.as_ref()),
            OpenOptions::with_block_size(block_size),
        )?;
        Ok(Reader { raw })
    }

    /// Open an archive from an in-memory byte slice (zero-copy).
    pub fn from_bytes(self, bytes: &'a [u8]) -> ArchiveResult<Reader<'a>> {
        let (mut raw, _) = self.build_unopened()?;
        raw.open_memory(bytes)?;
        Ok(Reader { raw })
    }

    /// Open an archive from an owned `Vec<u8>`.
    pub fn from_vec(self, bytes: Vec<u8>) -> ArchiveResult<Reader<'a>> {
        let (mut raw, _) = self.build_unopened()?;
        raw.open_owned_memory(bytes)?;
        Ok(Reader { raw })
    }

    /// Open an archive from an owned [`std::fs::File`].
    pub fn from_file(self, file: File) -> ArchiveResult<Reader<'a>> {
        let (mut raw, block_size) = self.build_unopened()?;
        raw.open_file_with_options(file, OpenOptions::with_block_size(block_size))?;
        Ok(Reader { raw })
    }

    /// Open an archive from any non-seekable [`std::io::Read`] stream.
    pub fn from_reader<R: Read + Send + 'a>(self, reader: R) -> ArchiveResult<Reader<'a>> {
        let (mut raw, _) = self.build_unopened()?;
        raw.open_reader(reader)?;
        Ok(Reader { raw })
    }

    /// Open an archive from any seekable [`std::io::Read`] + [`std::io::Seek`] stream.
    pub fn from_seekable_reader<R: Read + Seek + Send + 'a>(
        self,
        reader: R,
    ) -> ArchiveResult<Reader<'a>> {
        let (mut raw, _) = self.build_unopened()?;
        raw.open_seekable_reader(reader)?;
        Ok(Reader { raw })
    }

    /// Open an archive streaming from standard input.
    pub fn open_stdin(self) -> ArchiveResult<Reader<'a>> {
        let (mut raw, block_size) = self.build_unopened()?;
        raw.open_filename_with_options(None, OpenOptions::with_block_size(block_size))?;
        Ok(Reader { raw })
    }
}

/// High-level streaming archive reader.
///
/// Use [`Reader::open`], [`Reader::from_bytes`], or [`Reader::builder`] to open
/// an archive, then iterate with [`Reader::next_entry`] (for streaming payload
/// reads via [`std::io::Read`]) or [`Reader::entries`] (for metadata listing).
pub struct Reader<'a> {
    raw: ArchiveReader<'a>,
}

impl fmt::Debug for Reader<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Reader")
            .field("format", &self.raw.format())
            .field("format_name", &self.raw.format_name())
            .field("state", &self.raw.state())
            .field("file_count", &self.raw.file_count())
            .finish()
    }
}

impl<'a> Reader<'a> {
    /// Start configuring a [`Reader`] via [`ReaderBuilder`].
    pub fn builder() -> ReaderBuilder<'a> {
        ReaderBuilder::new()
    }

    /// Open an archive file from disk with automatic format and filter detection.
    pub fn open(path: impl AsRef<Path>) -> ArchiveResult<Reader<'static>> {
        ReaderBuilder::new().open(path)
    }

    /// Open an archive from an in-memory byte slice with automatic format and filter detection.
    pub fn from_bytes(bytes: &'a [u8]) -> ArchiveResult<Reader<'a>> {
        ReaderBuilder::new().from_bytes(bytes)
    }

    /// Open an archive from an owned `Vec<u8>` with automatic format and filter detection.
    pub fn from_vec(bytes: Vec<u8>) -> ArchiveResult<Reader<'static>> {
        ReaderBuilder::new().from_vec(bytes)
    }

    /// Open an archive from an owned [`std::fs::File`] with automatic format and filter detection.
    pub fn from_file(file: File) -> ArchiveResult<Reader<'static>> {
        ReaderBuilder::new().from_file(file)
    }

    /// Open an archive from any [`std::io::Read`] stream with automatic format and filter detection.
    pub fn from_reader<R: Read + Send + 'a>(reader: R) -> ArchiveResult<Reader<'a>> {
        ReaderBuilder::new().from_reader(reader)
    }

    /// Open an archive from a seekable [`std::io::Read`] + [`std::io::Seek`] stream.
    pub fn from_seekable_reader<R: Read + Seek + Send + 'a>(
        reader: R,
    ) -> ArchiveResult<Reader<'a>> {
        ReaderBuilder::new().from_seekable_reader(reader)
    }

    /// Open an archive from standard input with automatic format and filter detection.
    pub fn open_stdin() -> ArchiveResult<Reader<'static>> {
        ReaderBuilder::new().open_stdin()
    }

    /// Advance to the next entry in the archive, returning a streaming [`Entry`]
    /// handle that implements [`std::io::Read`].
    ///
    /// Returns `Ok(None)` at end-of-archive.
    pub fn next_entry(&mut self) -> ArchiveResult<Option<Entry<'_, 'a>>> {
        let mut entry = ArchiveEntry::new();
        let status = self.raw.next_header_into(&mut entry)?;
        if status == ArchiveStatus::Eof {
            return Ok(None);
        }
        Ok(Some(Entry {
            reader: &mut self.raw,
            entry,
        }))
    }

    /// Return an [`Iterator`] yielding each entry's metadata (`ArchiveEntry`),
    /// automatically skipping entry payload bytes.
    ///
    /// Use [`Reader::next_entry`] instead when you need to read entry payloads.
    pub fn entries(&mut self) -> Entries<'_, 'a> {
        Entries {
            reader: &mut self.raw,
            done: false,
        }
    }

    /// Extract all remaining archive entries safely into `dest` using
    /// [`ExtractFlags::SECURE_DEFAULT`] (preserving permissions and timestamps
    /// while blocking `..` traversal, symlink escapes, and absolute paths).
    ///
    /// For custom extraction flags, use [`Reader::extract_all`].
    pub fn extract_to(&mut self, dest: impl AsRef<Path>) -> ArchiveResult<()> {
        self.extract_all(dest, ExtractFlags::SECURE_DEFAULT)
    }

    /// Extract all remaining archive entries into `dest` using TOCTOU-free
    /// dirfd-relative POSIX operations (`*at` syscalls) with explicit `flags`.
    ///
    /// Consider [`Reader::extract_to`] or passing [`ExtractFlags::SECURE_DEFAULT`]
    /// for hardened extraction.
    pub fn extract_all(
        &mut self,
        dest: impl AsRef<Path>,
        flags: ExtractFlags,
    ) -> ArchiveResult<()> {
        let mut disk = ArchiveWriteDisk::in_dir(dest)?;
        disk.set_options(flags)?;

        let mut entry = ArchiveEntry::new();
        while self.raw.next_header_into(&mut entry)? != ArchiveStatus::Eof {
            self.raw.extract2(&entry, &mut disk)?;
        }
        disk.close()?;
        Ok(())
    }

    /// Return the detected [`FormatCode`].
    ///
    /// Note: Like upstream libarchive, format detection runs on the first
    /// [`Reader::next_entry`] / [`Reader::entries`] call, so this returns
    /// [`FormatCode::NONE`] until the first entry header has been read.
    #[inline]
    pub const fn format(&self) -> FormatCode {
        self.raw.format()
    }

    /// Return the detected format name (e.g., `"POSIX pax interchange format"`),
    /// available after reading the first entry header.
    #[inline]
    pub fn format_name(&self) -> Option<&str> {
        self.raw.format_name()
    }

    /// Return the active decompression filter chain (innermost to outermost).
    #[inline]
    pub fn active_filters(&self) -> Vec<FilterCode> {
        self.raw.active_filter_codes()
    }

    /// Return the number of entry headers read so far.
    #[inline]
    pub const fn entry_count(&self) -> i32 {
        self.raw.file_count()
    }

    /// Explicitly close the archive reader and surface any close-time error.
    pub fn close(mut self) -> ArchiveResult<()> {
        self.raw.close()
    }

    /// Borrow the underlying C-parity [`ArchiveReader`].
    #[inline]
    pub const fn as_raw(&self) -> &ArchiveReader<'a> {
        &self.raw
    }

    /// Mutably borrow the underlying C-parity [`ArchiveReader`].
    #[inline]
    pub fn as_raw_mut(&mut self) -> &mut ArchiveReader<'a> {
        &mut self.raw
    }
}

/// A single archive entry yielded by [`Reader::next_entry`].
///
/// Dereferences to [`ArchiveEntry`] for metadata access and implements
/// [`std::io::Read`] to stream the entry's payload bytes directly.
pub struct Entry<'r, 'a> {
    reader: &'r mut ArchiveReader<'a>,
    entry: ArchiveEntry,
}

impl fmt::Debug for Entry<'_, '_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Entry")
            .field("pathname", &self.entry.pathname())
            .field("file_type", &self.entry.file_type())
            .field("size", &self.entry.size_u64())
            .finish()
    }
}

impl Deref for Entry<'_, '_> {
    type Target = ArchiveEntry;

    #[inline]
    fn deref(&self) -> &Self::Target {
        &self.entry
    }
}

impl<'r, 'a> Entry<'r, 'a> {
    /// Borrow the entry metadata.
    #[inline]
    pub const fn metadata(&self) -> &ArchiveEntry {
        &self.entry
    }

    /// Consume this handle and return the owned [`ArchiveEntry`] metadata.
    #[inline]
    pub fn into_metadata(self) -> ArchiveEntry {
        self.entry
    }

    /// Read the next zero-copy data block `(bytes, logical_offset)` from the entry.
    ///
    /// Returns `Ok(None)` at end of entry payload.
    pub fn read_data_block(&mut self) -> ArchiveResult<Option<(&[u8], i64)>> {
        self.reader.read_data_block()
    }

    /// Read the entire entry payload into a `Vec<u8>`.
    pub fn read_bytes(&mut self) -> ArchiveResult<Vec<u8>> {
        let cap = self
            .entry
            .size_u64()
            .and_then(|s| usize::try_from(s).ok())
            .map(|s| s.min(16 * 1024 * 1024))
            .unwrap_or(0);
        let mut out = Vec::with_capacity(cap);
        let mut buf = [0u8; 32 * 1024];
        loop {
            let n = self.reader.read_data(&mut buf)?;
            if n == 0 {
                break;
            }
            out.extend_from_slice(&buf[..n]);
        }
        Ok(out)
    }

    /// Read the entire entry payload as a UTF-8 [`String`].
    ///
    /// Note: Named `read_string` (rather than `read_to_string`) so it never
    /// shadows [`std::io::Read::read_to_string`].
    pub fn read_string(&mut self) -> ArchiveResult<String> {
        let bytes = self.read_bytes()?;
        String::from_utf8(bytes).map_err(|e| {
            ArchiveError::file_format(format!("entry payload is not valid UTF-8: {e}"))
        })
    }

    /// Stream the entry payload into any [`std::io::Write`] target, returning bytes written.
    pub fn copy_to<W: Write>(&mut self, writer: &mut W) -> ArchiveResult<u64> {
        self.reader.read_data_into_writer(writer)
    }

    /// Skip any remaining unread payload bytes for this entry.
    pub fn skip(self) -> ArchiveResult<()> {
        self.reader.read_data_skip()?;
        Ok(())
    }
}

impl Read for Entry<'_, '_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.reader.read_data(buf).map_err(io::Error::from)
    }
}

/// Iterator over archive entry headers returned by [`Reader::entries`].
pub struct Entries<'r, 'a> {
    reader: &'r mut ArchiveReader<'a>,
    done: bool,
}

impl fmt::Debug for Entries<'_, '_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Entries").field("done", &self.done).finish()
    }
}

impl Iterator for Entries<'_, '_> {
    type Item = ArchiveResult<ArchiveEntry>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.done {
            return None;
        }
        let mut entry = ArchiveEntry::new();
        match self.reader.next_header_into(&mut entry) {
            Ok(ArchiveStatus::Eof) => {
                self.done = true;
                None
            }
            Ok(_) => Some(Ok(entry)),
            Err(err) => {
                self.done = true;
                Some(Err(err))
            }
        }
    }
}

// ===========================================================================
// WriterBuilder & Writer
// ===========================================================================

enum WriteFormatSpec {
    Code(FormatCode),
    Name(String),
    Extension(String),
    #[cfg(feature = "tar")]
    DefaultPax,
    #[cfg(not(feature = "tar"))]
    Unset,
}

enum WriteFilterItem {
    Code(FilterCode),
    Name(String),
}

/// Builder for configuring and opening a streaming [`Writer`].
#[must_use = "builders do nothing unless opened via .create(), .open_vec(), etc."]
pub struct WriterBuilder<'a> {
    format: WriteFormatSpec,
    filters: Vec<WriteFilterItem>,
    passphrase: Option<String>,
    passphrase_cb: Option<Box<dyn FnMut() -> Option<String> + Send + 'a>>,
    options: Vec<(Option<String>, String, Option<String>)>,
    raw_options: Vec<String>,
    bytes_per_block: Option<i32>,
}

impl Default for WriterBuilder<'_> {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for WriterBuilder<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WriterBuilder")
            .field("filter_count", &self.filters.len())
            .field("has_passphrase", &self.passphrase.is_some())
            .field("bytes_per_block", &self.bytes_per_block)
            .finish()
    }
}

impl<'a> WriterBuilder<'a> {
    /// Create a new writer builder (defaults to POSIX PAX restricted tar when
    /// the `tar` feature is enabled).
    pub fn new() -> Self {
        Self {
            #[cfg(feature = "tar")]
            format: WriteFormatSpec::DefaultPax,
            #[cfg(not(feature = "tar"))]
            format: WriteFormatSpec::Unset,
            filters: Vec::new(),
            passphrase: None,
            passphrase_cb: None,
            options: Vec::new(),
            raw_options: Vec::new(),
            bytes_per_block: None,
        }
    }

    /// Select output archive format by [`FormatCode`].
    pub fn format(mut self, code: FormatCode) -> Self {
        self.format = WriteFormatSpec::Code(code);
        self
    }

    /// Select output archive format by canonical libarchive name (e.g., `"pax"`, `"zip"`, `"7zip"`).
    pub fn format_by_name(mut self, name: impl Into<String>) -> Self {
        self.format = WriteFormatSpec::Name(name.into());
        self
    }

    /// Select output archive format and compression filter from a filename extension
    /// (e.g., `"out.tar.gz"`, `"bundle.zip"`, `"archive.tar.zst"`).
    pub fn format_from_extension(mut self, filename: impl AsRef<Path>) -> Self {
        self.format = WriteFormatSpec::Extension(filename.as_ref().to_string_lossy().into_owned());
        self
    }

    /// Append a compression/encoding filter by [`FilterCode`].
    ///
    /// May be called multiple times to construct a stacked filter pipeline.
    pub fn filter(mut self, code: FilterCode) -> Self {
        self.filters.push(WriteFilterItem::Code(code));
        self
    }

    /// Append a compression/encoding filter by canonical name (e.g., `"gzip"`, `"zstd"`, `"xz"`).
    pub fn filter_by_name(mut self, name: impl Into<String>) -> Self {
        self.filters.push(WriteFilterItem::Name(name.into()));
        self
    }

    /// Set the encryption passphrase (e.g., for encrypted ZIP archives).
    pub fn passphrase(mut self, passphrase: impl Into<String>) -> Self {
        self.passphrase = Some(passphrase.into());
        self
    }

    /// Register a callback invoked lazily to obtain the encryption passphrase.
    pub fn passphrase_callback<F>(mut self, callback: F) -> Self
    where
        F: FnMut() -> Option<String> + Send + 'a,
    {
        self.passphrase_cb = Some(Box::new(callback));
        self
    }

    /// Set a module-specific or global write option (e.g., `("zip", "encryption", Some("aes256"))`).
    pub fn option(
        mut self,
        module: Option<&str>,
        key: impl Into<String>,
        value: Option<&str>,
    ) -> Self {
        self.options.push((
            module.map(str::to_owned),
            key.into(),
            value.map(str::to_owned),
        ));
        self
    }

    /// Set a libarchive comma-separated options string (e.g., `"compression-level=6"`).
    pub fn options(mut self, options: impl Into<String>) -> Self {
        self.raw_options.push(options.into());
        self
    }

    /// Override output blocking factor in bytes.
    pub fn bytes_per_block(mut self, bytes: usize) -> Self {
        self.bytes_per_block = Some(i32::try_from(bytes).unwrap_or(i32::MAX));
        self
    }

    fn build_unopened(self) -> ArchiveResult<ArchiveWriter<'a>> {
        let mut raw = ArchiveWriter::new();

        if let Some(bpb) = self.bytes_per_block {
            raw.set_bytes_per_block(bpb)?;
        }

        match self.format {
            WriteFormatSpec::Code(code) => {
                write_set_format(&mut raw, code)?;
            }
            WriteFormatSpec::Name(name) => {
                write_set_format_by_name(&mut raw, &name)?;
            }
            WriteFormatSpec::Extension(filename) => {
                write_set_format_filter_by_ext(&mut raw, &filename)?;
            }
            #[cfg(feature = "tar")]
            WriteFormatSpec::DefaultPax => {
                crate::write_formats::set_format_pax_restricted(&mut raw)?;
            }
            #[cfg(not(feature = "tar"))]
            WriteFormatSpec::Unset => {
                return Err(ArchiveError::programmer(
                    "no output format configured (enable the `tar` feature or call `.format(...)`)",
                ));
            }
        }

        for filter in self.filters {
            match filter {
                WriteFilterItem::Code(code) => {
                    raw.add_filter_by_code(code)?;
                }
                WriteFilterItem::Name(name) => {
                    raw.add_filter_by_name(&name)?;
                }
            }
        }

        if let Some(pass) = &self.passphrase {
            raw.set_passphrase(pass)?;
        }
        if let Some(cb) = self.passphrase_cb {
            raw.set_passphrase_callback(cb)?;
        }
        for (module, key, val) in &self.options {
            raw.set_option(module.as_deref(), Some(key.as_str()), val.as_deref())?;
        }
        for opt_str in &self.raw_options {
            raw.set_options(Some(opt_str))?;
        }

        Ok(raw)
    }

    /// Create an archive file at `path`.
    pub fn create(self, path: impl AsRef<Path>) -> ArchiveResult<Writer<'a>> {
        let mut raw = self.build_unopened()?;
        raw.open_filename(Some(path.as_ref()))?;
        Ok(Writer { raw })
    }

    /// Write archive bytes into an owned [`std::fs::File`].
    pub fn open_file(self, file: File) -> ArchiveResult<Writer<'a>> {
        let mut raw = self.build_unopened()?;
        raw.open_file(file)?;
        Ok(Writer { raw })
    }

    /// Append archive bytes into a caller-owned `Vec<u8>`.
    pub fn open_vec(self, buf: &'a mut Vec<u8>) -> ArchiveResult<Writer<'a>> {
        let mut raw = self.build_unopened()?;
        raw.open_vec(buf)?;
        Ok(Writer { raw })
    }

    /// Stream archive bytes into any [`std::io::Write`] target.
    pub fn open_writer<W: Write + Send + 'a>(self, writer: W) -> ArchiveResult<Writer<'a>> {
        let mut raw = self.build_unopened()?;
        raw.open_writer(writer)?;
        Ok(Writer { raw })
    }

    /// Stream archive bytes to standard output.
    pub fn open_stdout(self) -> ArchiveResult<Writer<'a>> {
        let mut raw = self.build_unopened()?;
        raw.open_stdout()?;
        Ok(Writer { raw })
    }
}

/// High-level streaming archive writer.
///
/// Always call [`Writer::finish`] when done so that format trailers and
/// compression footers are flushed and any final I/O error is returned.
#[must_use = "call .finish() to flush archive trailers and surface final errors"]
pub struct Writer<'a> {
    raw: ArchiveWriter<'a>,
}

impl fmt::Debug for Writer<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Writer")
            .field("format", &self.raw.format())
            .field("format_name", &self.raw.format_name())
            .field("state", &self.raw.state())
            .field("file_count", &self.raw.file_count())
            .finish()
    }
}

impl<'a> Writer<'a> {
    /// Start configuring a [`Writer`] via [`WriterBuilder`].
    pub fn builder() -> WriterBuilder<'a> {
        WriterBuilder::new()
    }

    /// Create an archive file at `path`, automatically choosing format and
    /// compression filter from `path`'s extension (e.g., `.tar.gz`, `.zip`, `.7z`, `.tar.zst`).
    pub fn create(path: impl AsRef<Path>) -> ArchiveResult<Writer<'static>> {
        let path = path.as_ref();
        WriterBuilder::new()
            .format_from_extension(path)
            .create(path)
    }

    /// Write a complete archive entry with an in-memory payload slice.
    ///
    /// If `entry` does not have a size set, this automatically populates it from `data.len()`.
    pub fn append_entry(&mut self, entry: &ArchiveEntry, data: &[u8]) -> ArchiveResult<()> {
        if entry.size_is_set() {
            self.raw.write_header(entry)?;
        } else {
            let mut sized = entry.clone();
            sized.set_size_u64(data.len() as u64);
            self.raw.write_header(&sized)?;
        }
        if !data.is_empty() {
            self.raw.write_data_all(data)?;
        }
        self.raw.finish_entry()?;
        Ok(())
    }

    /// Convenience helper to write an in-memory regular file (`0o644`) at `path`.
    pub fn append_bytes(&mut self, path: impl AsRef<Path>, data: &[u8]) -> ArchiveResult<()> {
        let entry = ArchiveEntry::new_file(path, data.len() as u64);
        self.append_entry(&entry, data)
    }

    /// Convenience helper to write a directory entry (`0o755`) at `path`.
    pub fn append_dir(&mut self, path: impl AsRef<Path>) -> ArchiveResult<()> {
        let entry = ArchiveEntry::new_directory(path);
        self.raw.write_header(&entry)?;
        self.raw.finish_entry()?;
        Ok(())
    }

    /// Convenience helper to write a symbolic link entry at `path` pointing to `target`.
    pub fn append_symlink(
        &mut self,
        path: impl AsRef<Path>,
        target: impl AsRef<Path>,
    ) -> ArchiveResult<()> {
        let entry = ArchiveEntry::new_symlink(path, target);
        self.raw.write_header(&entry)?;
        self.raw.finish_entry()?;
        Ok(())
    }

    /// Convenience helper to write a hard link entry at `path` pointing to `target`.
    pub fn append_hardlink(
        &mut self,
        path: impl AsRef<Path>,
        target: impl AsRef<Path>,
    ) -> ArchiveResult<()> {
        let entry = ArchiveEntry::new_hardlink(path, target);
        self.raw.write_header(&entry)?;
        self.raw.finish_entry()?;
        Ok(())
    }

    /// Recursively add all files, subdirectories, and symlinks under `disk_dir`
    /// into the archive under `archive_prefix` (preserving POSIX metadata and
    /// streaming file payloads in constant memory without following symlinks).
    ///
    /// Pass `""` or `"."` as `archive_prefix` to place entries at the archive root.
    pub fn append_dir_all(
        &mut self,
        archive_prefix: impl AsRef<Path>,
        disk_dir: impl AsRef<Path>,
    ) -> ArchiveResult<()> {
        let prefix = archive_prefix.as_ref();
        let disk_dir = disk_dir.as_ref();
        let mut lookup = ReadLookupTable::new();
        lookup.set_standard_lookup();

        let normalized_prefix = if prefix == Path::new("") || prefix == Path::new(".") {
            None
        } else {
            Some(prefix.to_path_buf())
        };

        if let Some(ref root_prefix) = normalized_prefix {
            let mut root_entry = ArchiveEntry::new();
            root_entry.set_path(root_prefix);
            root_entry.set_sourcepath_os(disk_dir.as_os_str());
            entry_from_file(
                &mut root_entry,
                None,
                None,
                &mut lookup,
                &EntryFromFileOptions::default(),
            )?;
            self.raw.write_header(&root_entry)?;
            self.raw.finish_entry()?;
        }

        let mut stack = vec![(disk_dir.to_path_buf(), normalized_prefix)];
        while let Some((cur_disk, cur_archive)) = stack.pop() {
            let mut children: Vec<_> = std::fs::read_dir(&cur_disk)?.collect::<io::Result<_>>()?;
            children.sort_by_key(|e| e.file_name());

            let mut subdirs = Vec::new();
            for child in children {
                let child_disk = child.path();
                let child_name = child.file_name();
                let child_archive = match cur_archive {
                    Some(ref p) => p.join(&child_name),
                    None => std::path::PathBuf::from(&child_name),
                };

                let meta = std::fs::symlink_metadata(&child_disk)?;
                let ft = meta.file_type();

                if ft.is_dir() {
                    let mut entry = ArchiveEntry::new();
                    entry.set_path(&child_archive);
                    entry.set_sourcepath_os(child_disk.as_os_str());
                    entry_from_file(
                        &mut entry,
                        None,
                        None,
                        &mut lookup,
                        &EntryFromFileOptions::default(),
                    )?;
                    self.raw.write_header(&entry)?;
                    self.raw.finish_entry()?;
                    subdirs.push((child_disk, Some(child_archive)));
                } else if ft.is_file() {
                    let mut file = File::open(&child_disk)?;
                    let mut entry = ArchiveEntry::new();
                    entry.set_path(&child_archive);
                    entry_from_file(
                        &mut entry,
                        Some(file.as_fd()),
                        None,
                        &mut lookup,
                        &EntryFromFileOptions::default(),
                    )?;
                    self.append_reader(&entry, &mut file)?;
                } else if ft.is_symlink() {
                    let mut entry = ArchiveEntry::new();
                    entry.set_path(&child_archive);
                    entry.set_sourcepath_os(child_disk.as_os_str());
                    entry_from_file(
                        &mut entry,
                        None,
                        None,
                        &mut lookup,
                        &EntryFromFileOptions::default(),
                    )?;
                    self.raw.write_header(&entry)?;
                    self.raw.finish_entry()?;
                }
            }

            // Push in reverse so lexicographically earlier subdirs are visited first.
            for sub in subdirs.into_iter().rev() {
                stack.push(sub);
            }
        }

        Ok(())
    }

    /// Stream an entry's payload from any [`std::io::Read`] source in constant memory.
    ///
    /// Returns the total number of payload bytes written.
    pub fn append_reader<R: Read>(
        &mut self,
        entry: &ArchiveEntry,
        reader: &mut R,
    ) -> ArchiveResult<u64> {
        self.raw.write_header(entry)?;
        let mut total = 0u64;
        let mut buf = vec![0u8; STREAM_COPY_BUF_SIZE];
        loop {
            let n = reader.read(&mut buf)?;
            if n == 0 {
                break;
            }
            self.raw.write_data_all(&buf[..n])?;
            total += n as u64;
        }
        self.raw.finish_entry()?;
        Ok(total)
    }

    /// Add a file from `disk_path` into the archive under `archive_path`,
    /// preserving POSIX metadata and streaming its contents.
    pub fn append_file(
        &mut self,
        archive_path: impl AsRef<Path>,
        disk_path: impl AsRef<Path>,
    ) -> ArchiveResult<()> {
        let mut file = File::open(disk_path.as_ref())?;
        let mut entry = ArchiveEntry::new();
        entry.set_path(archive_path);
        let mut lookup = ReadLookupTable::new();
        lookup.set_standard_lookup();
        entry_from_file(
            &mut entry,
            Some(file.as_fd()),
            None,
            &mut lookup,
            &EntryFromFileOptions::default(),
        )?;
        self.append_reader(&entry, &mut file)?;
        Ok(())
    }

    /// Begin streaming a single entry, returning an [`EntryWriter`] that
    /// implements [`std::io::Write`].
    pub fn start_entry(&mut self, entry: &ArchiveEntry) -> ArchiveResult<EntryWriter<'_, 'a>> {
        self.raw.write_header(entry)?;
        Ok(EntryWriter {
            writer: &mut self.raw,
            finished: false,
        })
    }

    /// Return the configured output [`FormatCode`].
    #[inline]
    pub const fn format(&self) -> FormatCode {
        self.raw.format()
    }

    /// Return the configured write filter chain.
    #[inline]
    pub fn active_filters(&self) -> Vec<FilterCode> {
        self.raw.active_filter_codes()
    }

    /// Finalize the archive, flushing all format trailers and compression footers.
    pub fn finish(mut self) -> ArchiveResult<()> {
        self.raw.close()
    }

    /// Borrow the underlying C-parity [`ArchiveWriter`].
    #[inline]
    pub const fn as_raw(&self) -> &ArchiveWriter<'a> {
        &self.raw
    }

    /// Mutably borrow the underlying C-parity [`ArchiveWriter`].
    #[inline]
    pub fn as_raw_mut(&mut self) -> &mut ArchiveWriter<'a> {
        &mut self.raw
    }
}

/// Active entry data writer returned by [`Writer::start_entry`].
///
/// Implements [`std::io::Write`]. Call [`EntryWriter::finish`] to surface any
/// entry-finalization error (dropping it also finishes the entry best-effort).
pub struct EntryWriter<'w, 'a> {
    writer: &'w mut ArchiveWriter<'a>,
    finished: bool,
}

impl fmt::Debug for EntryWriter<'_, '_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EntryWriter")
            .field("finished", &self.finished)
            .finish()
    }
}

impl EntryWriter<'_, '_> {
    /// Finalize this entry and surface any error.
    pub fn finish(mut self) -> ArchiveResult<()> {
        self.finished = true;
        self.writer.finish_entry()?;
        Ok(())
    }
}

impl Write for EntryWriter<'_, '_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.writer.write_data(buf).map_err(io::Error::from)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Drop for EntryWriter<'_, '_> {
    fn drop(&mut self) {
        if !self.finished {
            let _ = self.writer.finish_entry();
        }
    }
}

#[cfg(all(test, feature = "tar"))]
mod tests {
    use std::io::{Read, Write};
    use std::time::{Duration, UNIX_EPOCH};

    use super::*;
    use crate::entry::FileType;

    #[test]
    fn writer_and_reader_ergonomic_roundtrip_with_io_traits() {
        let mut archive_bytes = Vec::new();
        {
            let mut writer = Writer::builder()
                .format(FormatCode::TAR_PAX_RESTRICTED)
                .filter(FilterCode::Gzip)
                .open_vec(&mut archive_bytes)
                .unwrap();

            writer.append_dir("docs").unwrap();
            writer
                .append_bytes("docs/hello.txt", b"Hello ergonomic Rust!\n")
                .unwrap();

            let streamed_payload = b"streamed through std::io::Write";
            let entry = ArchiveEntry::new_file("docs/streamed.txt", streamed_payload.len() as u64)
                .with_perm(0o600)
                .with_mtime(UNIX_EPOCH + Duration::from_secs(1_700_000_000))
                .with_uname("alice")
                .with_gname("staff");
            let mut ew = writer.start_entry(&entry).unwrap();
            ew.write_all(streamed_payload).unwrap();
            ew.finish().unwrap();

            writer.finish().unwrap();
        }

        // Streaming reads via next_entry() + std::io::Read
        let mut reader = Reader::from_bytes(&archive_bytes).unwrap();
        assert_eq!(reader.active_filters(), vec![FilterCode::Gzip]);

        let e0 = reader.next_entry().unwrap().unwrap();
        assert_eq!(e0.pathname(), Some("docs/"));
        assert_eq!(e0.file_type(), FileType::Directory);
        e0.skip().unwrap();
        assert_eq!(reader.format().base(), FormatCode::TAR);

        let mut e1 = reader.next_entry().unwrap().unwrap();
        assert_eq!(e1.pathname(), Some("docs/hello.txt"));
        let text = e1.read_string().unwrap();
        assert_eq!(text, "Hello ergonomic Rust!\n");

        let mut e2 = reader.next_entry().unwrap().unwrap();
        assert_eq!(e2.pathname(), Some("docs/streamed.txt"));
        assert_eq!(e2.perm(), 0o600);
        assert_eq!(e2.uname(), Some("alice"));
        assert_eq!(e2.gname(), Some("staff"));
        assert_eq!(
            e2.mtime_system_time(),
            Some(UNIX_EPOCH + Duration::from_secs(1_700_000_000))
        );
        // Verify std::io::Read::read_to_string works unshadowed alongside Entry::read_string
        let mut streamed_text = String::new();
        e2.read_to_string(&mut streamed_text).unwrap();
        assert_eq!(streamed_text, "streamed through std::io::Write");

        assert!(reader.next_entry().unwrap().is_none());
        reader.close().unwrap();

        // Metadata listing via entries() Iterator
        let mut listing_reader = Reader::from_bytes(&archive_bytes).unwrap();
        let names: Vec<String> = listing_reader
            .entries()
            .map(|res| res.unwrap().pathname().unwrap().to_owned())
            .collect();
        assert_eq!(names, vec!["docs/", "docs/hello.txt", "docs/streamed.txt"]);
    }

    #[test]
    fn writer_create_and_reader_extract_all_roundtrip() {
        let dir =
            std::env::temp_dir().join(format!("libarchive-rs-api-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let src_file = dir.join("input.txt");
        std::fs::write(&src_file, b"file-from-disk-payload").unwrap();

        let archive_path = dir.join("bundle.tar.gz");
        {
            let mut writer = Writer::create(&archive_path).unwrap();
            writer.append_file("nested/copied.txt", &src_file).unwrap();
            writer.append_bytes("inline.txt", b"inline-data").unwrap();
            writer.finish().unwrap();
        }

        let extract_dir = dir.join("extracted");
        std::fs::create_dir_all(&extract_dir).unwrap();
        let mut reader = Reader::open(&archive_path).unwrap();
        reader.extract_to(&extract_dir).unwrap();
        reader.close().unwrap();

        assert_eq!(
            std::fs::read(extract_dir.join("nested/copied.txt")).unwrap(),
            b"file-from-disk-payload"
        );
        assert_eq!(
            std::fs::read(extract_dir.join("inline.txt")).unwrap(),
            b"inline-data"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn writer_append_dir_all_and_links_roundtrip() {
        let dir = std::env::temp_dir().join(format!(
            "libarchive-pure-dir-all-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let src = dir.join("tree");
        std::fs::create_dir_all(src.join("sub")).unwrap();
        std::fs::write(src.join("a.txt"), b"alpha").unwrap();
        std::fs::write(src.join("sub/b.txt"), b"beta").unwrap();
        std::os::unix::fs::symlink("a.txt", src.join("link.txt")).unwrap();

        let mut archive = Vec::new();
        {
            let mut writer = Writer::builder()
                .format(FormatCode::TAR_PAX_RESTRICTED)
                .open_vec(&mut archive)
                .unwrap();
            writer.append_dir_all("bundle", &src).unwrap();
            writer.append_symlink("top_sym", "bundle/a.txt").unwrap();
            writer.append_hardlink("top_hard", "bundle/a.txt").unwrap();
            writer.finish().unwrap();
        }

        let mut reader = Reader::from_bytes(&archive).unwrap();
        let mut seen = Vec::new();
        while let Some(mut entry) = reader.next_entry().unwrap() {
            let name = entry.pathname().unwrap().to_owned();
            let ft = entry.file_type();
            let data = if ft == FileType::Regular && !entry.hardlink_is_set() {
                entry.read_bytes().unwrap()
            } else {
                Vec::new()
            };
            seen.push((name, ft, data));
        }

        assert!(seen
            .iter()
            .any(|(n, ft, d)| n == "bundle/a.txt" && *ft == FileType::Regular && d == b"alpha"));
        assert!(seen
            .iter()
            .any(|(n, ft, d)| n == "bundle/sub/b.txt" && *ft == FileType::Regular && d == b"beta"));
        assert!(seen
            .iter()
            .any(|(n, ft, _)| n == "bundle/link.txt" && *ft == FileType::Symlink));
        assert!(seen
            .iter()
            .any(|(n, ft, _)| n == "top_sym" && *ft == FileType::Symlink));
        assert!(seen.iter().any(|(n, _, _)| n == "top_hard"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn public_types_are_send_and_error_kind_works() {
        fn assert_send<T: Send>() {}
        fn assert_send_sync<T: Send + Sync>() {}

        assert_send::<Reader<'static>>();
        assert_send::<Writer<'static>>();
        assert_send::<ReaderBuilder<'static>>();
        assert_send::<WriterBuilder<'static>>();
        assert_send_sync::<ArchiveEntry>();
        assert_send_sync::<ArchiveError>();

        let io_err = io::Error::new(io::ErrorKind::NotFound, "missing.tar");
        let arch_err = ArchiveError::from(io_err);
        assert_eq!(arch_err.kind(), crate::ErrorKind::NotFound);
        assert!(std::error::Error::source(&arch_err).is_some());

        assert_eq!(
            ArchiveError::file_format("bad header").kind(),
            crate::ErrorKind::InvalidFormat
        );
        assert_eq!(
            ArchiveError::passphrase_required("need passphrase").kind(),
            crate::ErrorKind::PassphraseRequired
        );
        assert_eq!(
            ArchiveError::unsupported("nope").kind(),
            crate::ErrorKind::Unsupported
        );
    }

    #[test]
    fn entry_builders_and_typed_accessors() {
        let link = ArchiveEntry::new_symlink("latest", "v1.0");
        assert_eq!(link.path(), Some(std::path::PathBuf::from("latest")));
        assert_eq!(link.file_type(), FileType::Symlink);
        assert_eq!(link.symlink(), Some("v1.0"));

        let hlink = ArchiveEntry::new_hardlink("alias.txt", "orig.txt");
        assert_eq!(hlink.hardlink(), Some("orig.txt"));
        assert_eq!(hlink.file_type(), FileType::Regular);
    }
}
