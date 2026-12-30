//! Streaming Empty (`ARCHIVE_FORMAT_EMPTY`) reader and Raw
//! (`ARCHIVE_FORMAT_RAW`) reader & writer implementations matching:
//! - `libarchive/archive_read_support_format_empty.c`
//! - `libarchive/archive_read_support_format_raw.c`
//! - `libarchive/archive_write_set_format_raw.c`
//!
//! All operations are 100% safe Rust (`#![forbid(unsafe_code)]`) and stream in
//! O(1) memory without buffering the entire payload.

use std::borrow::Cow;

use libarchive_core::codes::FormatCode;
use libarchive_core::error::{ArchiveError, ArchiveResult, ArchiveStatus};
use libarchive_engine::read::{
    ArchiveReader, ReadContext, ReadDataStatus, ReadFormat, ReadFormatFactory,
};
use libarchive_engine::write::{ArchiveWriter, WriteContext, WriteFormat, WriteFormatFactory};
use libarchive_engine::ReadStream;
use libarchive_entry::entry::{ArchiveEntry, AE_IFREG};

/// POSIX `ERANGE` errno value (matching `archive_write_set_format_raw.c`).
const ERRNO_RANGE: i32 = 34;

/// Bounded per-call streaming read chunk size (64 KiB) for O(1) memory usage.
const RAW_STREAM_CHUNK_SIZE: usize = 64 * 1024;

// ---------------------------------------------------------------------------
// Empty format reader (`archive_read_support_format_empty.c`)
// ---------------------------------------------------------------------------

/// Streaming empty-archive reader (`ARCHIVE_FORMAT_EMPTY`).
///
/// Bids `1` when no higher bidder matched (`best_bid < 1`) and the input
/// stream is completely empty (0 bytes before EOF). Immediately reports
/// `FormatCode::EMPTY` (`"Empty file"`) and returns `ARCHIVE_EOF`.
#[derive(Debug, Default)]
pub struct EmptyReadFormat;

impl EmptyReadFormat {
    /// Construct a new empty-format reader.
    #[inline]
    pub const fn new() -> Self {
        Self
    }
}

impl ReadFormat for EmptyReadFormat {
    fn name(&self) -> &str {
        "empty"
    }

    fn supports_options(&self) -> bool {
        false
    }

    fn bid(&mut self, ctx: &mut ReadContext<'_>, best_bid: i32) -> ArchiveResult<i32> {
        if best_bid < 1 && ctx.peek(1)?.is_empty() {
            Ok(1)
        } else {
            Ok(-1)
        }
    }

    fn read_header(
        &mut self,
        ctx: &mut ReadContext<'_>,
        _entry: &mut ArchiveEntry,
    ) -> ArchiveResult<ArchiveStatus> {
        ctx.set_format(FormatCode::EMPTY, "Empty file");
        Ok(ArchiveStatus::Eof)
    }

    fn read_data(
        &mut self,
        _ctx: &mut ReadContext<'_>,
        buf: &mut Vec<u8>,
    ) -> ArchiveResult<ReadDataStatus> {
        buf.clear();
        Ok(ReadDataStatus::Eof { offset: 0 })
    }
}

/// Stateless [`ReadFormatFactory`] for [`EmptyReadFormat`].
#[derive(Debug, Default, Clone, Copy)]
pub struct EmptyReadFormatFactory;

impl ReadFormatFactory for EmptyReadFormatFactory {
    fn name(&self) -> &'static str {
        "empty"
    }

    fn format_code(&self) -> FormatCode {
        FormatCode::EMPTY
    }

    fn create(&self) -> Box<dyn ReadFormat> {
        Box::new(EmptyReadFormat::new())
    }

    fn handler_key(&self) -> Option<(std::any::TypeId, &'static str)> {
        Some((std::any::TypeId::of::<EmptyReadFormat>(), "empty"))
    }

    fn stateless_bid(
        &self,
        ctx: &mut ReadContext<'_>,
        best_bid: i32,
    ) -> ArchiveResult<Option<i32>> {
        if best_bid < 1 && ctx.peek(1)?.is_empty() {
            Ok(Some(1))
        } else {
            Ok(Some(-1))
        }
    }
}

/// Register the `empty` read format on `reader`
/// (`archive_read_support_format_empty`).
pub fn support_format_empty(reader: &mut ArchiveReader<'_>) -> ArchiveResult<ArchiveStatus> {
    reader.register_format(Box::new(EmptyReadFormat::new()))
}

// ---------------------------------------------------------------------------
// Raw format reader (`archive_read_support_format_raw.c`)
// ---------------------------------------------------------------------------

/// Streaming raw-stream reader (`ARCHIVE_FORMAT_RAW`).
///
/// Exposes any non-empty stream as a single synthetic regular file entry named
/// `"data"` (mode `0644`), enriched with any topmost filter header metadata
/// (e.g., gzip `FNAME`/`MTIME`) via [`ReadContext::apply_filter_header`].
#[derive(Debug, Default)]
pub struct RawReadFormat {
    offset: i64,
    end_of_file: bool,
}

impl RawReadFormat {
    /// Construct a new raw-format reader.
    #[inline]
    pub const fn new() -> Self {
        Self {
            offset: 0,
            end_of_file: false,
        }
    }
}

impl ReadFormat for RawReadFormat {
    fn name(&self) -> &str {
        "raw"
    }

    fn supports_options(&self) -> bool {
        false
    }

    fn bid(&mut self, ctx: &mut ReadContext<'_>, best_bid: i32) -> ArchiveResult<i32> {
        if best_bid < 1 && !ctx.peek(1)?.is_empty() {
            Ok(1)
        } else {
            Ok(-1)
        }
    }

    fn read_header(
        &mut self,
        ctx: &mut ReadContext<'_>,
        entry: &mut ArchiveEntry,
    ) -> ArchiveResult<ArchiveStatus> {
        if self.end_of_file {
            return Ok(ArchiveStatus::Eof);
        }

        ctx.set_format(FormatCode::RAW, "raw");
        entry.set_pathname("data");
        entry.set_filetype(AE_IFREG);
        entry.set_perm(0o644);

        // Let the topmost filter fill out any header metadata it captured
        // (mirrors `__archive_read_header(a, entry)`).
        ctx.apply_filter_header(entry);

        Ok(ArchiveStatus::Ok)
    }

    fn read_data(
        &mut self,
        ctx: &mut ReadContext<'_>,
        buf: &mut Vec<u8>,
    ) -> ArchiveResult<ReadDataStatus> {
        if self.end_of_file {
            buf.clear();
            return Ok(ReadDataStatus::Eof {
                offset: self.offset,
            });
        }

        let remaining_to_max = i64::MAX - self.offset;
        if remaining_to_max == 0 {
            buf.clear();
            return Err(ArchiveError::fatal(
                ERRNO_RANGE,
                "Raw stream offset overflow",
            ));
        }

        let max_chunk = usize::try_from(remaining_to_max)
            .unwrap_or(usize::MAX)
            .min(RAW_STREAM_CHUNK_SIZE);
        buf.resize(max_chunk, 0);

        let n = ctx.read_into(&mut buf[..max_chunk])?;
        if n == 0 {
            self.end_of_file = true;
            buf.clear();
            return Ok(ReadDataStatus::Eof {
                offset: self.offset,
            });
        }

        buf.truncate(n);
        let start_offset = self.offset;
        let n_i64 = i64::try_from(n)
            .map_err(|_| ArchiveError::fatal(ERRNO_RANGE, "Raw stream offset overflow"))?;
        self.offset = self
            .offset
            .checked_add(n_i64)
            .ok_or_else(|| ArchiveError::fatal(ERRNO_RANGE, "Raw stream offset overflow"))?;

        Ok(ReadDataStatus::Data {
            offset: start_offset,
            len: n,
        })
    }

    fn read_data_skip(&mut self, _ctx: &mut ReadContext<'_>) -> ArchiveResult<ArchiveStatus> {
        self.end_of_file = true;
        Ok(ArchiveStatus::Ok)
    }
}

/// Stateless [`ReadFormatFactory`] for [`RawReadFormat`].
#[derive(Debug, Default, Clone, Copy)]
pub struct RawReadFormatFactory;

impl ReadFormatFactory for RawReadFormatFactory {
    fn name(&self) -> &'static str {
        "raw"
    }

    fn format_code(&self) -> FormatCode {
        FormatCode::RAW
    }

    fn create(&self) -> Box<dyn ReadFormat> {
        Box::new(RawReadFormat::new())
    }

    fn handler_key(&self) -> Option<(std::any::TypeId, &'static str)> {
        Some((std::any::TypeId::of::<RawReadFormat>(), "raw"))
    }

    fn stateless_bid(
        &self,
        ctx: &mut ReadContext<'_>,
        best_bid: i32,
    ) -> ArchiveResult<Option<i32>> {
        if best_bid < 1 && !ctx.peek(1)?.is_empty() {
            Ok(Some(1))
        } else {
            Ok(Some(-1))
        }
    }
}

/// Register the `raw` read format on `reader`
/// (`archive_read_support_format_raw`).
pub fn support_format_raw(reader: &mut ArchiveReader<'_>) -> ArchiveResult<ArchiveStatus> {
    reader.register_format(Box::new(RawReadFormat::new()))
}

// ---------------------------------------------------------------------------
// Raw format writer (`archive_write_set_format_raw.c`)
// ---------------------------------------------------------------------------

/// Streaming raw-stream writer (`ARCHIVE_FORMAT_RAW`).
///
/// Writes a single regular file's raw payload directly to the output filter
/// chain with no archive framing. Rejects non-regular entries and any second
/// entry with `ARCHIVE_FATAL` (`ERANGE`), matching
/// `archive_write_set_format_raw.c`.
#[derive(Debug, Default)]
pub struct RawWriteFormat {
    entries_written: usize,
}

impl RawWriteFormat {
    /// Construct a new raw-format writer.
    #[inline]
    pub const fn new() -> Self {
        Self { entries_written: 0 }
    }
}

impl WriteFormat for RawWriteFormat {
    fn name(&self) -> &str {
        "raw"
    }

    fn format_code(&self) -> FormatCode {
        FormatCode::RAW
    }

    fn format_display_name(&self) -> Cow<'static, str> {
        Cow::Borrowed("RAW")
    }

    fn supports_options(&self) -> bool {
        false
    }

    fn write_header(
        &mut self,
        _ctx: &mut WriteContext<'_>,
        entry: &ArchiveEntry,
    ) -> ArchiveResult<ArchiveStatus> {
        if entry.filetype() != AE_IFREG {
            return Err(ArchiveError::fatal(
                ERRNO_RANGE,
                "Raw format only supports filetype AE_IFREG",
            ));
        }

        if self.entries_written > 0 {
            return Err(ArchiveError::fatal(
                ERRNO_RANGE,
                "Raw format only supports one entry per archive",
            ));
        }

        self.entries_written += 1;
        Ok(ArchiveStatus::Ok)
    }

    fn write_data(&mut self, ctx: &mut WriteContext<'_>, data: &[u8]) -> ArchiveResult<usize> {
        ctx.write_output(data)?;
        Ok(data.len())
    }
}

/// Stateless [`WriteFormatFactory`] for [`RawWriteFormat`].
#[derive(Debug, Default, Clone, Copy)]
pub struct RawWriteFormatFactory;

impl WriteFormatFactory for RawWriteFormatFactory {
    fn name(&self) -> &'static str {
        "raw"
    }

    fn format_code(&self) -> FormatCode {
        FormatCode::RAW
    }

    fn create(&self) -> Box<dyn WriteFormat> {
        Box::new(RawWriteFormat::new())
    }
}

/// Configure `writer` to emit the `raw` format
/// (`archive_write_set_format_raw`).
pub fn set_format_raw(writer: &mut ArchiveWriter<'_>) -> ArchiveResult<ArchiveStatus> {
    writer.set_format(Box::new(RawWriteFormat::new()))
}

// ---------------------------------------------------------------------------
// Unit tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use libarchive_entry::entry::{AE_IFDIR, AE_IFLNK};

    #[test]
    fn empty_reader_recognizes_zero_byte_input() {
        let mut reader = ArchiveReader::new();
        reader.support_filter_none().unwrap();
        support_format_empty(&mut reader).unwrap();
        reader.open_memory(b"").unwrap();

        assert!(reader.next_header().unwrap().is_none());
        assert_eq!(reader.format(), FormatCode::EMPTY);
        assert_eq!(reader.format_name(), Some("Empty file"));
    }

    #[test]
    fn empty_reader_rejects_non_empty_input() {
        let mut reader = ArchiveReader::new();
        reader.support_filter_none().unwrap();
        support_format_empty(&mut reader).unwrap();
        let err = reader.open_memory(b"hello").unwrap_err();
        assert!(err.is_fatal());
    }

    #[test]
    fn raw_reader_rejects_empty_input() {
        let mut reader = ArchiveReader::new();
        reader.support_filter_none().unwrap();
        support_format_raw(&mut reader).unwrap();
        let err = reader.open_memory(b"").unwrap_err();
        assert!(err.is_fatal());
    }

    #[test]
    fn empty_and_raw_coexist_during_bidding() {
        // Empty input selects `empty`.
        let mut reader = ArchiveReader::new();
        reader.support_filter_none().unwrap();
        support_format_empty(&mut reader).unwrap();
        support_format_raw(&mut reader).unwrap();
        reader.open_memory(b"").unwrap();
        assert!(reader.next_header().unwrap().is_none());
        assert_eq!(reader.format(), FormatCode::EMPTY);

        // Non-empty input selects `raw`.
        let mut reader = ArchiveReader::new();
        reader.support_filter_none().unwrap();
        support_format_empty(&mut reader).unwrap();
        support_format_raw(&mut reader).unwrap();
        reader.open_memory(b"payload").unwrap();
        let (entry, status) = reader.next_header().unwrap().unwrap();
        assert_eq!(status, ArchiveStatus::Ok);
        assert_eq!(reader.format(), FormatCode::RAW);
        assert_eq!(reader.format_name(), Some("raw"));
        assert_eq!(entry.pathname(), Some("data"));
        assert_eq!(entry.filetype(), AE_IFREG);
        assert_eq!(entry.perm(), 0o644);
        assert!(!entry.size_is_set());

        let mut out = Vec::new();
        let mut buf = [0u8; 4];
        loop {
            let n = reader.read_data(&mut buf).unwrap();
            if n == 0 {
                break;
            }
            out.extend_from_slice(&buf[..n]);
        }
        assert_eq!(out, b"payload");
        assert!(reader.next_header().unwrap().is_none());
    }

    #[test]
    fn raw_reader_streams_large_payload_and_skip_works() {
        let payload: Vec<u8> = (0..200_000).map(|i| (i % 251) as u8).collect();

        // Full streaming read across multiple 64 KiB chunks.
        let mut reader = ArchiveReader::new();
        reader.support_filter_none().unwrap();
        support_format_raw(&mut reader).unwrap();
        reader.open_memory(&payload).unwrap();
        let _ = reader.next_header().unwrap().unwrap();

        let mut collected = Vec::new();
        let mut chunk = vec![0u8; 16_384];
        loop {
            let n = reader.read_data(&mut chunk).unwrap();
            if n == 0 {
                break;
            }
            collected.extend_from_slice(&chunk[..n]);
        }
        assert_eq!(collected, payload);
        assert!(reader.next_header().unwrap().is_none());

        // Skipping data transitions cleanly to EOF on next_header.
        let mut reader = ArchiveReader::new();
        reader.support_filter_none().unwrap();
        support_format_raw(&mut reader).unwrap();
        reader.open_memory(&payload).unwrap();
        let _ = reader.next_header().unwrap().unwrap();
        reader.read_data_skip().unwrap();
        assert!(reader.next_header().unwrap().is_none());
    }

    #[test]
    fn raw_reader_propagates_gzip_filter_header_metadata() {
        // Build a gzip member with FNAME="hello.txt" and MTIME=1_700_000_000.
        let mut gz_out = Vec::new();
        {
            let mut writer = ArchiveWriter::new();
            writer.add_filter_gzip().unwrap();
            set_format_raw(&mut writer).unwrap();
            writer.open_vec(&mut gz_out).unwrap();
            let mut entry = ArchiveEntry::new();
            entry.set_pathname("ignored.bin");
            entry.set_filetype(AE_IFREG);
            entry.set_perm(0o644);
            entry.set_size(11);
            writer.write_header(&entry).unwrap();
            writer.write_data_all(b"hello world").unwrap();
            writer.close().unwrap();
        }

        // Inject FNAME and MTIME into the raw gzip header if absent, or verify
        // a hand-crafted gzip stream with FNAME + MTIME.
        // Here we craft a valid gzip stream with MTIME=1700000000, FNAME="secret.txt".
        assert!(!gz_out.is_empty());
        // Replace header bytes 0..10 (standard 10-byte gzip header) with FNAME flag.
        let mut custom_gz = Vec::new();
        custom_gz.extend_from_slice(&[0x1f, 0x8b, 0x08, 0x08]); // ID1, ID2, CM=deflate, FLG=FNAME
        custom_gz.extend_from_slice(&1_700_000_000u32.to_le_bytes()); // MTIME
        custom_gz.extend_from_slice(&[0x00, 0x03]); // XFL, OS=Unix
        custom_gz.extend_from_slice(b"secret.txt\0"); // FNAME
        custom_gz.extend_from_slice(&gz_out[10..]); // deflate stream + CRC32 + ISIZE

        let mut reader = ArchiveReader::new();
        reader.support_filter_gzip().unwrap();
        support_format_raw(&mut reader).unwrap();
        reader.open_memory(&custom_gz).unwrap();

        let (entry, _) = reader.next_header().unwrap().unwrap();
        assert_eq!(entry.pathname(), Some("secret.txt"));
        assert_eq!(entry.mtime(), 1_700_000_000);
        assert_eq!(entry.filetype(), AE_IFREG);

        let mut data = Vec::new();
        let mut buf = [0u8; 64];
        loop {
            let n = reader.read_data(&mut buf).unwrap();
            if n == 0 {
                break;
            }
            data.extend_from_slice(&buf[..n]);
        }
        assert_eq!(data, b"hello world");
    }

    #[test]
    fn raw_writer_roundtrip_and_error_checks() {
        // Roundtrip regular file through RawWriteFormat -> RawReadFormat.
        let mut archive = Vec::new();
        {
            let mut writer = ArchiveWriter::new();
            set_format_raw(&mut writer).unwrap();
            assert_eq!(writer.format(), FormatCode::RAW);
            assert_eq!(writer.format_name(), Some("RAW"));
            writer.open_vec(&mut archive).unwrap();

            let mut entry = ArchiveEntry::new();
            entry.set_pathname("file.bin");
            entry.set_filetype(AE_IFREG);
            entry.set_size(12);
            writer.write_header(&entry).unwrap();
            assert_eq!(writer.write_data(b"hello ").unwrap(), 6);
            assert_eq!(writer.write_data(b"world!").unwrap(), 6);
            writer.finish_entry().unwrap();
            writer.close().unwrap();
        }
        assert_eq!(archive, b"hello world!");

        // Read back with RawReadFormat.
        let mut reader = ArchiveReader::new();
        reader.support_filter_none().unwrap();
        support_format_raw(&mut reader).unwrap();
        reader.open_memory(&archive).unwrap();
        let (entry, _) = reader.next_header().unwrap().unwrap();
        assert_eq!(entry.pathname(), Some("data"));
        let mut buf = [0u8; 32];
        let n = reader.read_data(&mut buf).unwrap();
        assert_eq!(&buf[..n], b"hello world!");
        assert!(reader.next_header().unwrap().is_none());

        // Second entry must fail with ARCHIVE_FATAL (ERANGE).
        {
            let mut out = Vec::new();
            let mut writer = ArchiveWriter::new();
            set_format_raw(&mut writer).unwrap();
            writer.open_vec(&mut out).unwrap();

            let mut first = ArchiveEntry::new();
            first.set_pathname("first.bin");
            first.set_filetype(AE_IFREG);
            first.set_size(3);
            writer.write_header(&first).unwrap();
            writer.write_data_all(b"abc").unwrap();
            writer.finish_entry().unwrap();

            let mut second = ArchiveEntry::new();
            second.set_pathname("second.bin");
            second.set_filetype(AE_IFREG);
            second.set_size(3);
            let err = writer.write_header(&second).unwrap_err();
            assert!(err.is_fatal());
            assert_eq!(err.errno(), ERRNO_RANGE);
            assert!(err.message().contains("one entry"));
        }

        // Non-regular file types must be rejected.
        for bad_ft in [AE_IFDIR, AE_IFLNK] {
            let mut out = Vec::new();
            let mut writer = ArchiveWriter::new();
            set_format_raw(&mut writer).unwrap();
            writer.open_vec(&mut out).unwrap();

            let mut entry = ArchiveEntry::new();
            entry.set_pathname("bad");
            entry.set_filetype(bad_ft);
            let err = writer.write_header(&entry).unwrap_err();
            assert!(err.is_fatal());
            assert_eq!(err.errno(), ERRNO_RANGE);
            assert!(err.message().contains("AE_IFREG"));
        }
    }
}
