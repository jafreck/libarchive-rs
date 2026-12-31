//! Pass-through `none` read/write filters, raw [`ReadSource`] adapters, and
//! libarchive-compatible blocking [`WriteSink`] implementation.
//!
//! Mirrors `archive_read_support_filter_none.c`,
//! `archive_write_add_filter_none.c`, and the client blocking layer in
//! `archive_write.c`.

use std::io::{self, Read, Seek, SeekFrom, Write};

use crate::core::codes::FilterCode;
use crate::core::error::{ArchiveError, ArchiveResult, ArchiveStatus, ARCHIVE_ERRNO_MISC};

use crate::filters::traits::{
    BlockConfig, ReadFilter, ReadSource, SeekWhence, WriteFilter, WriteSink,
};

/// Zero-copy [`ReadSource`] over an in-memory byte slice.
///
/// Supports optional chunk-size capping and seek disabling for streaming tests
/// (e.g., `libarchive-probe inspect --chunk-size N --no-seek`).
#[derive(Debug, Clone)]
pub struct SliceReadSource<'a> {
    data: &'a [u8],
    pos: usize,
    chunk_size: Option<usize>,
    seekable: bool,
    skippable: bool,
}

impl<'a> SliceReadSource<'a> {
    /// Create a seekable, skippable slice source.
    #[inline]
    pub const fn new(data: &'a [u8]) -> Self {
        Self {
            data,
            pos: 0,
            chunk_size: None,
            seekable: true,
            skippable: true,
        }
    }

    /// Cap the number of bytes returned per `read()` call.
    #[inline]
    pub const fn with_chunk_size(mut self, chunk_size: usize) -> Self {
        self.chunk_size = Some(if chunk_size == 0 { 1 } else { chunk_size });
        self
    }

    /// Enable or disable seeking on this source.
    #[inline]
    pub const fn with_seekable(mut self, seekable: bool) -> Self {
        self.seekable = seekable;
        self
    }

    /// Enable or disable optimized skipping on this source.
    #[inline]
    pub const fn with_skippable(mut self, skippable: bool) -> Self {
        self.skippable = skippable;
        self
    }
}

impl ReadSource for SliceReadSource<'_> {
    fn read(&mut self, buf: &mut [u8]) -> ArchiveResult<usize> {
        if buf.is_empty() || self.pos >= self.data.len() {
            return Ok(0);
        }
        let remaining = self.data.len() - self.pos;
        let cap = self.chunk_size.map_or(buf.len(), |c| buf.len().min(c));
        let n = remaining.min(cap);
        buf[..n].copy_from_slice(&self.data[self.pos..self.pos + n]);
        self.pos += n;
        Ok(n)
    }

    fn can_skip(&self) -> bool {
        self.skippable
    }

    fn skip(&mut self, request: u64) -> ArchiveResult<u64> {
        if !self.skippable || self.pos >= self.data.len() {
            return Ok(0);
        }
        let remaining = (self.data.len() - self.pos) as u64;
        let advance = remaining.min(request);
        self.pos += advance as usize;
        Ok(advance)
    }

    fn can_seek(&self) -> bool {
        self.seekable
    }

    fn seek(&mut self, offset: i64, whence: SeekWhence) -> ArchiveResult<u64> {
        if !self.seekable {
            return Err(ArchiveError::failed(
                ARCHIVE_ERRNO_MISC,
                "Seeking is not supported on this stream",
            ));
        }
        let len_i64 = i64::try_from(self.data.len()).map_err(|_| {
            ArchiveError::fatal(ARCHIVE_ERRNO_MISC, "Slice length exceeds i64::MAX")
        })?;
        let base = match whence {
            SeekWhence::Start => 0i64,
            SeekWhence::Current => self.pos as i64,
            SeekWhence::End => len_i64,
        };
        let target = base
            .checked_add(offset)
            .ok_or_else(|| ArchiveError::fatal(ARCHIVE_ERRNO_MISC, "Seek offset overflow"))?;
        if target < 0 || target > len_i64 {
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_MISC,
                "Seek position is outside the input",
            ));
        }
        self.pos = target as usize;
        Ok(target as u64)
    }

    #[inline]
    fn as_remaining_slice(&self) -> Option<&[u8]> {
        if self.chunk_size.is_none() && self.skippable {
            Some(&self.data[self.pos..])
        } else {
            None
        }
    }

    #[inline]
    fn slice_at(&self, start: usize, len: usize) -> Option<&[u8]> {
        if self.chunk_size.is_none() && self.skippable {
            self.data.get(start..start.checked_add(len)?)
        } else {
            None
        }
    }
}

/// Non-seekable [`ReadSource`] wrapping any [`std::io::Read`].
#[derive(Debug)]
pub struct IoReadSource<R> {
    inner: R,
    chunk_size: Option<usize>,
}

impl<R: Read> IoReadSource<R> {
    /// Wrap a `std::io::Read` stream as a non-seekable [`ReadSource`].
    #[inline]
    pub const fn new(inner: R) -> Self {
        Self {
            inner,
            chunk_size: None,
        }
    }

    /// Cap the number of bytes requested per `read()` call.
    #[inline]
    pub const fn with_chunk_size(mut self, chunk_size: usize) -> Self {
        self.chunk_size = Some(if chunk_size == 0 { 1 } else { chunk_size });
        self
    }

    /// Borrow the underlying reader.
    #[inline]
    pub const fn get_ref(&self) -> &R {
        &self.inner
    }

    /// Consume the adapter and return the underlying reader.
    #[inline]
    pub fn into_inner(self) -> R {
        self.inner
    }
}

impl<R: Read + Send> ReadSource for IoReadSource<R> {
    fn read(&mut self, buf: &mut [u8]) -> ArchiveResult<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let max_len = self.chunk_size.map_or(buf.len(), |c| buf.len().min(c));
        let slice = &mut buf[..max_len];
        loop {
            match self.inner.read(slice) {
                Ok(n) => return Ok(n),
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(err) => return Err(ArchiveError::from_io(ArchiveStatus::Fatal, &err)),
            }
        }
    }
}

/// Seekable [`ReadSource`] wrapping any [`std::io::Read`] + [`std::io::Seek`].
#[derive(Debug)]
pub struct SeekableReadSource<R> {
    inner: R,
    chunk_size: Option<usize>,
}

impl<R: Read + Seek> SeekableReadSource<R> {
    /// Wrap a seekable reader as a [`ReadSource`].
    #[inline]
    pub const fn new(inner: R) -> Self {
        Self {
            inner,
            chunk_size: None,
        }
    }

    /// Cap the number of bytes requested per `read()` call.
    #[inline]
    pub const fn with_chunk_size(mut self, chunk_size: usize) -> Self {
        self.chunk_size = Some(if chunk_size == 0 { 1 } else { chunk_size });
        self
    }

    /// Borrow the underlying reader.
    #[inline]
    pub const fn get_ref(&self) -> &R {
        &self.inner
    }

    /// Consume the adapter and return the underlying reader.
    #[inline]
    pub fn into_inner(self) -> R {
        self.inner
    }
}

impl<R: Read + Seek + Send> ReadSource for SeekableReadSource<R> {
    fn read(&mut self, buf: &mut [u8]) -> ArchiveResult<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let max_len = self.chunk_size.map_or(buf.len(), |c| buf.len().min(c));
        let slice = &mut buf[..max_len];
        loop {
            match self.inner.read(slice) {
                Ok(n) => return Ok(n),
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(err) => return Err(ArchiveError::from_io(ArchiveStatus::Fatal, &err)),
            }
        }
    }

    fn can_seek(&self) -> bool {
        true
    }

    fn seek(&mut self, offset: i64, whence: SeekWhence) -> ArchiveResult<u64> {
        let cur = self
            .inner
            .stream_position()
            .map_err(|e| ArchiveError::from_io(ArchiveStatus::Fatal, &e))?;
        let end = self
            .inner
            .seek(SeekFrom::End(0))
            .map_err(|e| ArchiveError::from_io(ArchiveStatus::Fatal, &e))?;
        let base = match whence {
            SeekWhence::Start => 0i128,
            SeekWhence::Current => i128::from(cur),
            SeekWhence::End => i128::from(end),
        };
        let target = base + i128::from(offset);
        if target < 0 || target > i128::from(end) {
            let _ = self.inner.seek(SeekFrom::Start(cur));
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_MISC,
                "Seek position is outside the input",
            ));
        }
        let target_u64 = target as u64;
        self.inner
            .seek(SeekFrom::Start(target_u64))
            .map_err(|e| ArchiveError::from_io(ArchiveStatus::Fatal, &e))
    }
}

/// Bottom-layer `none` read filter wrapping a raw [`ReadSource`].
///
/// Mirrors `none_reader_vtable` in `archive_read.c`.
pub struct NoneReadFilter<'a> {
    source: Box<dyn ReadSource + 'a>,
}

impl<'a> NoneReadFilter<'a> {
    /// Wrap a raw [`ReadSource`] as the bottom `none` filter layer.
    #[inline]
    pub fn new(source: Box<dyn ReadSource + 'a>) -> Self {
        Self { source }
    }
}

impl ReadFilter for NoneReadFilter<'_> {
    #[inline]
    fn code(&self) -> FilterCode {
        FilterCode::None
    }

    #[inline]
    fn name(&self) -> &str {
        "none"
    }

    fn read(&mut self, dst: &mut [u8]) -> ArchiveResult<usize> {
        self.source.read(dst)
    }

    fn can_skip(&self) -> bool {
        self.source.can_skip()
    }

    fn skip(&mut self, request: u64) -> ArchiveResult<u64> {
        self.source.skip(request)
    }

    fn can_seek(&self) -> bool {
        self.source.can_seek()
    }

    fn seek(&mut self, offset: i64, whence: SeekWhence) -> ArchiveResult<u64> {
        self.source.seek(offset, whence)
    }

    fn close(&mut self) -> ArchiveResult<()> {
        self.source.close()
    }

    #[inline]
    fn as_remaining_slice(&self) -> Option<&[u8]> {
        self.source.as_remaining_slice()
    }

    #[inline]
    fn slice_at(&self, start: usize, len: usize) -> Option<&[u8]> {
        self.source.slice_at(start, len)
    }
}

/// Pass-through `none` write filter.
///
/// Mirrors `archive_write_add_filter_none.c`.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoneWriteFilter;

impl NoneWriteFilter {
    /// Construct a new pass-through `none` write filter.
    #[inline]
    pub const fn new() -> Self {
        Self
    }
}

impl WriteFilter for NoneWriteFilter {
    #[inline]
    fn code(&self) -> FilterCode {
        FilterCode::None
    }

    #[inline]
    fn name(&self) -> &str {
        "none"
    }

    fn write(&mut self, data: &[u8], next: &mut dyn WriteSink) -> ArchiveResult<()> {
        next.write_all(data)
    }

    fn flush(&mut self, next: &mut dyn WriteSink) -> ArchiveResult<()> {
        next.flush()
    }

    fn finish(&mut self, next: &mut dyn WriteSink) -> ArchiveResult<()> {
        next.flush()
    }
}

/// [`WriteSink`] adapter over any [`std::io::Write`].
#[derive(Debug)]
pub struct IoWriteSink<W> {
    inner: W,
}

impl<W: Write> IoWriteSink<W> {
    /// Wrap a `std::io::Write` target as a [`WriteSink`].
    #[inline]
    pub const fn new(inner: W) -> Self {
        Self { inner }
    }

    /// Borrow the inner writer.
    #[inline]
    pub const fn get_ref(&self) -> &W {
        &self.inner
    }

    /// Mutably borrow the inner writer.
    #[inline]
    pub fn get_mut(&mut self) -> &mut W {
        &mut self.inner
    }

    /// Unwrap and return the inner writer.
    #[inline]
    pub fn into_inner(self) -> W {
        self.inner
    }
}

impl<W: Write + Send> WriteSink for IoWriteSink<W> {
    fn write_all(&mut self, mut data: &[u8]) -> ArchiveResult<()> {
        while !data.is_empty() {
            match self.inner.write(data) {
                Ok(0) => {
                    return Err(ArchiveError::fatal(
                        ARCHIVE_ERRNO_MISC,
                        "Write callback returned 0 bytes",
                    ));
                }
                Ok(n) => data = &data[n..],
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(err) => return Err(ArchiveError::from_io(ArchiveStatus::Fatal, &err)),
            }
        }
        Ok(())
    }

    fn flush(&mut self) -> ArchiveResult<()> {
        loop {
            match self.inner.flush() {
                Ok(()) => return Ok(()),
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(err) => return Err(ArchiveError::from_io(ArchiveStatus::Fatal, &err)),
            }
        }
    }
}

/// In-memory [`WriteSink`] appending directly into an owned `Vec<u8>`.
#[derive(Debug, Default, Clone)]
pub struct VecWriteSink {
    buf: Vec<u8>,
}

impl VecWriteSink {
    /// Create an empty `VecWriteSink`.
    #[inline]
    pub const fn new() -> Self {
        Self { buf: Vec::new() }
    }

    /// View the accumulated output bytes.
    #[inline]
    pub fn as_slice(&self) -> &[u8] {
        &self.buf
    }

    /// Consume the sink and return the accumulated bytes.
    #[inline]
    pub fn into_inner(self) -> Vec<u8> {
        self.buf
    }
}

impl WriteSink for VecWriteSink {
    fn write_all(&mut self, data: &[u8]) -> ArchiveResult<()> {
        self.buf.extend_from_slice(data);
        Ok(())
    }
}

/// Client output blocking and final-block zero-padding layer matching
/// `archive_write_client_{open,write,close}` in `archive_write.c`.
pub struct BlockingWriteSink<'a> {
    inner: Box<dyn WriteSink + 'a>,
    config: BlockConfig,
    buffer: Vec<u8>,
    bytes_written: u64,
    closed: bool,
}

impl<'a> BlockingWriteSink<'a> {
    /// Wrap a raw [`WriteSink`] with the given [`BlockConfig`].
    pub fn new(inner: Box<dyn WriteSink + 'a>, config: BlockConfig) -> Self {
        Self {
            inner,
            config,
            buffer: Vec::new(),
            bytes_written: 0,
            closed: false,
        }
    }

    /// Return the current [`BlockConfig`].
    #[inline]
    pub const fn config(&self) -> BlockConfig {
        self.config
    }

    /// Update the blocking configuration before opening.
    #[inline]
    pub fn set_config(&mut self, config: BlockConfig) {
        self.config = config;
    }

    /// Total bytes submitted to this client blocking sink (before final padding).
    #[inline]
    pub const fn bytes_written(&self) -> u64 {
        self.bytes_written
    }

    /// Prepare the internal block buffer (mirrors `archive_write_client_open`).
    pub fn open(&mut self) -> ArchiveResult<()> {
        self.buffer.clear();
        if self.config.bytes_per_block > 0 {
            self.buffer.reserve(self.config.bytes_per_block);
        }
        Ok(())
    }

    /// Pad any pending partial block according to `bytes_in_last_block` and
    /// close the underlying sink (mirrors `archive_write_client_close`).
    pub fn close_and_pad(&mut self) -> ArchiveResult<()> {
        if self.closed {
            return Ok(());
        }
        self.closed = true;

        let mut first_err: Option<ArchiveError> = None;

        if !self.buffer.is_empty() && self.config.bytes_per_block > 0 {
            let block_len = self.buffer.len();
            let bpb = self.config.bytes_per_block;
            let target_len = if self.config.bytes_in_last_block <= 0 {
                bpb
            } else {
                let bilb = self.config.bytes_in_last_block as usize;
                let rounded = block_len
                    .checked_add(bilb - 1)
                    .map_or(bpb, |v| (v / bilb).saturating_mul(bilb));
                rounded.min(bpb)
            };
            if block_len < target_len {
                self.buffer.resize(target_len, 0);
            }
            if let Err(err) = self.inner.write_all(&self.buffer) {
                first_err = Some(err);
            }
            self.buffer.clear();
        }

        if let Err(err) = self.inner.close() {
            if first_err.is_none() {
                first_err = Some(err);
            }
        }

        match first_err {
            Some(err) => Err(err),
            None => Ok(()),
        }
    }
}

impl WriteSink for BlockingWriteSink<'_> {
    fn write_all(&mut self, mut data: &[u8]) -> ArchiveResult<()> {
        if self.closed {
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_MISC,
                "Write sink is already closed",
            ));
        }
        if data.is_empty() {
            return Ok(());
        }
        self.bytes_written = self
            .bytes_written
            .checked_add(data.len() as u64)
            .ok_or_else(|| {
                ArchiveError::fatal(ARCHIVE_ERRNO_MISC, "Written byte count overflow")
            })?;

        let bpb = self.config.bytes_per_block;
        if bpb == 0 {
            return self.inner.write_all(data);
        }

        if !self.buffer.is_empty() {
            let space = bpb - self.buffer.len();
            let to_copy = data.len().min(space);
            self.buffer.extend_from_slice(&data[..to_copy]);
            data = &data[to_copy..];
            if self.buffer.len() == bpb {
                self.inner.write_all(&self.buffer)?;
                self.buffer.clear();
            }
        }

        while data.len() >= bpb {
            self.inner.write_all(&data[..bpb])?;
            data = &data[bpb..];
        }

        if !data.is_empty() {
            self.buffer.extend_from_slice(data);
        }

        Ok(())
    }

    fn flush(&mut self) -> ArchiveResult<()> {
        self.inner.flush()
    }

    fn set_bytes_in_last_block(&mut self, bytes_in_last_block: i32) {
        self.config.bytes_in_last_block = bytes_in_last_block;
    }

    fn close(&mut self) -> ArchiveResult<()> {
        self.close_and_pad()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn slice_read_source_chunking_skip_and_seek() {
        let data = b"0123456789abcdef";
        let mut src = SliceReadSource::new(data).with_chunk_size(4);
        assert!(src.can_seek());
        assert!(src.can_skip());

        let mut buf = [0u8; 10];
        assert_eq!(src.read(&mut buf).unwrap(), 4);
        assert_eq!(&buf[..4], b"0123");

        assert_eq!(src.skip(5).unwrap(), 5);
        assert_eq!(src.seek(0, SeekWhence::Current).unwrap(), 9);
        assert_eq!(src.seek(-3, SeekWhence::End).unwrap(), 13);
        assert_eq!(src.read(&mut buf).unwrap(), 3);
        assert_eq!(&buf[..3], b"def");
        assert_eq!(src.read(&mut buf).unwrap(), 0);

        // Out-of-bounds seeks fail cleanly
        assert!(src.seek(-1, SeekWhence::Start).is_err());
        assert!(src.seek(1, SeekWhence::End).is_err());

        // Non-seekable & non-skippable toggles
        let mut noseek = SliceReadSource::new(data)
            .with_seekable(false)
            .with_skippable(false);
        assert!(!noseek.can_seek());
        assert!(!noseek.can_skip());
        assert_eq!(noseek.skip(4).unwrap(), 0);
        assert_eq!(
            noseek.seek(0, SeekWhence::Start).unwrap_err().status(),
            ArchiveStatus::Failed
        );
    }

    #[test]
    fn io_and_seekable_read_sources() {
        let mut io_src = IoReadSource::new(Cursor::new(b"abcdef".to_vec())).with_chunk_size(2);
        assert!(!io_src.can_seek());
        let mut out = [0u8; 6];
        assert_eq!(io_src.read(&mut out).unwrap(), 2);
        assert_eq!(&out[..2], b"ab");

        let mut seek_src =
            SeekableReadSource::new(Cursor::new(b"abcdef".to_vec())).with_chunk_size(3);
        assert!(seek_src.can_seek());
        assert_eq!(seek_src.seek(2, SeekWhence::Start).unwrap(), 2);
        assert_eq!(seek_src.read(&mut out).unwrap(), 3);
        assert_eq!(&out[..3], b"cde");
        assert!(seek_src.seek(100, SeekWhence::Start).is_err());
        // Failed OOB seek restores previous stream position (5)
        assert_eq!(seek_src.seek(0, SeekWhence::Current).unwrap(), 5);
    }

    #[test]
    fn none_write_filter_and_blocking_sink_edge_cases() {
        let mut sink = VecWriteSink::new();
        let mut none = NoneWriteFilter::new();
        assert_eq!(none.code(), FilterCode::None);
        assert_eq!(none.name(), "none");
        none.open(&mut sink).unwrap();
        none.write(b"hello", &mut sink).unwrap();
        none.flush(&mut sink).unwrap();
        none.finish(&mut sink).unwrap();
        assert_eq!(sink.into_inner(), b"hello");

        // Blocking sink: bytes_in_last_block = 1 disables padding even with bytes_per_block > 0
        let mut out = Vec::new();
        {
            let mut blocking = BlockingWriteSink::new(
                Box::new(IoWriteSink::new(&mut out)),
                BlockConfig::new(16, 1),
            );
            blocking.open().unwrap();
            blocking.write_all(b"12345").unwrap();
            blocking.close().unwrap();
            assert_eq!(blocking.bytes_written(), 5);
            // Writing after close returns fatal error
            assert!(blocking.write_all(b"x").is_err());
        }
        assert_eq!(out, b"12345");
    }
}
