//! Streaming [`ReadSource`] adapters and `open_*` entry points for
//! [`ArchiveReader`]: memory slices, owned buffers, borrowed/owned POSIX file
//! descriptors, [`std::fs::File`], single/multi-volume filenames (including
//! stdin), generic [`std::io::Read`] streams, and custom callbacks.
//!
//! Mirrors `libarchive/archive_read_open_fd.c`,
//! `libarchive/archive_read_open_file.c`,
//! `libarchive/archive_read_open_filename.c`,
//! `libarchive/archive_read_open_memory.c`, and multi-volume client switching
//! in `libarchive/archive_read.c` in 100% safe Rust.

use std::fs::File;
use std::io::{Read, Seek};
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::path::{Path, PathBuf};

use crate::core::error::{
    ArchiveError, ArchiveResult, ArchiveStatus, ARCHIVE_ERRNO_MISC, ARCHIVE_ERRNO_PROGRAMMER,
};
use crate::core::state::{ArchiveMagic, ArchiveState};
use crate::filters::none::{IoReadSource, SeekableReadSource};
use crate::filters::traits::{ReadSource, SeekWhence};
use rustix::fs::{fstat, openat, seek, FileType, Mode, OFlags, RawMode, SeekFrom, Stat, CWD};
use rustix::io::Errno;

use crate::engine::read::ArchiveReader;

/// Default block size used by `open_file` (128 KiB, matching
/// `archive_read_open_file.c`).
pub const DEFAULT_FILE_BLOCK_SIZE: usize = 128 * 1024;

/// Default block size used by `open_filename` / `open_fd` when caller passes `0`
/// (64 KiB).
pub const DEFAULT_DISK_BLOCK_SIZE: usize = 64 * 1024;

/// Maximum power-of-two scaled disk block size (64 MiB, matching
/// `archive_read_open_filename.c`).
const MAX_DISK_BLOCK_SIZE: usize = 64 * 1024 * 1024;

/// Configuration options for opening archive sources.
///
/// Supports libarchive block-size tuning as well as streaming-test overrides
/// such as disabling seeking (`--no-seek`) or forcing small read chunks
/// (`--chunk-size N`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OpenOptions {
    /// Preferred I/O block size in bytes (`0` selects format/source default).
    pub block_size: usize,
    /// Optional hard cap on bytes returned per underlying `read()` call.
    pub chunk_size: Option<usize>,
    /// Whether seeking is permitted when supported by the underlying source.
    pub allow_seek: bool,
    /// Whether optimized skipping is permitted when supported by the source.
    pub allow_skip: bool,
    /// Whether regular files scale `block_size` to a power of two >= 64 KiB
    /// (matching `archive_read_open_filename.c`). Disabled automatically if
    /// `chunk_size` is set.
    pub scale_disk_block_size: bool,
}

impl Default for OpenOptions {
    fn default() -> Self {
        Self {
            block_size: DEFAULT_DISK_BLOCK_SIZE,
            chunk_size: None,
            allow_seek: true,
            allow_skip: true,
            scale_disk_block_size: true,
        }
    }
}

impl OpenOptions {
    /// Construct default [`OpenOptions`] with a specific `block_size`.
    #[inline]
    pub const fn with_block_size(block_size: usize) -> Self {
        Self {
            block_size,
            chunk_size: None,
            allow_seek: true,
            allow_skip: true,
            scale_disk_block_size: true,
        }
    }

    /// Cap each underlying `read()` call to at most `chunk_size` bytes.
    #[inline]
    pub const fn chunk_size(mut self, chunk_size: usize) -> Self {
        self.chunk_size = Some(if chunk_size == 0 { 1 } else { chunk_size });
        self.scale_disk_block_size = false;
        self
    }

    /// Enable or disable seeking on the opened source.
    #[inline]
    pub const fn allow_seek(mut self, allow_seek: bool) -> Self {
        self.allow_seek = allow_seek;
        self
    }

    /// Enable or disable optimized skipping on the opened source.
    #[inline]
    pub const fn allow_skip(mut self, allow_skip: bool) -> Self {
        self.allow_skip = allow_skip;
        self
    }

    #[inline]
    fn effective_block_size(self, default_size: usize, is_disk_like: bool) -> usize {
        if let Some(chunk) = self.chunk_size {
            return chunk.max(1);
        }
        let base = if self.block_size == 0 {
            default_size
        } else {
            self.block_size
        };
        if is_disk_like && self.scale_disk_block_size {
            let mut scaled = DEFAULT_DISK_BLOCK_SIZE;
            while scaled < base && scaled < MAX_DISK_BLOCK_SIZE {
                scaled = scaled.saturating_mul(2);
            }
            scaled
        } else {
            base.max(1)
        }
    }
}

// ---------------------------------------------------------------------------
// Helper utilities for POSIX fd operations via rustix
// ---------------------------------------------------------------------------

#[allow(clippy::unnecessary_cast)]
fn stat_file_type(st: &Stat) -> FileType {
    FileType::from_raw_mode(st.st_mode as RawMode)
}

#[allow(clippy::unnecessary_cast)]
fn stat_dev_ino(st: &Stat) -> (u64, i64) {
    (st.st_dev as u64, st.st_ino as i64)
}

fn read_fd_eintr(fd: BorrowedFd<'_>, dst: &mut [u8], label: &str) -> ArchiveResult<usize> {
    loop {
        match rustix::io::read(fd, &mut *dst) {
            Ok(n) => return Ok(n),
            Err(Errno::INTR) => continue,
            Err(err) => {
                return Err(ArchiveError::fatal(
                    err.raw_os_error(),
                    format!("Error reading {label}: {err}"),
                ));
            }
        }
    }
}

fn seek_fd_checked(
    fd: BorrowedFd<'_>,
    offset: i64,
    whence: SeekWhence,
    label: &str,
    espipe_as_failed: bool,
) -> ArchiveResult<u64> {
    let cur = match seek(fd, SeekFrom::Current(0)) {
        Ok(pos) => pos,
        Err(Errno::SPIPE) if espipe_as_failed => {
            return Err(ArchiveError::failed(
                Errno::SPIPE.raw_os_error(),
                format!("{label} is not seekable (PIPE)"),
            ));
        }
        Err(err) => {
            return Err(ArchiveError::fatal(
                err.raw_os_error(),
                format!("Error seeking in {label}: {err}"),
            ));
        }
    };

    let st = fstat(fd).map_err(|err| {
        ArchiveError::fatal(
            err.raw_os_error(),
            format!("Error seeking in {label}: {err}"),
        )
    })?;
    let is_regular = stat_file_type(&st) == FileType::RegularFile;
    let file_size = if is_regular {
        u64::try_from(st.st_size).map_err(|_| {
            ArchiveError::fatal(ARCHIVE_ERRNO_MISC, "Seek position is outside the input")
        })?
    } else {
        match seek(fd, SeekFrom::End(0)) {
            Ok(end) => end,
            Err(Errno::SPIPE) if espipe_as_failed => {
                return Err(ArchiveError::failed(
                    Errno::SPIPE.raw_os_error(),
                    format!("{label} is not seekable (PIPE)"),
                ));
            }
            Err(err) => {
                return Err(ArchiveError::fatal(
                    err.raw_os_error(),
                    format!("Error seeking in {label}: {err}"),
                ));
            }
        }
    };

    let base: i128 = match whence {
        SeekWhence::Start => 0,
        SeekWhence::Current => i128::from(cur),
        SeekWhence::End => i128::from(file_size),
    };
    let target = base + i128::from(offset);
    if target < 0 || target > i128::from(file_size) {
        if !is_regular {
            let _ = seek(fd, SeekFrom::Start(cur));
        }
        return Err(ArchiveError::fatal(
            ARCHIVE_ERRNO_MISC,
            "Seek position is outside the input",
        ));
    }
    let target_u64 = target as u64;
    if is_regular && target_u64 == cur {
        return Ok(cur);
    }

    match seek(fd, SeekFrom::Start(target_u64)) {
        Ok(new_pos) => Ok(new_pos),
        Err(Errno::SPIPE) if espipe_as_failed => Err(ArchiveError::failed(
            Errno::SPIPE.raw_os_error(),
            format!("{label} is not seekable (PIPE)"),
        )),
        Err(err) => Err(ArchiveError::fatal(
            err.raw_os_error(),
            format!("Error seeking in {label}: {err}"),
        )),
    }
}

fn skip_fd_lseek(
    fd: BorrowedFd<'_>,
    request: u64,
    file_size: i64,
    round_to_block: Option<usize>,
    use_lseek: &mut bool,
    label: &str,
) -> ArchiveResult<u64> {
    if !*use_lseek || request == 0 {
        return Ok(0);
    }

    let mut skip = request.min(i64::MAX as u64);
    if let Some(block_size) = round_to_block {
        let bs = block_size.max(1) as u64;
        skip = (skip / bs) * bs;
        if skip == 0 {
            return Ok(0);
        }
    }

    let size_u64 = u64::try_from(file_size).unwrap_or(0);
    match seek(fd, SeekFrom::Current(0)) {
        Ok(old_offset) => {
            if old_offset >= size_u64 || skip > size_u64 - old_offset {
                // Do not seek past EOF; fall back to read+discard.
                *use_lseek = false;
                return Ok(0);
            }
            match seek(fd, SeekFrom::Current(skip as i64)) {
                Ok(new_offset) if new_offset >= old_offset => Ok(new_offset - old_offset),
                Ok(_) => {
                    *use_lseek = false;
                    Ok(0)
                }
                Err(Errno::SPIPE) => {
                    *use_lseek = false;
                    Ok(0)
                }
                Err(err) => {
                    *use_lseek = false;
                    Err(ArchiveError::fatal(
                        err.raw_os_error(),
                        format!("Error seeking in {label}: {err}"),
                    ))
                }
            }
        }
        Err(Errno::SPIPE) => {
            *use_lseek = false;
            Ok(0)
        }
        Err(err) => {
            *use_lseek = false;
            Err(ArchiveError::fatal(
                err.raw_os_error(),
                format!("Error seeking in {label}: {err}"),
            ))
        }
    }
}

fn drain_pipe_fd(fd: BorrowedFd<'_>, block_size: usize) {
    let mut drain_buf = vec![0u8; block_size.clamp(1024, 64 * 1024)];
    loop {
        match rustix::io::read(fd, &mut drain_buf) {
            Ok(0) | Err(_) => break,
            Ok(_) => continue,
        }
    }
}

// ---------------------------------------------------------------------------
// MemoryReadSource & OwnedMemoryReadSource (`archive_read_open_memory.c`)
// ---------------------------------------------------------------------------

/// [`ReadSource`] over a borrowed byte slice matching
/// `archive_read_open_memory` and `archive_read_open_memory2`.
#[derive(Debug, Clone)]
pub struct MemoryReadSource<'a> {
    data: &'a [u8],
    pos: usize,
    read_size: usize,
    allow_seek: bool,
    allow_skip: bool,
}

impl<'a> MemoryReadSource<'a> {
    /// Create a full-speed seekable memory source (`archive_read_open_memory`).
    #[inline]
    pub const fn new(data: &'a [u8]) -> Self {
        Self {
            data,
            pos: 0,
            read_size: data.len(),
            allow_seek: true,
            allow_skip: true,
        }
    }

    /// Create a chunked memory source (`archive_read_open_memory2`) capping
    /// each read to `read_size` bytes and rounding skips down to multiples of
    /// `read_size`.
    #[inline]
    pub const fn with_read_size(data: &'a [u8], read_size: usize) -> Self {
        Self {
            data,
            pos: 0,
            read_size: if read_size == 0 { 1 } else { read_size },
            allow_seek: true,
            allow_skip: true,
        }
    }

    /// Configure seekability.
    #[inline]
    pub const fn allow_seek(mut self, allow_seek: bool) -> Self {
        self.allow_seek = allow_seek;
        self
    }

    /// Configure skippability.
    #[inline]
    pub const fn allow_skip(mut self, allow_skip: bool) -> Self {
        self.allow_skip = allow_skip;
        self
    }
}

impl ReadSource for MemoryReadSource<'_> {
    fn read(&mut self, buf: &mut [u8]) -> ArchiveResult<usize> {
        if buf.is_empty() || self.pos >= self.data.len() {
            return Ok(0);
        }
        let remaining = self.data.len() - self.pos;
        let max_chunk = if self.read_size == 0 {
            remaining
        } else {
            remaining.min(self.read_size)
        };
        let n = buf.len().min(max_chunk);
        buf[..n].copy_from_slice(&self.data[self.pos..self.pos + n]);
        self.pos += n;
        Ok(n)
    }

    fn can_skip(&self) -> bool {
        self.allow_skip
    }

    fn skip(&mut self, request: u64) -> ArchiveResult<u64> {
        if !self.allow_skip || self.pos >= self.data.len() {
            return Ok(0);
        }
        let remaining = (self.data.len() - self.pos) as u64;
        let mut advance = request.min(remaining);
        if self.read_size > 0 && self.read_size < self.data.len() {
            let rs = self.read_size as u64;
            advance = (advance / rs) * rs;
        }
        self.pos += advance as usize;
        Ok(advance)
    }

    fn can_seek(&self) -> bool {
        self.allow_seek
    }

    fn seek(&mut self, offset: i64, whence: SeekWhence) -> ArchiveResult<u64> {
        if !self.allow_seek {
            return Err(ArchiveError::failed(
                ARCHIVE_ERRNO_MISC,
                "Seeking is not supported on this stream",
            ));
        }
        let len_i128 = self.data.len() as i128;
        let base = match whence {
            SeekWhence::Start => 0i128,
            SeekWhence::Current => self.pos as i128,
            SeekWhence::End => len_i128,
        };
        let target = base + i128::from(offset);
        if target < 0 || target > len_i128 {
            return Err(ArchiveError::failed(
                ARCHIVE_ERRNO_MISC,
                "Seek position is outside the input",
            ));
        }
        self.pos = target as usize;
        Ok(target as u64)
    }

    #[inline]
    fn as_remaining_slice(&self) -> Option<&[u8]> {
        if self.allow_skip && self.read_size >= self.data.len() {
            Some(&self.data[self.pos..])
        } else {
            None
        }
    }

    #[inline]
    fn slice_at(&self, start: usize, len: usize) -> Option<&[u8]> {
        if self.allow_skip && self.read_size >= self.data.len() {
            self.data.get(start..start.checked_add(len)?)
        } else {
            None
        }
    }
}

/// Owned `'static` variant of [`MemoryReadSource`] backed by a `Vec<u8>`.
#[derive(Debug, Clone)]
pub struct OwnedMemoryReadSource {
    data: Vec<u8>,
    pos: usize,
    read_size: usize,
    allow_seek: bool,
    allow_skip: bool,
}

impl OwnedMemoryReadSource {
    /// Wrap an owned `Vec<u8>` as a seekable [`ReadSource`].
    pub fn new(data: Vec<u8>) -> Self {
        let len = data.len();
        Self {
            data,
            pos: 0,
            read_size: len,
            allow_seek: true,
            allow_skip: true,
        }
    }

    /// Override chunk size, seekability, and skippability via [`OpenOptions`].
    pub fn with_options(mut self, options: OpenOptions) -> Self {
        if let Some(chunk) = options.chunk_size {
            self.read_size = chunk.max(1);
        }
        self.allow_seek = options.allow_seek;
        self.allow_skip = options.allow_skip;
        self
    }
}

impl ReadSource for OwnedMemoryReadSource {
    fn read(&mut self, buf: &mut [u8]) -> ArchiveResult<usize> {
        let mut view = MemoryReadSource {
            data: &self.data,
            pos: self.pos,
            read_size: self.read_size,
            allow_seek: self.allow_seek,
            allow_skip: self.allow_skip,
        };
        let n = view.read(buf)?;
        self.pos = view.pos;
        Ok(n)
    }

    fn can_skip(&self) -> bool {
        self.allow_skip
    }

    fn skip(&mut self, request: u64) -> ArchiveResult<u64> {
        let mut view = MemoryReadSource {
            data: &self.data,
            pos: self.pos,
            read_size: self.read_size,
            allow_seek: self.allow_seek,
            allow_skip: self.allow_skip,
        };
        let n = view.skip(request)?;
        self.pos = view.pos;
        Ok(n)
    }

    fn can_seek(&self) -> bool {
        self.allow_seek
    }

    fn seek(&mut self, offset: i64, whence: SeekWhence) -> ArchiveResult<u64> {
        let mut view = MemoryReadSource {
            data: &self.data,
            pos: self.pos,
            read_size: self.read_size,
            allow_seek: self.allow_seek,
            allow_skip: self.allow_skip,
        };
        let pos = view.seek(offset, whence)?;
        self.pos = view.pos;
        Ok(pos)
    }

    #[inline]
    fn as_remaining_slice(&self) -> Option<&[u8]> {
        if self.allow_skip && self.read_size >= self.data.len() {
            Some(&self.data[self.pos..])
        } else {
            None
        }
    }

    #[inline]
    fn slice_at(&self, start: usize, len: usize) -> Option<&[u8]> {
        if self.allow_skip && self.read_size >= self.data.len() {
            self.data.get(start..start.checked_add(len)?)
        } else {
            None
        }
    }
}

// ---------------------------------------------------------------------------
// FdReadSource & OwnedFdReadSource (`archive_read_open_fd.c`)
// ---------------------------------------------------------------------------

/// [`ReadSource`] wrapping a borrowed POSIX file descriptor (`BorrowedFd`).
///
/// Matches `archive_read_open_fd.c`: never closes the borrowed descriptor.
pub struct FdReadSource<'a> {
    fd: BorrowedFd<'a>,
    block_size: usize,
    size: i64,
    use_lseek: bool,
    allow_seek: bool,
    allow_skip: bool,
    skip_file: Option<(u64, i64)>,
}

impl<'a> FdReadSource<'a> {
    /// Inspect `fd` via `fstat` and construct an [`FdReadSource`].
    pub fn try_new(fd: BorrowedFd<'a>, options: OpenOptions) -> ArchiveResult<Self> {
        let st = fstat(fd).map_err(|err| {
            ArchiveError::fatal(err.raw_os_error(), format!("Can't stat fd: {err}"))
        })?;
        let is_reg = stat_file_type(&st) == FileType::RegularFile;
        let skip_file = if is_reg {
            Some(stat_dev_ino(&st))
        } else {
            None
        };
        let block_size = if let Some(chunk) = options.chunk_size {
            chunk.max(1)
        } else if options.block_size == 0 {
            DEFAULT_DISK_BLOCK_SIZE
        } else {
            options.block_size
        };
        Ok(Self {
            fd,
            block_size,
            size: if is_reg { st.st_size } else { 0 },
            use_lseek: is_reg && options.allow_skip,
            allow_seek: is_reg && options.allow_seek,
            allow_skip: is_reg && options.allow_skip,
            skip_file,
        })
    }

    /// `(dev, ino)` of the regular file backing this fd, if any.
    #[inline]
    pub const fn skip_file(&self) -> Option<(u64, i64)> {
        self.skip_file
    }
}

impl ReadSource for FdReadSource<'_> {
    fn read(&mut self, buf: &mut [u8]) -> ArchiveResult<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let max_len = buf.len().min(self.block_size);
        read_fd_eintr(self.fd, &mut buf[..max_len], "fd")
    }

    fn can_skip(&self) -> bool {
        self.allow_skip && self.use_lseek
    }

    fn skip(&mut self, request: u64) -> ArchiveResult<u64> {
        if !self.allow_skip {
            return Ok(0);
        }
        skip_fd_lseek(
            self.fd,
            request,
            self.size,
            Some(self.block_size),
            &mut self.use_lseek,
            "fd",
        )
    }

    fn can_seek(&self) -> bool {
        self.allow_seek
    }

    fn seek(&mut self, offset: i64, whence: SeekWhence) -> ArchiveResult<u64> {
        if !self.allow_seek {
            return Err(ArchiveError::failed(
                ARCHIVE_ERRNO_MISC,
                "Seeking is not supported on this stream",
            ));
        }
        seek_fd_checked(self.fd, offset, whence, "file descriptor", true)
    }
}

/// [`ReadSource`] taking ownership of an [`OwnedFd`], closing it when closed or
/// dropped.
pub struct OwnedFdReadSource {
    fd: Option<OwnedFd>,
    block_size: usize,
    size: i64,
    use_lseek: bool,
    allow_seek: bool,
    allow_skip: bool,
    skip_file: Option<(u64, i64)>,
}

impl OwnedFdReadSource {
    /// Inspect `fd` via `fstat` and wrap it in an [`OwnedFdReadSource`].
    pub fn try_new(fd: OwnedFd, options: OpenOptions) -> ArchiveResult<Self> {
        let (block_size, size, use_lseek, allow_seek, allow_skip, skip_file) = {
            let probe = FdReadSource::try_new(fd.as_fd(), options)?;
            (
                probe.block_size,
                probe.size,
                probe.use_lseek,
                probe.allow_seek,
                probe.allow_skip,
                probe.skip_file,
            )
        };
        Ok(Self {
            fd: Some(fd),
            block_size,
            size,
            use_lseek,
            allow_seek,
            allow_skip,
            skip_file,
        })
    }

    /// `(dev, ino)` of the regular file backing this fd, if any.
    #[inline]
    pub const fn skip_file(&self) -> Option<(u64, i64)> {
        self.skip_file
    }
}

impl ReadSource for OwnedFdReadSource {
    fn read(&mut self, buf: &mut [u8]) -> ArchiveResult<usize> {
        let Some(fd) = self.fd.as_ref() else {
            return Ok(0);
        };
        if buf.is_empty() {
            return Ok(0);
        }
        let max_len = buf.len().min(self.block_size);
        read_fd_eintr(fd.as_fd(), &mut buf[..max_len], "fd")
    }

    fn can_skip(&self) -> bool {
        self.allow_skip && self.use_lseek && self.fd.is_some()
    }

    fn skip(&mut self, request: u64) -> ArchiveResult<u64> {
        let Some(fd) = self.fd.as_ref() else {
            return Ok(0);
        };
        if !self.allow_skip {
            return Ok(0);
        }
        skip_fd_lseek(
            fd.as_fd(),
            request,
            self.size,
            Some(self.block_size),
            &mut self.use_lseek,
            "fd",
        )
    }

    fn can_seek(&self) -> bool {
        self.allow_seek && self.fd.is_some()
    }

    fn seek(&mut self, offset: i64, whence: SeekWhence) -> ArchiveResult<u64> {
        if !self.allow_seek {
            return Err(ArchiveError::failed(
                ARCHIVE_ERRNO_MISC,
                "Seeking is not supported on this stream",
            ));
        }
        let Some(fd) = self.fd.as_ref() else {
            return Err(ArchiveError::fatal(
                Errno::BADF.raw_os_error(),
                "File descriptor is closed",
            ));
        };
        seek_fd_checked(fd.as_fd(), offset, whence, "file descriptor", true)
    }

    fn close(&mut self) -> ArchiveResult<()> {
        let _ = self.fd.take();
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// FileReadSource & FileRefReadSource (`archive_read_open_file.c`)
// ---------------------------------------------------------------------------

/// [`ReadSource`] wrapping an owned [`std::fs::File`] (`archive_read_open_FILE`).
pub struct FileReadSource {
    file: Option<File>,
    block_size: usize,
    size: i64,
    can_skip: bool,
    allow_seek: bool,
    skip_file: Option<(u64, i64)>,
}

impl FileReadSource {
    /// Wrap a [`std::fs::File`] with `options` (defaults to 128 KiB block size).
    pub fn new(file: File, options: OpenOptions) -> Self {
        let (is_reg, size, skip_file) = match fstat(file.as_fd()) {
            Ok(st) if stat_file_type(&st) == FileType::RegularFile => {
                (true, st.st_size, Some(stat_dev_ino(&st)))
            }
            _ => (false, 0, None),
        };
        let block_size = if let Some(chunk) = options.chunk_size {
            chunk.max(1)
        } else if options.block_size == 0 {
            DEFAULT_FILE_BLOCK_SIZE
        } else {
            options.block_size
        };
        Self {
            file: Some(file),
            block_size,
            size,
            can_skip: is_reg && options.allow_skip,
            allow_seek: is_reg && options.allow_seek,
            skip_file,
        }
    }

    /// `(dev, ino)` of the regular file, if any.
    #[inline]
    pub const fn skip_file(&self) -> Option<(u64, i64)> {
        self.skip_file
    }
}

impl ReadSource for FileReadSource {
    fn read(&mut self, buf: &mut [u8]) -> ArchiveResult<usize> {
        let Some(file) = self.file.as_ref() else {
            return Ok(0);
        };
        if buf.is_empty() {
            return Ok(0);
        }
        let max_len = buf.len().min(self.block_size);
        read_fd_eintr(file.as_fd(), &mut buf[..max_len], "file")
    }

    fn can_skip(&self) -> bool {
        self.can_skip && self.file.is_some()
    }

    fn skip(&mut self, request: u64) -> ArchiveResult<u64> {
        let Some(file) = self.file.as_ref() else {
            return Ok(0);
        };
        skip_fd_lseek(
            file.as_fd(),
            request,
            self.size,
            None,
            &mut self.can_skip,
            "file",
        )
    }

    fn can_seek(&self) -> bool {
        self.allow_seek && self.file.is_some()
    }

    fn seek(&mut self, offset: i64, whence: SeekWhence) -> ArchiveResult<u64> {
        if !self.allow_seek {
            return Err(ArchiveError::failed(
                ARCHIVE_ERRNO_MISC,
                "Seeking is not supported on this stream",
            ));
        }
        let Some(file) = self.file.as_ref() else {
            return Err(ArchiveError::fatal(
                Errno::BADF.raw_os_error(),
                "File is closed",
            ));
        };
        seek_fd_checked(file.as_fd(), offset, whence, "file", true)
    }

    fn close(&mut self) -> ArchiveResult<()> {
        let _ = self.file.take();
        Ok(())
    }
}

/// [`ReadSource`] borrowing a [`std::fs::File`] without closing it.
pub struct FileRefReadSource<'a> {
    inner: FdReadSource<'a>,
}

impl<'a> FileRefReadSource<'a> {
    /// Wrap a borrowed [`std::fs::File`].
    pub fn try_new(file: &'a File, options: OpenOptions) -> ArchiveResult<Self> {
        let inner = FdReadSource::try_new(file.as_fd(), options)?;
        Ok(Self { inner })
    }

    /// `(dev, ino)` of the regular file, if any.
    #[inline]
    pub const fn skip_file(&self) -> Option<(u64, i64)> {
        self.inner.skip_file()
    }
}

impl ReadSource for FileRefReadSource<'_> {
    fn read(&mut self, buf: &mut [u8]) -> ArchiveResult<usize> {
        self.inner.read(buf)
    }

    fn can_skip(&self) -> bool {
        self.inner.can_skip()
    }

    fn skip(&mut self, request: u64) -> ArchiveResult<u64> {
        self.inner.skip(request)
    }

    fn can_seek(&self) -> bool {
        self.inner.can_seek()
    }

    fn seek(&mut self, offset: i64, whence: SeekWhence) -> ArchiveResult<u64> {
        self.inner.seek(offset, whence)
    }
}

// ---------------------------------------------------------------------------
// StdinReadSource & FilenameReadSource (`archive_read_open_filename.c`)
// ---------------------------------------------------------------------------

/// [`ReadSource`] reading from process standard input (`fd 0`).
///
/// Mirrors the `FNT_STDIN` path of `archive_read_open_filename.c`:
/// - Detects whether stdin is a regular file (enabling lseek/skip and recording
///   `skip_file`) or a pipe/socket.
/// - Drains remaining bytes on close when stdin is a pipe/socket, without
///   closing fd 0.
pub struct StdinReadSource {
    block_size: usize,
    file_type: FileType,
    size: i64,
    use_lseek: bool,
    allow_seek: bool,
    allow_skip: bool,
    skip_file: Option<(u64, i64)>,
    closed: bool,
}

impl StdinReadSource {
    /// Inspect `stdin` via `fstat` and prepare a [`StdinReadSource`].
    pub fn try_new(options: OpenOptions) -> ArchiveResult<Self> {
        let stdin = rustix::stdio::stdin();
        let st = fstat(stdin).map_err(|err| {
            ArchiveError::fatal(err.raw_os_error(), format!("Can't stat '': {err}"))
        })?;
        let file_type = stat_file_type(&st);
        let is_disk_like = file_type == FileType::RegularFile;
        let skip_file = if is_disk_like {
            Some(stat_dev_ino(&st))
        } else {
            None
        };
        let block_size = options.effective_block_size(DEFAULT_DISK_BLOCK_SIZE, is_disk_like);
        Ok(Self {
            block_size,
            file_type,
            size: if is_disk_like { st.st_size } else { 0 },
            use_lseek: is_disk_like && options.allow_skip,
            allow_seek: is_disk_like && options.allow_seek,
            allow_skip: is_disk_like && options.allow_skip,
            skip_file,
            closed: false,
        })
    }

    /// `(dev, ino)` if stdin is redirected from a regular file.
    #[inline]
    pub const fn skip_file(&self) -> Option<(u64, i64)> {
        self.skip_file
    }
}

impl ReadSource for StdinReadSource {
    fn read(&mut self, buf: &mut [u8]) -> ArchiveResult<usize> {
        if self.closed || buf.is_empty() {
            return Ok(0);
        }
        let max_len = buf.len().min(self.block_size);
        read_fd_eintr(rustix::stdio::stdin(), &mut buf[..max_len], "stdin")
    }

    fn can_skip(&self) -> bool {
        !self.closed && self.allow_skip && self.use_lseek
    }

    fn skip(&mut self, request: u64) -> ArchiveResult<u64> {
        if self.closed || !self.allow_skip {
            return Ok(0);
        }
        skip_fd_lseek(
            rustix::stdio::stdin(),
            request,
            self.size,
            None,
            &mut self.use_lseek,
            "stdin",
        )
    }

    fn can_seek(&self) -> bool {
        !self.closed && self.allow_seek
    }

    fn seek(&mut self, offset: i64, whence: SeekWhence) -> ArchiveResult<u64> {
        if !self.allow_seek {
            return Err(ArchiveError::failed(
                ARCHIVE_ERRNO_MISC,
                "Seeking is not supported on this stream",
            ));
        }
        seek_fd_checked(rustix::stdio::stdin(), offset, whence, "stdin", true)
    }

    fn close(&mut self) -> ArchiveResult<()> {
        if self.closed {
            return Ok(());
        }
        self.closed = true;
        // Flush pipes/sockets on close matching file_close2() in archive_read_open_filename.c.
        if !matches!(
            self.file_type,
            FileType::RegularFile | FileType::CharacterDevice | FileType::BlockDevice
        ) {
            drain_pipe_fd(rustix::stdio::stdin(), self.block_size);
        }
        Ok(())
    }
}

/// [`ReadSource`] opening a named filesystem path with `O_RDONLY | O_CLOEXEC`.
///
/// Mirrors `archive_read_open_filename.c`:
/// - Scales disk-like block sizes to a power of two (64 KiB .. 64 MiB) unless
///   overridden by [`OpenOptions::chunk_size`].
/// - Detects regular files for `lseek` skip/seek and `skip_file` protection.
/// - Drains pipes/sockets on close and closes the owned fd.
pub struct FilenameReadSource {
    path: PathBuf,
    options: OpenOptions,
    fd: Option<OwnedFd>,
    block_size: usize,
    file_type: FileType,
    size: i64,
    use_lseek: bool,
    allow_seek: bool,
    allow_skip: bool,
    skip_file: Option<(u64, i64)>,
}

impl FilenameReadSource {
    /// Open `path` immediately and inspect it via `fstat`.
    pub fn open(path: impl AsRef<Path>, options: OpenOptions) -> ArchiveResult<Self> {
        let mut src = Self::lazy(path.as_ref().to_path_buf(), options);
        src.ensure_open()?;
        Ok(src)
    }

    /// Prepare a lazily opened [`FilenameReadSource`] (used for multi-volume
    /// archives where volumes after the first are opened on switch).
    pub fn lazy(path: PathBuf, options: OpenOptions) -> Self {
        Self {
            path,
            options,
            fd: None,
            block_size: options.block_size.max(1),
            file_type: FileType::Unknown,
            size: 0,
            use_lseek: false,
            allow_seek: options.allow_seek,
            allow_skip: options.allow_skip,
            skip_file: None,
        }
    }

    fn ensure_open(&mut self) -> ArchiveResult<()> {
        if self.fd.is_some() {
            return Ok(());
        }
        let fd = openat(
            CWD,
            &self.path,
            OFlags::RDONLY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|err| {
            ArchiveError::fatal(
                err.raw_os_error(),
                format!("Failed to open '{}': {err}", self.path.display()),
            )
        })?;

        let st = fstat(fd.as_fd()).map_err(|err| {
            ArchiveError::fatal(
                err.raw_os_error(),
                format!("Can't stat '{}': {err}", self.path.display()),
            )
        })?;

        let file_type = stat_file_type(&st);
        let is_disk_like = file_type == FileType::RegularFile;
        self.file_type = file_type;
        self.block_size = self
            .options
            .effective_block_size(DEFAULT_DISK_BLOCK_SIZE, is_disk_like);
        self.size = if is_disk_like { st.st_size } else { 0 };
        self.skip_file = if is_disk_like {
            Some(stat_dev_ino(&st))
        } else {
            None
        };
        self.use_lseek = is_disk_like && self.options.allow_skip;
        self.allow_seek = is_disk_like && self.options.allow_seek;
        self.allow_skip = is_disk_like && self.options.allow_skip;
        self.fd = Some(fd);
        Ok(())
    }

    /// `(dev, ino)` of the opened regular file, if any.
    #[inline]
    pub const fn skip_file(&self) -> Option<(u64, i64)> {
        self.skip_file
    }

    /// Filesystem path associated with this source.
    #[inline]
    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl ReadSource for FilenameReadSource {
    fn read(&mut self, buf: &mut [u8]) -> ArchiveResult<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        self.ensure_open()?;
        let Some(fd) = self.fd.as_ref() else {
            return Ok(0);
        };
        let label = format!("'{}'", self.path.display());
        let max_len = buf.len().min(self.block_size);
        read_fd_eintr(fd.as_fd(), &mut buf[..max_len], &label)
    }

    fn can_skip(&self) -> bool {
        self.allow_skip && (self.use_lseek || self.fd.is_none())
    }

    fn skip(&mut self, request: u64) -> ArchiveResult<u64> {
        if !self.allow_skip {
            return Ok(0);
        }
        self.ensure_open()?;
        let Some(fd) = self.fd.as_ref() else {
            return Ok(0);
        };
        let label = format!("'{}'", self.path.display());
        skip_fd_lseek(
            fd.as_fd(),
            request,
            self.size,
            None,
            &mut self.use_lseek,
            &label,
        )
    }

    fn can_seek(&self) -> bool {
        self.allow_seek
    }

    fn seek(&mut self, offset: i64, whence: SeekWhence) -> ArchiveResult<u64> {
        if !self.allow_seek {
            return Err(ArchiveError::failed(
                ARCHIVE_ERRNO_MISC,
                "Seeking is not supported on this stream",
            ));
        }
        self.ensure_open()?;
        if !self.allow_seek {
            return Err(ArchiveError::failed(
                ARCHIVE_ERRNO_MISC,
                "Seeking is not supported on this stream",
            ));
        }
        let Some(fd) = self.fd.as_ref() else {
            return Err(ArchiveError::fatal(
                Errno::BADF.raw_os_error(),
                "File descriptor is closed",
            ));
        };
        let label = format!("'{}'", self.path.display());
        seek_fd_checked(fd.as_fd(), offset, whence, &label, true)
    }

    fn close(&mut self) -> ArchiveResult<()> {
        if let Some(fd) = self.fd.take() {
            if !matches!(
                self.file_type,
                FileType::RegularFile | FileType::CharacterDevice | FileType::BlockDevice
            ) {
                drain_pipe_fd(fd.as_fd(), self.block_size);
            }
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// MultiVolumeReadSource (client_switch_proxy / multi-node seeking in archive_read.c)
// ---------------------------------------------------------------------------

struct VolumeNode<'a> {
    source: Box<dyn ReadSource + 'a>,
    begin_position: u64,
    total_size: Option<u64>,
}

/// Multi-volume [`ReadSource`] seamlessly concatenating an ordered sequence of
/// [`ReadSource`] nodes with automatic volume switching on EOF and cross-volume
/// seeking.
///
/// Mirrors `client_read_proxy`, `client_switch_proxy`, `get_archive_size`, and
/// `__archive_read_filter_seek` in `libarchive/archive_read.c`.
pub struct MultiVolumeReadSource<'a> {
    volumes: Vec<VolumeNode<'a>>,
    cursor: usize,
    position: u64,
}

impl<'a> MultiVolumeReadSource<'a> {
    /// Construct a multi-volume source from one or more [`ReadSource`] nodes.
    pub fn new(sources: Vec<Box<dyn ReadSource + 'a>>) -> ArchiveResult<Self> {
        if sources.is_empty() {
            return Err(ArchiveError::programmer(
                "MultiVolumeReadSource requires at least one source",
            ));
        }
        let volumes = sources
            .into_iter()
            .map(|source| VolumeNode {
                source,
                begin_position: 0,
                total_size: None,
            })
            .collect();
        Ok(Self {
            volumes,
            cursor: 0,
            position: 0,
        })
    }

    fn switch_to(&mut self, next_cursor: usize) -> ArchiveResult<()> {
        if self.cursor == next_cursor {
            return Ok(());
        }
        // Do not close the previous volume on switch: `ReadSource` has no
        // reopen operation, so closing non-reopenable handles (`FileReadSource`,
        // `OwnedFdReadSource`, `CallbackReadSource`) would destroy them across
        // cross-volume seeks. All volumes are closed in `Self::close()`.
        self.cursor = next_cursor;
        // Ensure switched-to volume starts at byte 0 if seekable.
        if self.volumes[self.cursor].source.can_seek() {
            let _ = self.volumes[self.cursor].source.seek(0, SeekWhence::Start);
        }
        Ok(())
    }

    /// Return the cached byte length of volume `idx`, querying its end offset
    /// on first access without modifying `self.cursor`, `self.position`, or
    /// the active volume's stream offset.
    fn volume_size(&mut self, idx: usize) -> ArchiveResult<u64> {
        if let Some(sz) = self.volumes[idx].total_size {
            return Ok(sz);
        }
        let saved_local = if idx == self.cursor {
            Some(self.volumes[idx].source.seek(0, SeekWhence::Current)?)
        } else {
            None
        };
        let sz = self.volumes[idx].source.seek(0, SeekWhence::End)?;
        self.volumes[idx].total_size = Some(sz);
        if let Some(pos) = saved_local {
            let pos_i64 = i64::try_from(pos).map_err(|_| {
                ArchiveError::fatal(ARCHIVE_ERRNO_MISC, "Seek offset exceeds i64::MAX")
            })?;
            let _ = self.volumes[idx].source.seek(pos_i64, SeekWhence::Start)?;
        } else {
            let _ = self.volumes[idx].source.seek(0, SeekWhence::Start);
        }
        Ok(sz)
    }

    fn total_archive_size(&mut self) -> ArchiveResult<u64> {
        let mut total = 0u64;
        for idx in 0..self.volumes.len() {
            self.volumes[idx].begin_position = total;
            let vol_len = self.volume_size(idx)?;
            total = total.checked_add(vol_len).ok_or_else(|| {
                ArchiveError::fatal(ARCHIVE_ERRNO_MISC, "Multi-volume archive size overflow")
            })?;
        }
        Ok(total)
    }
}

impl ReadSource for MultiVolumeReadSource<'_> {
    fn read(&mut self, buf: &mut [u8]) -> ArchiveResult<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        loop {
            let n = self.volumes[self.cursor].source.read(buf)?;
            if n > 0 {
                self.position = self.position.saturating_add(n as u64);
                return Ok(n);
            }
            if self.cursor + 1 < self.volumes.len() {
                let next = self.cursor + 1;
                self.volumes[next].begin_position = self.position;
                if self.volumes[self.cursor].total_size.is_none() {
                    let cur_begin = self.volumes[self.cursor].begin_position;
                    self.volumes[self.cursor].total_size =
                        Some(self.position.saturating_sub(cur_begin));
                }
                self.switch_to(next)?;
                continue;
            }
            return Ok(0);
        }
    }

    fn can_skip(&self) -> bool {
        self.volumes[self.cursor].source.can_skip()
    }

    fn skip(&mut self, request: u64) -> ArchiveResult<u64> {
        let skipped = self.volumes[self.cursor].source.skip(request)?;
        self.position = self.position.saturating_add(skipped);
        Ok(skipped)
    }

    fn can_seek(&self) -> bool {
        self.volumes.iter().all(|v| v.source.can_seek())
    }

    fn seek(&mut self, offset: i64, whence: SeekWhence) -> ArchiveResult<u64> {
        if !self.can_seek() {
            return Err(ArchiveError::failed(
                ARCHIVE_ERRNO_MISC,
                "Seeking is not supported on this stream",
            ));
        }

        let target_i128 = match whence {
            SeekWhence::Start => i128::from(offset),
            SeekWhence::Current => i128::from(self.position) + i128::from(offset),
            SeekWhence::End => {
                let total = self.total_archive_size()?;
                i128::from(total) + i128::from(offset)
            }
        };

        if target_i128 < 0 || target_i128 > i128::from(u64::MAX) {
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_MISC,
                "Seek position is outside the input",
            ));
        }
        let target = target_i128 as u64;

        // Discover volume sizes up to `target` (or the final volume).
        let mut idx = 0usize;
        let mut running = 0u64;
        loop {
            self.volumes[idx].begin_position = running;
            let vol_len = self.volume_size(idx)?;
            let vol_end = running.checked_add(vol_len).ok_or_else(|| {
                ArchiveError::fatal(ARCHIVE_ERRNO_MISC, "Multi-volume archive size overflow")
            })?;
            if target < vol_end || idx + 1 >= self.volumes.len() {
                let local_offset = target.checked_sub(running).ok_or_else(|| {
                    ArchiveError::fatal(ARCHIVE_ERRNO_MISC, "Seek position is outside the input")
                })?;
                if local_offset > vol_len {
                    return Err(ArchiveError::fatal(
                        ARCHIVE_ERRNO_MISC,
                        "Seek position is outside the input",
                    ));
                }
                let local_i64 = i64::try_from(local_offset).map_err(|_| {
                    ArchiveError::fatal(ARCHIVE_ERRNO_MISC, "Seek offset exceeds i64::MAX")
                })?;
                let landed = self.volumes[idx]
                    .source
                    .seek(local_i64, SeekWhence::Start)?;
                self.cursor = idx;
                self.position = running.saturating_add(landed);
                return Ok(self.position);
            }
            running = vol_end;
            idx += 1;
        }
    }

    fn close(&mut self) -> ArchiveResult<()> {
        let mut worst: Option<ArchiveError> = None;
        for vol in &mut self.volumes {
            if let Err(err) = vol.source.close() {
                if worst
                    .as_ref()
                    .is_none_or(|prev| err.status() < prev.status())
                {
                    worst = Some(err);
                }
            }
        }
        match worst {
            Some(err) => Err(err),
            None => Ok(()),
        }
    }
}

// ---------------------------------------------------------------------------
// CallbackReadSource (`archive_read_open` / `archive_read_open2`)
// ---------------------------------------------------------------------------

type OpenCb<'a> = Box<dyn FnMut() -> ArchiveResult<()> + Send + 'a>;
type ReadCb<'a> = Box<dyn FnMut(&mut [u8]) -> ArchiveResult<usize> + Send + 'a>;
type SkipCb<'a> = Box<dyn FnMut(u64) -> ArchiveResult<u64> + Send + 'a>;
type SeekCb<'a> = Box<dyn FnMut(i64, SeekWhence) -> ArchiveResult<u64> + Send + 'a>;
type CloseCb<'a> = Box<dyn FnMut() -> ArchiveResult<()> + Send + 'a>;

/// Closure-backed [`ReadSource`] matching `archive_read_open` and
/// `archive_read_open2`.
pub struct CallbackReadSource<'a> {
    opener: Option<OpenCb<'a>>,
    reader: ReadCb<'a>,
    skipper: Option<SkipCb<'a>>,
    seeker: Option<SeekCb<'a>>,
    closer: Option<CloseCb<'a>>,
    opened: bool,
    closed: bool,
}

impl<'a> CallbackReadSource<'a> {
    /// Construct a callback source with the required `reader` closure.
    pub fn new<R>(reader: R) -> Self
    where
        R: FnMut(&mut [u8]) -> ArchiveResult<usize> + Send + 'a,
    {
        Self {
            opener: None,
            reader: Box::new(reader),
            skipper: None,
            seeker: None,
            closer: None,
            opened: false,
            closed: false,
        }
    }

    /// Attach an optional open callback invoked before reading begins.
    pub fn with_open<F>(mut self, opener: F) -> Self
    where
        F: FnMut() -> ArchiveResult<()> + Send + 'a,
    {
        self.opener = Some(Box::new(opener));
        self
    }

    /// Attach an optional skip callback.
    pub fn with_skip<F>(mut self, skipper: F) -> Self
    where
        F: FnMut(u64) -> ArchiveResult<u64> + Send + 'a,
    {
        self.skipper = Some(Box::new(skipper));
        self
    }

    /// Attach an optional seek callback.
    pub fn with_seek<F>(mut self, seeker: F) -> Self
    where
        F: FnMut(i64, SeekWhence) -> ArchiveResult<u64> + Send + 'a,
    {
        self.seeker = Some(Box::new(seeker));
        self
    }

    /// Attach an optional close callback.
    pub fn with_close<F>(mut self, closer: F) -> Self
    where
        F: FnMut() -> ArchiveResult<()> + Send + 'a,
    {
        self.closer = Some(Box::new(closer));
        self
    }

    /// Run the open callback if configured; on failure, invokes `close` for
    /// cleanup (matching `archive_read_open1`).
    pub fn invoke_open(&mut self) -> ArchiveResult<()> {
        if self.opened {
            return Ok(());
        }
        self.opened = true;
        if let Some(ref mut opener) = self.opener {
            if let Err(err) = opener() {
                let _ = self.close();
                return Err(err);
            }
        }
        Ok(())
    }
}

impl ReadSource for CallbackReadSource<'_> {
    fn read(&mut self, buf: &mut [u8]) -> ArchiveResult<usize> {
        if !self.opened {
            self.invoke_open()?;
        }
        (self.reader)(buf)
    }

    fn can_skip(&self) -> bool {
        self.skipper.is_some()
    }

    fn skip(&mut self, request: u64) -> ArchiveResult<u64> {
        if !self.opened {
            self.invoke_open()?;
        }
        match self.skipper.as_mut() {
            Some(cb) => cb(request),
            None => Ok(0),
        }
    }

    fn can_seek(&self) -> bool {
        self.seeker.is_some()
    }

    fn seek(&mut self, offset: i64, whence: SeekWhence) -> ArchiveResult<u64> {
        if !self.opened {
            self.invoke_open()?;
        }
        match self.seeker.as_mut() {
            Some(cb) => cb(offset, whence),
            None => Err(ArchiveError::failed(
                ARCHIVE_ERRNO_MISC,
                "Seeking is not supported on this stream",
            )),
        }
    }

    fn close(&mut self) -> ArchiveResult<()> {
        if self.closed {
            return Ok(());
        }
        self.closed = true;
        match self.closer.as_mut() {
            Some(cb) => cb(),
            None => Ok(()),
        }
    }
}

// ---------------------------------------------------------------------------
// ArchiveReader open_* methods
// ---------------------------------------------------------------------------

impl<'a> ArchiveReader<'a> {
    /// Open an archive from an in-memory byte slice
    /// (`archive_read_open_memory`).
    pub fn open_memory(&mut self, data: &'a [u8]) -> ArchiveResult<ArchiveStatus> {
        self.open_source(Box::new(MemoryReadSource::new(data)))
    }

    /// Open an archive from an in-memory byte slice with explicit chunk size
    /// (`archive_read_open_memory2`).
    pub fn open_memory2(
        &mut self,
        data: &'a [u8],
        read_size: usize,
    ) -> ArchiveResult<ArchiveStatus> {
        self.open_source(Box::new(MemoryReadSource::with_read_size(data, read_size)))
    }

    /// Open an archive from an in-memory byte slice with full [`OpenOptions`].
    pub fn open_memory_with_options(
        &mut self,
        data: &'a [u8],
        options: OpenOptions,
    ) -> ArchiveResult<ArchiveStatus> {
        let src = match options.chunk_size {
            Some(chunk) => MemoryReadSource::with_read_size(data, chunk),
            None => MemoryReadSource::new(data),
        }
        .allow_seek(options.allow_seek)
        .allow_skip(options.allow_skip);
        self.open_source(Box::new(src))
    }

    /// Open an archive from an owned `Vec<u8>`.
    pub fn open_owned_memory(&mut self, data: Vec<u8>) -> ArchiveResult<ArchiveStatus> {
        self.open_source(Box::new(OwnedMemoryReadSource::new(data)))
    }

    /// Open an archive from an owned `Vec<u8>` with [`OpenOptions`].
    pub fn open_owned_memory_with_options(
        &mut self,
        data: Vec<u8>,
        options: OpenOptions,
    ) -> ArchiveResult<ArchiveStatus> {
        self.open_source(Box::new(
            OwnedMemoryReadSource::new(data).with_options(options),
        ))
    }

    /// Open an archive from a borrowed POSIX file descriptor without taking
    /// ownership (`archive_read_open_fd`).
    pub fn open_fd(
        &mut self,
        fd: BorrowedFd<'a>,
        block_size: usize,
    ) -> ArchiveResult<ArchiveStatus> {
        self.open_fd_with_options(fd, OpenOptions::with_block_size(block_size))
    }

    /// Open an archive from a borrowed POSIX file descriptor with
    /// [`OpenOptions`].
    pub fn open_fd_with_options(
        &mut self,
        fd: BorrowedFd<'a>,
        options: OpenOptions,
    ) -> ArchiveResult<ArchiveStatus> {
        self.base.check_magic(
            ArchiveMagic::Read,
            ArchiveState::NEW,
            "archive_read_open_fd",
        )?;
        self.base.clear_error();
        let src = match FdReadSource::try_new(fd, options) {
            Ok(src) => src,
            Err(err) => {
                self.base.record_error(&err);
                return Err(err);
            }
        };
        if let Some((dev, ino)) = src.skip_file() {
            self.skip_file = Some((dev, ino));
        }
        self.open_source(Box::new(src))
    }

    /// Open an archive from an owned POSIX file descriptor, closing it on
    /// close/drop.
    pub fn open_owned_fd(
        &mut self,
        fd: OwnedFd,
        block_size: usize,
    ) -> ArchiveResult<ArchiveStatus> {
        self.open_owned_fd_with_options(fd, OpenOptions::with_block_size(block_size))
    }

    /// Open an archive from an owned POSIX file descriptor with [`OpenOptions`].
    pub fn open_owned_fd_with_options(
        &mut self,
        fd: OwnedFd,
        options: OpenOptions,
    ) -> ArchiveResult<ArchiveStatus> {
        self.base.check_magic(
            ArchiveMagic::Read,
            ArchiveState::NEW,
            "archive_read_open_fd",
        )?;
        self.base.clear_error();
        let src = match OwnedFdReadSource::try_new(fd, options) {
            Ok(src) => src,
            Err(err) => {
                self.base.record_error(&err);
                return Err(err);
            }
        };
        if let Some((dev, ino)) = src.skip_file() {
            self.skip_file = Some((dev, ino));
        }
        self.open_source(Box::new(src))
    }

    /// Open an archive from an owned [`std::fs::File`] (`archive_read_open_FILE`).
    pub fn open_file(&mut self, file: File) -> ArchiveResult<ArchiveStatus> {
        self.open_file_with_options(file, OpenOptions::with_block_size(DEFAULT_FILE_BLOCK_SIZE))
    }

    /// Open an archive from an owned [`std::fs::File`] with [`OpenOptions`].
    pub fn open_file_with_options(
        &mut self,
        file: File,
        options: OpenOptions,
    ) -> ArchiveResult<ArchiveStatus> {
        self.base.check_magic(
            ArchiveMagic::Read,
            ArchiveState::NEW,
            "archive_read_open_FILE",
        )?;
        self.base.clear_error();
        let src = FileReadSource::new(file, options);
        if let Some((dev, ino)) = src.skip_file() {
            self.skip_file = Some((dev, ino));
        }
        self.open_source(Box::new(src))
    }

    /// Open an archive from a borrowed [`std::fs::File`] without closing it.
    pub fn open_file_ref(&mut self, file: &'a File) -> ArchiveResult<ArchiveStatus> {
        self.base.check_magic(
            ArchiveMagic::Read,
            ArchiveState::NEW,
            "archive_read_open_FILE",
        )?;
        self.base.clear_error();
        let src = match FileRefReadSource::try_new(
            file,
            OpenOptions::with_block_size(DEFAULT_FILE_BLOCK_SIZE),
        ) {
            Ok(src) => src,
            Err(err) => {
                self.base.record_error(&err);
                return Err(err);
            }
        };
        if let Some((dev, ino)) = src.skip_file() {
            self.skip_file = Some((dev, ino));
        }
        self.open_source(Box::new(src))
    }

    /// Open an archive from a filesystem path, or `stdin` when `filename` is
    /// `None` or empty (`archive_read_open_filename`).
    pub fn open_filename(
        &mut self,
        filename: Option<&Path>,
        block_size: usize,
    ) -> ArchiveResult<ArchiveStatus> {
        self.open_filename_with_options(filename, OpenOptions::with_block_size(block_size))
    }

    /// Open an archive from a filesystem path (or `stdin` when `None`/empty)
    /// with [`OpenOptions`].
    pub fn open_filename_with_options(
        &mut self,
        filename: Option<&Path>,
        options: OpenOptions,
    ) -> ArchiveResult<ArchiveStatus> {
        self.base.check_magic(
            ArchiveMagic::Read,
            ArchiveState::NEW,
            "archive_read_open_filename",
        )?;
        self.base.clear_error();

        let is_stdin = filename.is_none_or(|p| p.as_os_str().is_empty());
        if is_stdin {
            let src = match StdinReadSource::try_new(options) {
                Ok(src) => src,
                Err(err) => {
                    self.base.record_error(&err);
                    return Err(err);
                }
            };
            if let Some((dev, ino)) = src.skip_file() {
                self.skip_file = Some((dev, ino));
            }
            return self.open_source(Box::new(src));
        }

        let path = filename.unwrap_or_else(|| Path::new(""));
        let src = match FilenameReadSource::open(path, options) {
            Ok(src) => src,
            Err(err) => {
                self.base.record_error(&err);
                return Err(err);
            }
        };
        if let Some((dev, ino)) = src.skip_file() {
            self.skip_file = Some((dev, ino));
        }
        self.open_source(Box::new(src))
    }

    /// Open a multi-volume archive across one or more filenames
    /// (`archive_read_open_filenames`).
    ///
    /// An empty slice opens `stdin`, matching `archive_read_open_filenames(a, NULL, ...)`.
    pub fn open_filenames<P: AsRef<Path>>(
        &mut self,
        filenames: &[P],
        block_size: usize,
    ) -> ArchiveResult<ArchiveStatus> {
        self.open_filenames_with_options(filenames, OpenOptions::with_block_size(block_size))
    }

    /// Open a multi-volume archive across one or more filenames with
    /// [`OpenOptions`].
    pub fn open_filenames_with_options<P: AsRef<Path>>(
        &mut self,
        filenames: &[P],
        options: OpenOptions,
    ) -> ArchiveResult<ArchiveStatus> {
        self.base.check_magic(
            ArchiveMagic::Read,
            ArchiveState::NEW,
            "archive_read_open_filenames",
        )?;
        self.base.clear_error();

        let non_empty: Vec<&Path> = filenames
            .iter()
            .map(AsRef::as_ref)
            .take_while(|p| !p.as_os_str().is_empty())
            .collect();

        if non_empty.is_empty() {
            return self.open_filename_with_options(None, options);
        }
        if non_empty.len() == 1 {
            return self.open_filename_with_options(Some(non_empty[0]), options);
        }

        let mut sources: Vec<Box<dyn ReadSource + 'a>> = Vec::with_capacity(non_empty.len());
        // Open volume 0 eagerly to fail fast on missing file and record skip_file.
        let first = match FilenameReadSource::open(non_empty[0], options) {
            Ok(src) => src,
            Err(err) => {
                self.base.record_error(&err);
                return Err(err);
            }
        };
        if let Some((dev, ino)) = first.skip_file() {
            self.skip_file = Some((dev, ino));
        }
        sources.push(Box::new(first));
        for &path in &non_empty[1..] {
            sources.push(Box::new(FilenameReadSource::lazy(
                path.to_path_buf(),
                options,
            )));
        }

        self.open_sources(sources)
    }

    /// Open an archive from an ordered list of [`ReadSource`] volumes.
    pub fn open_sources(
        &mut self,
        sources: Vec<Box<dyn ReadSource + 'a>>,
    ) -> ArchiveResult<ArchiveStatus> {
        self.base
            .check_magic(ArchiveMagic::Read, ArchiveState::NEW, "archive_read_open")?;
        if sources.is_empty() {
            let err = ArchiveError::fatal(
                ARCHIVE_ERRNO_PROGRAMMER,
                "No read sources provided to archive_read_open",
            );
            self.base.record_error(&err);
            return Err(err);
        }
        if sources.len() == 1 {
            let single = sources.into_iter().next().unwrap();
            return self.open_source(single);
        }
        let multi = match MultiVolumeReadSource::new(sources) {
            Ok(m) => m,
            Err(err) => {
                self.base.record_error(&err);
                return Err(err);
            }
        };
        self.open_source(Box::new(multi))
    }

    /// Open an archive from any non-seekable [`std::io::Read`] stream.
    pub fn open_reader<R: Read + Send + 'a>(&mut self, reader: R) -> ArchiveResult<ArchiveStatus> {
        self.open_source(Box::new(IoReadSource::new(reader)))
    }

    /// Open an archive from any seekable [`std::io::Read`] + [`std::io::Seek`]
    /// stream.
    pub fn open_seekable_reader<R: Read + Seek + Send + 'a>(
        &mut self,
        reader: R,
    ) -> ArchiveResult<ArchiveStatus> {
        self.open_source(Box::new(SeekableReadSource::new(reader)))
    }

    /// Open an archive using a custom [`CallbackReadSource`]
    /// (`archive_read_open` / `archive_read_open2`).
    pub fn open_callbacks(
        &mut self,
        mut source: CallbackReadSource<'a>,
    ) -> ArchiveResult<ArchiveStatus> {
        self.base
            .check_magic(ArchiveMagic::Read, ArchiveState::NEW, "archive_read_open")?;
        self.base.clear_error();
        if let Err(err) = source.invoke_open() {
            self.base.record_error(&err);
            self.base.set_state(ArchiveState::FATAL);
            return Err(err);
        }
        self.open_source(Box::new(source))
    }
}

// ---------------------------------------------------------------------------
// Unit tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;
    use std::io::Write;
    use std::rc::Rc;

    use crate::core::codes::FormatCode;
    use crate::entry::entry::ArchiveEntry;
    use crate::filters::traits::ReadStream;

    use crate::engine::read::{ReadContext, ReadDataStatus, ReadFormat};

    /// Minimal raw-passthrough test format that reads the entire stream as one
    /// entry named `"payload"` (optionally seeking to EOF during bid to verify
    /// seekability).
    struct SimpleStreamFormat {
        require_seek_bid: bool,
        header_done: bool,
        offset: i64,
    }

    impl SimpleStreamFormat {
        fn new(require_seek_bid: bool) -> Self {
            Self {
                require_seek_bid,
                header_done: false,
                offset: 0,
            }
        }
    }

    impl ReadFormat for SimpleStreamFormat {
        fn name(&self) -> &str {
            "simple"
        }

        fn bid(&mut self, ctx: &mut ReadContext<'_>, _best_bid: i32) -> ArchiveResult<i32> {
            if self.require_seek_bid {
                if !ctx.can_seek() {
                    return Ok(0);
                }
                let end = ctx.seek(0, SeekWhence::End)?;
                if end == 0 {
                    return Ok(0);
                }
                return Ok(20);
            }
            let buf = ctx.peek(1)?;
            Ok(if buf.is_empty() { 0 } else { 10 })
        }

        fn read_header(
            &mut self,
            ctx: &mut ReadContext<'_>,
            entry: &mut ArchiveEntry,
        ) -> ArchiveResult<ArchiveStatus> {
            if self.header_done {
                return Ok(ArchiveStatus::Eof);
            }
            self.header_done = true;
            ctx.set_format(FormatCode::RAW, "raw");
            entry.set_pathname("payload");
            entry.set_filetype(crate::entry::AE_IFREG);
            Ok(ArchiveStatus::Ok)
        }

        fn read_data(
            &mut self,
            ctx: &mut ReadContext<'_>,
            buf: &mut Vec<u8>,
        ) -> ArchiveResult<ReadDataStatus> {
            if buf.len() < 16 {
                buf.resize(16, 0);
            }
            let n = ctx.read_into(&mut buf[..16])?;
            if n == 0 {
                return Ok(ReadDataStatus::Eof {
                    offset: self.offset,
                });
            }
            let off = self.offset;
            self.offset += n as i64;
            Ok(ReadDataStatus::Data {
                offset: off,
                len: n,
            })
        }
    }

    fn temp_test_dir(tag: &str) -> PathBuf {
        let mut dir = std::env::temp_dir();
        let pid = std::process::id();
        static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let seq = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        dir.push(format!("libarchive_engine_open_{tag}_{pid}_{seq}"));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn memory_and_owned_memory_openers() {
        let payload = b"0123456789abcdefghijklmnopqrstuvwxyz";

        // open_memory2 with small read_size
        let mut r = ArchiveReader::new();
        r.register_format(Box::new(SimpleStreamFormat::new(true)))
            .unwrap();
        r.open_memory2(payload, 5).unwrap();
        let _ = r.next_header().unwrap().unwrap();
        let mut out = Vec::new();
        r.read_to_end(&mut out).unwrap();
        assert_eq!(out, payload);

        // open_memory_with_options(allow_seek = false) rejects seek-only bidder
        let mut r_noseek = ArchiveReader::new();
        r_noseek
            .register_format(Box::new(SimpleStreamFormat::new(true)))
            .unwrap();
        let err = r_noseek
            .open_memory_with_options(
                payload,
                OpenOptions::default().allow_seek(false).chunk_size(3),
            )
            .unwrap_err();
        assert_eq!(err.message(), "Unrecognized archive format");

        // open_owned_memory
        let mut r_owned = ArchiveReader::new();
        r_owned
            .register_format(Box::new(SimpleStreamFormat::new(false)))
            .unwrap();
        r_owned.open_owned_memory(payload.to_vec()).unwrap();
        let _ = r_owned.next_header().unwrap().unwrap();
        let mut out2 = Vec::new();
        r_owned.read_to_end(&mut out2).unwrap();
        assert_eq!(out2, payload);
    }

    #[test]
    fn open_fd_file_and_filename_set_skip_file_and_read() {
        let dir = temp_test_dir("fd_file_name");
        let path = dir.join("sample.bin");
        let payload = b"hello from disk file descriptor!";
        std::fs::write(&path, payload).unwrap();

        // 1. open_filename
        let mut r1 = ArchiveReader::new();
        r1.register_format(Box::new(SimpleStreamFormat::new(true)))
            .unwrap();
        r1.open_filename(Some(&path), 4096).unwrap();
        assert!(r1.extract_skip_file().is_some());
        let _ = r1.next_header().unwrap().unwrap();
        let mut out1 = Vec::new();
        r1.read_to_end(&mut out1).unwrap();
        assert_eq!(out1, payload);

        // 2. open_file
        let file = File::open(&path).unwrap();
        let mut r2 = ArchiveReader::new();
        r2.register_format(Box::new(SimpleStreamFormat::new(true)))
            .unwrap();
        r2.open_file(file).unwrap();
        assert!(r2.extract_skip_file().is_some());
        let _ = r2.next_header().unwrap().unwrap();
        let mut out2 = Vec::new();
        r2.read_to_end(&mut out2).unwrap();
        assert_eq!(out2, payload);

        // 3. open_fd (borrowed fd stays valid after reader closes!)
        let file_for_fd = File::open(&path).unwrap();
        {
            let mut r3 = ArchiveReader::new();
            r3.register_format(Box::new(SimpleStreamFormat::new(true)))
                .unwrap();
            r3.open_fd(file_for_fd.as_fd(), 8).unwrap();
            assert!(r3.extract_skip_file().is_some());
            let _ = r3.next_header().unwrap().unwrap();
            let mut out3 = Vec::new();
            r3.read_to_end(&mut out3).unwrap();
            assert_eq!(out3, payload);
            r3.close().unwrap();
        }
        // Borrowed fd is still open & usable
        assert!(fstat(file_for_fd.as_fd()).is_ok());

        // 4. Non-existent filename returns descriptive fatal error
        let missing = dir.join("does_not_exist.tar");
        let mut r4 = ArchiveReader::new();
        r4.register_format(Box::new(SimpleStreamFormat::new(false)))
            .unwrap();
        let err = r4.open_filename(Some(&missing), 4096).unwrap_err();
        assert!(err.is_fatal());
        assert!(err.message().contains("Failed to open"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn multi_volume_filenames_concatenation_and_cross_volume_seek() {
        let dir = temp_test_dir("multivol");
        let p1 = dir.join("vol1.bin");
        let p2 = dir.join("vol2.bin");
        let p3 = dir.join("vol3.bin");
        std::fs::write(&p1, b"AAAA11").unwrap();
        std::fs::write(&p2, b"BBBB2222").unwrap();
        std::fs::write(&p3, b"CC").unwrap();

        // Direct MultiVolumeReadSource seek tests across volume boundaries
        let mut mv = MultiVolumeReadSource::new(vec![
            Box::new(FilenameReadSource::open(&p1, OpenOptions::default()).unwrap()),
            Box::new(FilenameReadSource::lazy(p2.clone(), OpenOptions::default())),
            Box::new(FilenameReadSource::lazy(p3.clone(), OpenOptions::default())),
        ])
        .unwrap();
        assert!(mv.can_seek());
        assert_eq!(mv.seek(0, SeekWhence::End).unwrap(), 16);
        assert_eq!(mv.seek(-4, SeekWhence::End).unwrap(), 12);
        let mut tail = [0u8; 4];
        let n1 = mv.read(&mut tail[..2]).unwrap();
        let n2 = mv.read(&mut tail[n1..]).unwrap();
        assert_eq!(n1 + n2, 4);
        assert_eq!(&tail, b"22CC");
        assert_eq!(mv.seek(4, SeekWhence::Start).unwrap(), 4);
        let mut mid = [0u8; 4];
        let m1 = mv.read(&mut mid[..2]).unwrap();
        let m2 = mv.read(&mut mid[m1..]).unwrap();
        assert_eq!(m1 + m2, 4);
        assert_eq!(&mid, b"11BB");
        mv.close().unwrap();

        // End-to-end via ArchiveReader::open_filenames
        let mut reader = ArchiveReader::new();
        reader
            .register_format(Box::new(SimpleStreamFormat::new(true)))
            .unwrap();
        reader.open_filenames(&[&p1, &p2, &p3], 4096).unwrap();
        let _ = reader.next_header().unwrap().unwrap();
        let mut all = Vec::new();
        reader.read_to_end(&mut all).unwrap();
        assert_eq!(all, b"AAAA11BBBB2222CC");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn custom_callbacks_open_read_close_and_open_failure_cleanup() {
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        use std::sync::Arc;

        let opened = Arc::new(AtomicBool::new(false));
        let closed = Arc::new(AtomicBool::new(false));
        let data = b"callback stream data".to_vec();
        let pos = Arc::new(AtomicUsize::new(0));

        let opened_c = Arc::clone(&opened);
        let closed_c = Arc::clone(&closed);
        let pos_c = Arc::clone(&pos);
        let src = CallbackReadSource::new(move |dst| {
            let cur = pos_c.load(Ordering::Relaxed);
            if cur >= data.len() {
                return Ok(0);
            }
            let n = dst.len().min(data.len() - cur);
            dst[..n].copy_from_slice(&data[cur..cur + n]);
            pos_c.store(cur + n, Ordering::Relaxed);
            Ok(n)
        })
        .with_open(move || {
            opened_c.store(true, Ordering::Relaxed);
            Ok(())
        })
        .with_close(move || {
            closed_c.store(true, Ordering::Relaxed);
            Ok(())
        });

        let mut reader = ArchiveReader::new();
        reader
            .register_format(Box::new(SimpleStreamFormat::new(false)))
            .unwrap();
        reader.open_callbacks(src).unwrap();
        assert!(opened.load(Ordering::Relaxed));
        let _ = reader.next_header().unwrap().unwrap();
        let mut out = Vec::new();
        reader.read_to_end(&mut out).unwrap();
        assert_eq!(out, b"callback stream data");
        reader.close().unwrap();
        assert!(closed.load(Ordering::Relaxed));

        // If open callback fails, close callback MUST be called for cleanup.
        let fail_closed = Arc::new(AtomicBool::new(false));
        let fail_closed_c = Arc::clone(&fail_closed);
        let fail_src = CallbackReadSource::new(|_| Ok(0))
            .with_open(|| Err(ArchiveError::fatal(ARCHIVE_ERRNO_MISC, "open boom")))
            .with_close(move || {
                fail_closed_c.store(true, Ordering::Relaxed);
                Ok(())
            });
        let mut r_fail = ArchiveReader::new();
        r_fail
            .register_format(Box::new(SimpleStreamFormat::new(false)))
            .unwrap();
        let err = r_fail.open_callbacks(fail_src).unwrap_err();
        assert_eq!(err.message(), "open boom");
        assert!(fail_closed.load(Ordering::Relaxed));
        assert_eq!(r_fail.state(), ArchiveState::FATAL);
    }

    #[test]
    fn open_file_with_chunk_and_no_seek_options() {
        let dir = temp_test_dir("chunk_noseek");
        let path = dir.join("chunked.bin");
        let mut f = File::create(&path).unwrap();
        f.write_all(b"chunked stream content").unwrap();
        drop(f);

        let mut reader = ArchiveReader::new();
        reader
            .register_format(Box::new(SimpleStreamFormat::new(false)))
            .unwrap();
        reader
            .open_filename_with_options(
                Some(&path),
                OpenOptions::default().chunk_size(4).allow_seek(false),
            )
            .unwrap();
        let _ = reader.next_header().unwrap().unwrap();
        let mut out = Vec::new();
        reader.read_to_end(&mut out).unwrap();
        assert_eq!(out, b"chunked stream content");

        // Also test open_owned_fd, open_file_ref, open_reader, open_seekable_reader
        let file = File::open(&path).unwrap();
        let mut r_ref = ArchiveReader::new();
        r_ref
            .register_format(Box::new(SimpleStreamFormat::new(true)))
            .unwrap();
        r_ref.open_file_ref(&file).unwrap();
        let _ = r_ref.next_header().unwrap().unwrap();
        let mut out_ref = Vec::new();
        r_ref.read_to_end(&mut out_ref).unwrap();
        assert_eq!(out_ref, b"chunked stream content");
        drop(r_ref);
        drop(file);

        let owned_fd: OwnedFd = File::open(&path).unwrap().into();
        let mut r_ofd = ArchiveReader::new();
        r_ofd
            .register_format(Box::new(SimpleStreamFormat::new(true)))
            .unwrap();
        r_ofd.open_owned_fd(owned_fd, 4096).unwrap();
        let _ = r_ofd.next_header().unwrap().unwrap();
        let mut out_ofd = Vec::new();
        r_ofd.read_to_end(&mut out_ofd).unwrap();
        assert_eq!(out_ofd, b"chunked stream content");

        let mut r_io = ArchiveReader::new();
        r_io.register_format(Box::new(SimpleStreamFormat::new(false)))
            .unwrap();
        r_io.open_reader(std::io::Cursor::new(b"io stream".to_vec()))
            .unwrap();
        let _ = r_io.next_header().unwrap().unwrap();
        let mut out_io = Vec::new();
        r_io.read_to_end(&mut out_io).unwrap();
        assert_eq!(out_io, b"io stream");

        let mut r_seek = ArchiveReader::new();
        r_seek
            .register_format(Box::new(SimpleStreamFormat::new(true)))
            .unwrap();
        r_seek
            .open_seekable_reader(std::io::Cursor::new(b"seekable stream".to_vec()))
            .unwrap();
        let _ = r_seek.next_header().unwrap().unwrap();
        let mut out_seek = Vec::new();
        r_seek.read_to_end(&mut out_seek).unwrap();
        assert_eq!(out_seek, b"seekable stream");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn multi_volume_preserves_non_reopenable_handles_and_position_on_failed_seek() {
        let dir = temp_test_dir("multivol_handles");
        let p1 = dir.join("part1.bin");
        let p2 = dir.join("part2.bin");
        std::fs::write(&p1, b"VOL0__").unwrap();
        std::fs::write(&p2, b"VOL1____").unwrap();

        // 1. FileReadSource volumes survive cross-volume bid seek (End -> 0 -> read).
        let f1 = File::open(&p1).unwrap();
        let f2 = File::open(&p2).unwrap();
        let mut r_files = ArchiveReader::new();
        r_files
            .register_format(Box::new(SimpleStreamFormat::new(true)))
            .unwrap();
        r_files
            .open_sources(vec![
                Box::new(FileReadSource::new(f1, OpenOptions::default())),
                Box::new(FileReadSource::new(f2, OpenOptions::default())),
            ])
            .unwrap();
        let _ = r_files.next_header().unwrap().unwrap();
        let mut out_files = Vec::new();
        r_files.read_to_end(&mut out_files).unwrap();
        assert_eq!(out_files, b"VOL0__VOL1____");
        r_files.close().unwrap();

        // 2. OwnedFdReadSource volumes survive cross-volume seeks and preserve
        // position/cursor when an out-of-bounds SeekWhence::End fails (both
        // before and after volume sizes are cached).
        let fd1: OwnedFd = File::open(&p1).unwrap().into();
        let fd2: OwnedFd = File::open(&p2).unwrap().into();
        let mut mv = MultiVolumeReadSource::new(vec![
            Box::new(OwnedFdReadSource::try_new(fd1, OpenOptions::default()).unwrap()),
            Box::new(OwnedFdReadSource::try_new(fd2, OpenOptions::default()).unwrap()),
        ])
        .unwrap();

        // Advance 2 bytes into volume 0.
        let mut head = [0u8; 2];
        assert_eq!(mv.read(&mut head).unwrap(), 2);
        assert_eq!(&head, b"VO");

        // Out-of-bounds SeekWhence::End before sizes are cached must fail
        // without corrupting position or volume 0's fd offset.
        assert!(mv.seek(5, SeekWhence::End).is_err());
        assert_eq!(mv.seek(0, SeekWhence::Current).unwrap(), 2);
        let mut next2 = [0u8; 2];
        assert_eq!(mv.read(&mut next2).unwrap(), 2);
        assert_eq!(&next2, b"L0");

        // Out-of-bounds SeekWhence::End after sizes are cached must also preserve position.
        assert!(mv.seek(1, SeekWhence::End).is_err());
        assert!(mv.seek(-100, SeekWhence::End).is_err());
        assert_eq!(mv.seek(0, SeekWhence::Current).unwrap(), 4);
        let mut rest = [0u8; 10];
        let mut got = 0;
        while got < rest.len() {
            let n = mv.read(&mut rest[got..]).unwrap();
            if n == 0 {
                break;
            }
            got += n;
        }
        assert_eq!(&rest[..got], b"__VOL1____");

        // Seeking back to volume 0 after reading volume 1 still succeeds!
        assert_eq!(mv.seek(0, SeekWhence::Start).unwrap(), 0);
        let mut back = [0u8; 6];
        assert_eq!(mv.read(&mut back).unwrap(), 6);
        assert_eq!(&back, b"VOL0__");
        mv.close().unwrap();

        // 3. CallbackReadSource volumes are closed only on MultiVolumeReadSource::close(),
        // not prematurely during cross-volume seeks.
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        use std::sync::Arc;
        let close_count = Arc::new(AtomicUsize::new(0));
        let make_cb = |bytes: &'static [u8], cc: Arc<AtomicUsize>| {
            let pos = Arc::new(AtomicUsize::new(0));
            let closed = Arc::new(AtomicBool::new(false));
            let pos_r = Arc::clone(&pos);
            let closed_r = Arc::clone(&closed);
            let pos_s = Arc::clone(&pos);
            let closed_s = Arc::clone(&closed);
            let closed_c = Arc::clone(&closed);
            CallbackReadSource::new(move |dst| {
                if closed_r.load(Ordering::Relaxed) {
                    return Err(ArchiveError::fatal(ARCHIVE_ERRNO_MISC, "closed"));
                }
                let p = pos_r.load(Ordering::Relaxed);
                if p >= bytes.len() {
                    return Ok(0);
                }
                let n = dst.len().min(bytes.len() - p);
                dst[..n].copy_from_slice(&bytes[p..p + n]);
                pos_r.store(p + n, Ordering::Relaxed);
                Ok(n)
            })
            .with_seek(move |off, whence| {
                if closed_s.load(Ordering::Relaxed) {
                    return Err(ArchiveError::fatal(ARCHIVE_ERRNO_MISC, "closed"));
                }
                let base = match whence {
                    SeekWhence::Start => 0i64,
                    SeekWhence::Current => pos_s.load(Ordering::Relaxed) as i64,
                    SeekWhence::End => bytes.len() as i64,
                };
                let target = base + off;
                if target < 0 || target > bytes.len() as i64 {
                    return Err(ArchiveError::fatal(ARCHIVE_ERRNO_MISC, "oob"));
                }
                pos_s.store(target as usize, Ordering::Relaxed);
                Ok(target as u64)
            })
            .with_close(move || {
                closed_c.store(true, Ordering::Relaxed);
                cc.fetch_add(1, Ordering::Relaxed);
                Ok(())
            })
        };

        let mut r_cb = ArchiveReader::new();
        r_cb.register_format(Box::new(SimpleStreamFormat::new(true)))
            .unwrap();
        r_cb.open_sources(vec![
            Box::new(make_cb(b"AAA", Arc::clone(&close_count))),
            Box::new(make_cb(b"BBB", Arc::clone(&close_count))),
        ])
        .unwrap();
        assert_eq!(close_count.load(Ordering::Relaxed), 0);
        let _ = r_cb.next_header().unwrap().unwrap();
        let mut out_cb = Vec::new();
        r_cb.read_to_end(&mut out_cb).unwrap();
        assert_eq!(out_cb, b"AAABBB");
        r_cb.close().unwrap();
        assert_eq!(close_count.load(Ordering::Relaxed), 2);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn posix_fd_sources_bound_seeks_to_file_size_without_mutating_offset() {
        let dir = temp_test_dir("fd_seek_bounds");
        let path = dir.join("ten_bytes.bin");
        std::fs::write(&path, b"0123456789").unwrap();

        fn assert_bounds_behavior(src: &mut dyn ReadSource) {
            // Move to offset 3 and verify read/position.
            assert_eq!(src.seek(3, SeekWhence::Start).unwrap(), 3);

            // Out-of-bounds seeks must return Fatal with exact message and
            // must NOT mutate the underlying fd offset.
            for (off, whence) in [
                (11, SeekWhence::Start),
                (-1, SeekWhence::Start),
                (8, SeekWhence::Current),
                (-4, SeekWhence::Current),
                (1, SeekWhence::End),
                (-11, SeekWhence::End),
                (i64::MAX, SeekWhence::Current),
                (i64::MIN, SeekWhence::Current),
            ] {
                let err = src.seek(off, whence).unwrap_err();
                assert!(
                    err.is_fatal(),
                    "expected fatal for seek({off}, {whence:?}), got {err:?}"
                );
                assert_eq!(err.message(), "Seek position is outside the input");
                assert_eq!(src.seek(0, SeekWhence::Current).unwrap(), 3);
            }

            // Reading after failed seeks still reads from offset 3.
            let mut buf = [0u8; 2];
            assert_eq!(src.read(&mut buf).unwrap(), 2);
            assert_eq!(&buf, b"34");

            // Exact boundary seeks (0 and file_size) succeed.
            assert_eq!(src.seek(10, SeekWhence::Start).unwrap(), 10);
            assert_eq!(src.seek(0, SeekWhence::End).unwrap(), 10);
            assert_eq!(src.seek(-10, SeekWhence::End).unwrap(), 0);
            let mut first = [0u8; 2];
            assert_eq!(src.read(&mut first).unwrap(), 2);
            assert_eq!(&first, b"01");
        }

        // 1. FilenameReadSource
        let mut s_name = FilenameReadSource::open(&path, OpenOptions::default()).unwrap();
        assert_bounds_behavior(&mut s_name);

        // 2. FileReadSource
        let mut s_file = FileReadSource::new(File::open(&path).unwrap(), OpenOptions::default());
        assert_bounds_behavior(&mut s_file);

        // 3. FileRefReadSource
        let f_ref = File::open(&path).unwrap();
        let mut s_fref = FileRefReadSource::try_new(&f_ref, OpenOptions::default()).unwrap();
        assert_bounds_behavior(&mut s_fref);

        // 4. FdReadSource
        let f_fd = File::open(&path).unwrap();
        let mut s_fd = FdReadSource::try_new(f_fd.as_fd(), OpenOptions::default()).unwrap();
        assert_bounds_behavior(&mut s_fd);

        // 5. OwnedFdReadSource
        let owned_fd: OwnedFd = File::open(&path).unwrap().into();
        let mut s_ofd = OwnedFdReadSource::try_new(owned_fd, OpenOptions::default()).unwrap();
        assert_bounds_behavior(&mut s_ofd);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
