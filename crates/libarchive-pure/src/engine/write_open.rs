//! Streaming [`WriteSink`] adapters and `open_*` entry points for
//! [`ArchiveWriter`]: fixed-size memory buffers, growable `Vec<u8>`, generic
//! [`std::io::Write`] streams, borrowed/owned POSIX file descriptors,
//! [`std::fs::File`], filesystem paths (including stdout), and custom
//! callbacks.
//!
//! Mirrors `libarchive/archive_write_open_fd.c`,
//! `libarchive/archive_write_open_file.c`,
//! `libarchive/archive_write_open_filename.c`,
//! `libarchive/archive_write_open_memory.c`, and `archive_write_open2()` in
//! `libarchive/archive_write.c` in 100% safe Rust.

use std::fs::File;
use std::io::{self, Write};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd};
use std::path::Path;

use crate::core::error::{ArchiveError, ArchiveResult, ArchiveStatus, ARCHIVE_ERRNO_MISC};
use crate::core::state::{ArchiveMagic, ArchiveState};
use crate::filters::none::IoWriteSink;
use crate::filters::traits::WriteSink;
use rustix::fs::{fstat, openat, FileType, Mode, OFlags, RawMode, Stat, CWD};
use rustix::io::Errno;

use crate::engine::write::ArchiveWriter;

// ---------------------------------------------------------------------------
// POSIX fd helpers via rustix
// ---------------------------------------------------------------------------

#[allow(clippy::unnecessary_cast)]
fn stat_file_type(st: &Stat) -> FileType {
    FileType::from_raw_mode(st.st_mode as RawMode)
}

#[allow(clippy::unnecessary_cast)]
fn stat_dev_ino(st: &Stat) -> (u64, i64) {
    (st.st_dev as u64, st.st_ino as i64)
}

fn is_padded_device_or_fifo(ft: FileType) -> bool {
    matches!(
        ft,
        FileType::CharacterDevice | FileType::BlockDevice | FileType::Fifo
    )
}

fn write_all_fd_eintr(fd: BorrowedFd<'_>, mut data: &[u8]) -> ArchiveResult<()> {
    while !data.is_empty() {
        match rustix::io::write(fd, data) {
            Ok(0) => {
                return Err(ArchiveError::fatal(ARCHIVE_ERRNO_MISC, "Write error"));
            }
            Ok(n) => {
                data = &data[n..];
            }
            Err(Errno::INTR) => continue,
            Err(err) => {
                return Err(ArchiveError::fatal(
                    err.raw_os_error(),
                    format!("Write error: {err}"),
                ));
            }
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// MemoryWriteSink (`archive_write_open_memory.c`)
// ---------------------------------------------------------------------------

/// Fixed-capacity in-memory [`WriteSink`] matching `archive_write_open_memory`.
///
/// Updates `*used` immediately on every write so callers can observe live byte
/// progress, and fails with `ENOMEM` / `"Buffer exhausted"` if the output
/// exceeds the buffer capacity.
pub struct MemoryWriteSink<'a> {
    buf: &'a mut [u8],
    used: usize,
    client_used: &'a mut usize,
}

impl<'a> MemoryWriteSink<'a> {
    /// Wrap a caller-supplied fixed byte slice and output length counter.
    pub fn new(buf: &'a mut [u8], client_used: &'a mut usize) -> Self {
        *client_used = 0;
        Self {
            buf,
            used: 0,
            client_used,
        }
    }
}

impl WriteSink for MemoryWriteSink<'_> {
    fn write_all(&mut self, data: &[u8]) -> ArchiveResult<()> {
        let Some(new_used) = self.used.checked_add(data.len()) else {
            return Err(ArchiveError::fatal(
                Errno::NOMEM.raw_os_error(),
                "Buffer exhausted",
            ));
        };
        if new_used > self.buf.len() {
            return Err(ArchiveError::fatal(
                Errno::NOMEM.raw_os_error(),
                "Buffer exhausted",
            ));
        }
        self.buf[self.used..new_used].copy_from_slice(data);
        self.used = new_used;
        *self.client_used = new_used;
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// FdWriteSink, OwnedFdWriteSink, StdoutWriteSink (`archive_write_open_fd.c`)
// ---------------------------------------------------------------------------

/// [`WriteSink`] wrapping a borrowed POSIX file descriptor (`BorrowedFd`).
///
/// Matches `archive_write_open_fd.c`: never closes the borrowed descriptor.
pub struct FdWriteSink<'a> {
    fd: BorrowedFd<'a>,
    skip_file: Option<(u64, i64)>,
    default_bytes_in_last_block: i32,
}

impl<'a> FdWriteSink<'a> {
    /// Inspect `fd` via `fstat` and prepare an [`FdWriteSink`].
    pub fn try_new(fd: BorrowedFd<'a>) -> ArchiveResult<Self> {
        let raw_fd = fd.as_raw_fd();
        let st = fstat(fd).map_err(|err| {
            ArchiveError::fatal(
                err.raw_os_error(),
                format!("Couldn't stat fd {raw_fd}: {err}"),
            )
        })?;
        let ft = stat_file_type(&st);
        let skip_file = if ft == FileType::RegularFile {
            Some(stat_dev_ino(&st))
        } else {
            None
        };
        let default_bytes_in_last_block = if is_padded_device_or_fifo(ft) || raw_fd == 1 {
            0
        } else {
            1
        };
        Ok(Self {
            fd,
            skip_file,
            default_bytes_in_last_block,
        })
    }

    /// `(dev, ino)` if this fd refers to a regular file.
    #[inline]
    pub const fn skip_file(&self) -> Option<(u64, i64)> {
        self.skip_file
    }

    /// Default `bytes_in_last_block` (`0` for devices/FIFOs/stdout, `1` otherwise).
    #[inline]
    pub const fn default_bytes_in_last_block(&self) -> i32 {
        self.default_bytes_in_last_block
    }
}

impl WriteSink for FdWriteSink<'_> {
    fn write_all(&mut self, data: &[u8]) -> ArchiveResult<()> {
        write_all_fd_eintr(self.fd, data)
    }
}

/// [`WriteSink`] owning an [`OwnedFd`], closing it on `close()` or drop.
pub struct OwnedFdWriteSink {
    fd: Option<OwnedFd>,
    skip_file: Option<(u64, i64)>,
    default_bytes_in_last_block: i32,
}

impl OwnedFdWriteSink {
    /// Inspect `fd` via `fstat` and take ownership in an [`OwnedFdWriteSink`].
    pub fn try_new(fd: OwnedFd) -> ArchiveResult<Self> {
        let (skip_file, default_bytes_in_last_block) = {
            let probe = FdWriteSink::try_new(fd.as_fd())?;
            (probe.skip_file(), probe.default_bytes_in_last_block())
        };
        Ok(Self {
            fd: Some(fd),
            skip_file,
            default_bytes_in_last_block,
        })
    }

    /// `(dev, ino)` if this fd refers to a regular file.
    #[inline]
    pub const fn skip_file(&self) -> Option<(u64, i64)> {
        self.skip_file
    }

    /// Default `bytes_in_last_block` (`0` for devices/FIFOs/stdout, `1` otherwise).
    #[inline]
    pub const fn default_bytes_in_last_block(&self) -> i32 {
        self.default_bytes_in_last_block
    }
}

impl WriteSink for OwnedFdWriteSink {
    fn write_all(&mut self, data: &[u8]) -> ArchiveResult<()> {
        let Some(fd) = self.fd.as_ref() else {
            return Err(ArchiveError::fatal(
                Errno::BADF.raw_os_error(),
                "File descriptor is closed",
            ));
        };
        write_all_fd_eintr(fd.as_fd(), data)
    }

    fn close(&mut self) -> ArchiveResult<()> {
        let _ = self.fd.take();
        Ok(())
    }
}

/// [`WriteSink`] targeting process standard output (`fd == 1`) without closing it.
pub struct StdoutWriteSink {
    skip_file: Option<(u64, i64)>,
}

impl StdoutWriteSink {
    /// Inspect `stdout` via `fstat` and prepare a [`StdoutWriteSink`].
    pub fn try_new() -> ArchiveResult<Self> {
        let stdout = rustix::stdio::stdout();
        let st = fstat(stdout).map_err(|err| {
            ArchiveError::fatal(err.raw_os_error(), format!("Couldn't stat fd 1: {err}"))
        })?;
        let skip_file = if stat_file_type(&st) == FileType::RegularFile {
            Some(stat_dev_ino(&st))
        } else {
            None
        };
        Ok(Self { skip_file })
    }

    /// `(dev, ino)` if `stdout` is redirected to a regular file.
    #[inline]
    pub const fn skip_file(&self) -> Option<(u64, i64)> {
        self.skip_file
    }
}

impl WriteSink for StdoutWriteSink {
    fn write_all(&mut self, data: &[u8]) -> ArchiveResult<()> {
        write_all_fd_eintr(rustix::stdio::stdout(), data)
    }
}

// ---------------------------------------------------------------------------
// FileWriteSink & FileRefWriteSink (`archive_write_open_file.c`)
// ---------------------------------------------------------------------------

/// [`WriteSink`] wrapping an owned [`std::fs::File`] (`archive_write_open_FILE`).
///
/// Mirrors `archive_write_open_file.c`: does not alter `bytes_in_last_block`
/// or `skip_file`.
pub struct FileWriteSink {
    file: Option<File>,
}

impl FileWriteSink {
    /// Wrap an owned [`std::fs::File`].
    #[inline]
    pub const fn new(file: File) -> Self {
        Self { file: Some(file) }
    }
}

impl WriteSink for FileWriteSink {
    fn write_all(&mut self, mut data: &[u8]) -> ArchiveResult<()> {
        let Some(file) = self.file.as_mut() else {
            return Err(ArchiveError::fatal(
                Errno::BADF.raw_os_error(),
                "File is closed",
            ));
        };
        while !data.is_empty() {
            match file.write(data) {
                Ok(0) => {
                    return Err(ArchiveError::fatal(ARCHIVE_ERRNO_MISC, "Write error"));
                }
                Ok(n) => data = &data[n..],
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(err) => {
                    return Err(ArchiveError::from_io_with_context(
                        ArchiveStatus::Fatal,
                        "Write error",
                        &err,
                    ));
                }
            }
        }
        Ok(())
    }

    fn flush(&mut self) -> ArchiveResult<()> {
        if let Some(file) = self.file.as_mut() {
            loop {
                match file.flush() {
                    Ok(()) => return Ok(()),
                    Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                    Err(err) => return Err(ArchiveError::from_io(ArchiveStatus::Fatal, &err)),
                }
            }
        }
        Ok(())
    }

    fn close(&mut self) -> ArchiveResult<()> {
        let res = self.flush();
        let _ = self.file.take();
        res
    }
}

/// [`WriteSink`] borrowing a [`std::fs::File`] without closing it.
pub struct FileRefWriteSink<'a> {
    file: &'a File,
}

impl<'a> FileRefWriteSink<'a> {
    /// Borrow `file` for archive output without closing it on finish.
    #[inline]
    pub const fn new(file: &'a File) -> Self {
        Self { file }
    }
}

impl WriteSink for FileRefWriteSink<'_> {
    fn write_all(&mut self, data: &[u8]) -> ArchiveResult<()> {
        write_all_fd_eintr(self.file.as_fd(), data)
    }
}

// ---------------------------------------------------------------------------
// FilenameWriteSink (`archive_write_open_filename.c`)
// ---------------------------------------------------------------------------

/// [`WriteSink`] targeting a filesystem path opened with
/// `O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC` and mode `0666` (masked by
/// process umask), matching `archive_write_open_filename.c`.
pub struct FilenameWriteSink {
    fd: Option<OwnedFd>,
    skip_file: Option<(u64, i64)>,
    default_bytes_in_last_block: i32,
}

impl FilenameWriteSink {
    /// Open or create `path` for writing and inspect its file type via `fstat`.
    pub fn open(path: &Path) -> ArchiveResult<Self> {
        let flags = OFlags::WRONLY | OFlags::CREATE | OFlags::TRUNC | OFlags::CLOEXEC;
        let mode = Mode::from_raw_mode(0o666);
        let fd = openat(CWD, path, flags, mode).map_err(|err| {
            ArchiveError::fatal(
                err.raw_os_error(),
                format!("Failed to open '{}': {err}", path.display()),
            )
        })?;
        let st = fstat(fd.as_fd()).map_err(|err| {
            ArchiveError::fatal(
                err.raw_os_error(),
                format!("Couldn't stat '{}': {err}", path.display()),
            )
        })?;
        let ft = stat_file_type(&st);
        let default_bytes_in_last_block = if is_padded_device_or_fifo(ft) { 0 } else { 1 };
        let skip_file = if ft == FileType::RegularFile {
            Some(stat_dev_ino(&st))
        } else {
            None
        };
        Ok(Self {
            fd: Some(fd),
            skip_file,
            default_bytes_in_last_block,
        })
    }

    /// `(dev, ino)` if the opened file is a regular file.
    #[inline]
    pub const fn skip_file(&self) -> Option<(u64, i64)> {
        self.skip_file
    }

    /// Default `bytes_in_last_block` (`0` for devices/FIFOs, `1` otherwise).
    #[inline]
    pub const fn default_bytes_in_last_block(&self) -> i32 {
        self.default_bytes_in_last_block
    }
}

impl WriteSink for FilenameWriteSink {
    fn write_all(&mut self, data: &[u8]) -> ArchiveResult<()> {
        let Some(fd) = self.fd.as_ref() else {
            return Err(ArchiveError::fatal(
                Errno::BADF.raw_os_error(),
                "Output file is closed",
            ));
        };
        write_all_fd_eintr(fd.as_fd(), data)
    }

    fn close(&mut self) -> ArchiveResult<()> {
        let _ = self.fd.take();
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// CallbackWriteSink (`archive_write_open` / `archive_write_open2`)
// ---------------------------------------------------------------------------

type OpenCb<'a> = Box<dyn FnMut() -> ArchiveResult<()> + Send + 'a>;
type WriteCb<'a> = Box<dyn FnMut(&[u8]) -> ArchiveResult<usize> + Send + 'a>;
type CloseCb<'a> = Box<dyn FnMut() -> ArchiveResult<()> + Send + 'a>;
type FreeCb<'a> = Box<dyn FnMut() -> ArchiveResult<()> + Send + 'a>;

/// Closure-backed [`WriteSink`] matching `archive_write_open` and
/// `archive_write_open2`.
///
/// Supports partial writes from the write callback, detects write overruns
/// (`bytes_written > remaining`, returning `"write overrun"` matching
/// `archive_write.c`), runs `close` on failure/close, and runs `free` on drop.
pub struct CallbackWriteSink<'a> {
    opener: Option<OpenCb<'a>>,
    writer: WriteCb<'a>,
    closer: Option<CloseCb<'a>>,
    freer: Option<FreeCb<'a>>,
    opened: bool,
    closed: bool,
}

impl<'a> CallbackWriteSink<'a> {
    /// Construct a callback sink with the required `writer` closure.
    pub fn new<W>(writer: W) -> Self
    where
        W: FnMut(&[u8]) -> ArchiveResult<usize> + Send + 'a,
    {
        Self {
            opener: None,
            writer: Box::new(writer),
            closer: None,
            freer: None,
            opened: false,
            closed: false,
        }
    }

    /// Attach an optional open callback invoked before writing begins.
    pub fn with_open<F>(mut self, opener: F) -> Self
    where
        F: FnMut() -> ArchiveResult<()> + Send + 'a,
    {
        self.opener = Some(Box::new(opener));
        self
    }

    /// Attach an optional close callback invoked once when the stream closes.
    pub fn with_close<F>(mut self, closer: F) -> Self
    where
        F: FnMut() -> ArchiveResult<()> + Send + 'a,
    {
        self.closer = Some(Box::new(closer));
        self
    }

    /// Attach an optional free callback invoked when the sink is dropped
    /// (`archive_write_open2`).
    pub fn with_free<F>(mut self, freer: F) -> Self
    where
        F: FnMut() -> ArchiveResult<()> + Send + 'a,
    {
        self.freer = Some(Box::new(freer));
        self
    }

    /// Execute the open callback if configured; on error, invokes `close` for
    /// cleanup (matching `archive_write_open2`).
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

impl WriteSink for CallbackWriteSink<'_> {
    fn write_all(&mut self, mut data: &[u8]) -> ArchiveResult<()> {
        if !self.opened {
            self.invoke_open()?;
        }
        while !data.is_empty() {
            let written = (self.writer)(data)?;
            if written == 0 {
                return Err(ArchiveError::fatal(
                    ARCHIVE_ERRNO_MISC,
                    "Write callback returned 0 bytes",
                ));
            }
            if written > data.len() {
                return Err(ArchiveError::fatal(ARCHIVE_ERRNO_MISC, "write overrun"));
            }
            data = &data[written..];
        }
        Ok(())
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

impl Drop for CallbackWriteSink<'_> {
    fn drop(&mut self) {
        if let Some(ref mut freer) = self.freer {
            let _ = freer();
        }
    }
}

// ---------------------------------------------------------------------------
// ArchiveWriter open_* methods
// ---------------------------------------------------------------------------

impl<'a> ArchiveWriter<'a> {
    /// Open the writer over a fixed-capacity caller memory buffer
    /// (`archive_write_open_memory`).
    ///
    /// Sets `*used = 0` immediately and disables last-block padding
    /// (`bytes_in_last_block = 1`) unless explicitly configured beforehand.
    pub fn open_memory(
        &mut self,
        buf: &'a mut [u8],
        used: &'a mut usize,
    ) -> ArchiveResult<ArchiveStatus> {
        self.base.check_magic(
            ArchiveMagic::Write,
            ArchiveState::NEW,
            "archive_write_open_memory",
        )?;
        self.base.clear_error();
        if self.bytes_in_last_block < 0 {
            self.bytes_in_last_block = 1;
        }
        let sink = MemoryWriteSink::new(buf, used);
        self.open_sink(Box::new(sink))
    }

    /// Open the writer appending into a growable `&mut Vec<u8>`.
    ///
    /// Disables last-block padding (`bytes_in_last_block = 1`) unless
    /// explicitly configured beforehand, matching `open_memory`.
    pub fn open_vec(&mut self, buf: &'a mut Vec<u8>) -> ArchiveResult<ArchiveStatus> {
        self.base.check_magic(
            ArchiveMagic::Write,
            ArchiveState::NEW,
            "archive_write_open_memory",
        )?;
        self.base.clear_error();
        if self.bytes_in_last_block < 0 {
            self.bytes_in_last_block = 1;
        }
        self.open_sink(Box::new(IoWriteSink::new(buf)))
    }

    /// Open the writer over any [`std::io::Write`] target.
    pub fn open_writer<W: Write + Send + 'a>(&mut self, writer: W) -> ArchiveResult<ArchiveStatus> {
        self.open_sink(Box::new(IoWriteSink::new(writer)))
    }

    /// Open the writer over a borrowed POSIX file descriptor without taking
    /// ownership (`archive_write_open_fd`).
    ///
    /// Sets `skip_file` for regular files and defaults `bytes_in_last_block` to
    /// `0` (padded) for character/block devices, FIFOs, and `stdout` (`fd == 1`),
    /// or `1` (unpadded) otherwise.
    pub fn open_fd(&mut self, fd: BorrowedFd<'a>) -> ArchiveResult<ArchiveStatus> {
        self.base.check_magic(
            ArchiveMagic::Write,
            ArchiveState::NEW,
            "archive_write_open_fd",
        )?;
        self.base.clear_error();
        let sink = match FdWriteSink::try_new(fd) {
            Ok(s) => s,
            Err(err) => {
                self.base.record_error(&err);
                self.base.set_state(ArchiveState::FATAL);
                return Err(err);
            }
        };
        if let Some((dev, ino)) = sink.skip_file() {
            self.skip_file = Some((dev, ino));
        }
        if self.bytes_in_last_block < 0 {
            self.bytes_in_last_block = sink.default_bytes_in_last_block();
        }
        self.open_sink(Box::new(sink))
    }

    /// Open the writer over an owned POSIX file descriptor, closing it when
    /// the writer closes or drops.
    pub fn open_owned_fd(&mut self, fd: OwnedFd) -> ArchiveResult<ArchiveStatus> {
        self.base.check_magic(
            ArchiveMagic::Write,
            ArchiveState::NEW,
            "archive_write_open_fd",
        )?;
        self.base.clear_error();
        let sink = match OwnedFdWriteSink::try_new(fd) {
            Ok(s) => s,
            Err(err) => {
                self.base.record_error(&err);
                self.base.set_state(ArchiveState::FATAL);
                return Err(err);
            }
        };
        if let Some((dev, ino)) = sink.skip_file() {
            self.skip_file = Some((dev, ino));
        }
        if self.bytes_in_last_block < 0 {
            self.bytes_in_last_block = sink.default_bytes_in_last_block();
        }
        self.open_sink(Box::new(sink))
    }

    /// Open the writer targeting `stdout` (`fd == 1`), padding the final block
    /// by default unless `bytes_in_last_block` was explicitly set.
    pub fn open_stdout(&mut self) -> ArchiveResult<ArchiveStatus> {
        self.base.check_magic(
            ArchiveMagic::Write,
            ArchiveState::NEW,
            "archive_write_open_fd",
        )?;
        self.base.clear_error();
        let sink = match StdoutWriteSink::try_new() {
            Ok(s) => s,
            Err(err) => {
                self.base.record_error(&err);
                self.base.set_state(ArchiveState::FATAL);
                return Err(err);
            }
        };
        if let Some((dev, ino)) = sink.skip_file() {
            self.skip_file = Some((dev, ino));
        }
        if self.bytes_in_last_block < 0 {
            self.bytes_in_last_block = 0;
        }
        self.open_sink(Box::new(sink))
    }

    /// Open the writer over an owned [`std::fs::File`] (`archive_write_open_FILE`).
    pub fn open_file(&mut self, file: File) -> ArchiveResult<ArchiveStatus> {
        self.base.check_magic(
            ArchiveMagic::Write,
            ArchiveState::NEW,
            "archive_write_open_FILE",
        )?;
        self.base.clear_error();
        self.open_sink(Box::new(FileWriteSink::new(file)))
    }

    /// Open the writer over a borrowed [`std::fs::File`] without closing it
    /// (`archive_write_open_FILE`).
    pub fn open_file_ref(&mut self, file: &'a File) -> ArchiveResult<ArchiveStatus> {
        self.base.check_magic(
            ArchiveMagic::Write,
            ArchiveState::NEW,
            "archive_write_open_FILE",
        )?;
        self.base.clear_error();
        self.open_sink(Box::new(FileRefWriteSink::new(file)))
    }

    /// Open the writer targeting a filesystem path, or `stdout` when `filename`
    /// is `None` or empty (`archive_write_open_filename`).
    pub fn open_filename(&mut self, filename: Option<&Path>) -> ArchiveResult<ArchiveStatus> {
        let is_stdout = filename.is_none_or(|p| p.as_os_str().is_empty());
        if is_stdout {
            return self.open_stdout();
        }
        let path = filename.expect("checked non-empty above");
        self.base.check_magic(
            ArchiveMagic::Write,
            ArchiveState::NEW,
            "archive_write_open_filename",
        )?;
        self.base.clear_error();
        let sink = match FilenameWriteSink::open(path) {
            Ok(s) => s,
            Err(err) => {
                self.base.record_error(&err);
                self.base.set_state(ArchiveState::FATAL);
                return Err(err);
            }
        };
        if let Some((dev, ino)) = sink.skip_file() {
            self.skip_file = Some((dev, ino));
        }
        if self.bytes_in_last_block < 0 {
            self.bytes_in_last_block = sink.default_bytes_in_last_block();
        }
        self.open_sink(Box::new(sink))
    }

    /// Convenience wrapper around [`Self::open_filename`] accepting `&str`.
    pub fn open_filename_str(&mut self, filename: Option<&str>) -> ArchiveResult<ArchiveStatus> {
        self.open_filename(filename.map(Path::new))
    }

    /// Open the writer using custom open/write/close/free closures
    /// (`archive_write_open` / `archive_write_open2`).
    pub fn open_callbacks(
        &mut self,
        mut sink: CallbackWriteSink<'a>,
    ) -> ArchiveResult<ArchiveStatus> {
        self.base
            .check_magic(ArchiveMagic::Write, ArchiveState::NEW, "archive_write_open")?;
        self.base.clear_error();
        if let Err(err) = sink.invoke_open() {
            self.base.record_error(&err);
            self.base.set_state(ArchiveState::FATAL);
            return Err(err);
        }
        self.open_sink(Box::new(sink))
    }
}

// ---------------------------------------------------------------------------
// Unit tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::{Cell, RefCell};
    use std::fs;
    use std::io::{Read, Seek, SeekFrom};
    use std::path::PathBuf;
    use std::rc::Rc;
    use std::sync::atomic::{AtomicU64, Ordering};

    use crate::core::codes::FormatCode;
    use crate::entry::entry::ArchiveEntry;

    use crate::engine::write::{WriteContext, WriteFormat};

    static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

    fn temp_test_path(prefix: &str) -> PathBuf {
        let id = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        std::env::temp_dir().join(format!("libarchive_engine_write_{prefix}_{pid}_{id}.bin"))
    }

    /// Minimal format writing `<name>:<data>\n` per entry and `"EOF\n"` on close.
    struct LineFormat;

    impl WriteFormat for LineFormat {
        fn name(&self) -> &str {
            "line"
        }

        fn format_code(&self) -> FormatCode {
            FormatCode::RAW
        }

        fn write_header(
            &mut self,
            ctx: &mut WriteContext<'_>,
            entry: &ArchiveEntry,
        ) -> ArchiveResult<ArchiveStatus> {
            let name = entry.pathname_bytes().unwrap_or(b"");
            ctx.write_output(name)?;
            ctx.write_output(b":")?;
            Ok(ArchiveStatus::Ok)
        }

        fn write_data(&mut self, ctx: &mut WriteContext<'_>, data: &[u8]) -> ArchiveResult<usize> {
            ctx.write_output(data)?;
            Ok(data.len())
        }

        fn finish_entry(&mut self, ctx: &mut WriteContext<'_>) -> ArchiveResult<ArchiveStatus> {
            ctx.write_output(b"\n")?;
            Ok(ArchiveStatus::Ok)
        }

        fn close(&mut self, ctx: &mut WriteContext<'_>) -> ArchiveResult<ArchiveStatus> {
            ctx.write_output(b"EOF\n")?;
            Ok(ArchiveStatus::Ok)
        }
    }

    #[test]
    fn open_memory_writes_updates_used_and_detects_exhaustion() {
        let mut buf = [0u8; 64];
        let mut used = 999usize;
        {
            let mut w = ArchiveWriter::new();
            w.set_format(Box::new(LineFormat)).unwrap();
            w.open_memory(&mut buf, &mut used).unwrap();
            // open_memory disables padding by default
            assert_eq!(w.bytes_in_last_block(), 1);

            let mut e = ArchiveEntry::new();
            e.set_pathname("f1");
            w.write_header(&e).unwrap();
            w.write_data(b"hello").unwrap();
            w.close().unwrap();
        }
        assert_eq!(used, 13);
        assert_eq!(&buf[..used], b"f1:hello\nEOF\n");

        // Explicit padding override is honored by open_memory
        let mut padded = [0u8; 128];
        let mut padded_used = 0usize;
        {
            let mut w = ArchiveWriter::new();
            w.set_bytes_per_block(64).unwrap();
            w.set_bytes_in_last_block(0).unwrap();
            w.set_format(Box::new(LineFormat)).unwrap();
            w.open_memory(&mut padded, &mut padded_used).unwrap();
            let mut e = ArchiveEntry::new();
            e.set_pathname("x");
            w.write_header(&e).unwrap();
            w.write_data(b"1").unwrap();
            w.close().unwrap();
        }
        assert_eq!(padded_used, 64);
        assert_eq!(&padded[..8], b"x:1\nEOF\n");
        assert!(padded[8..64].iter().all(|&b| b == 0));

        // Buffer exhaustion returns ENOMEM fatal error
        let mut tiny = [0u8; 4];
        let mut tiny_used = 0usize;
        {
            let mut w = ArchiveWriter::new();
            w.set_bytes_per_block(0).unwrap();
            w.set_format(Box::new(LineFormat)).unwrap();
            w.open_memory(&mut tiny, &mut tiny_used).unwrap();
            let mut e = ArchiveEntry::new();
            e.set_pathname("toolong");
            let err = w.write_header(&e).unwrap_err();
            assert!(err.is_fatal());
            assert_eq!(err.errno(), Errno::NOMEM.raw_os_error());
            assert_eq!(err.message(), "Buffer exhausted");
        }
    }

    #[test]
    fn open_vec_and_open_writer() {
        let mut vec = Vec::new();
        {
            let mut w = ArchiveWriter::new();
            w.set_format(Box::new(LineFormat)).unwrap();
            w.open_vec(&mut vec).unwrap();
            assert_eq!(w.bytes_in_last_block(), 1);
            let mut e = ArchiveEntry::new();
            e.set_pathname("a");
            w.write_header(&e).unwrap();
            w.write_data(b"bc").unwrap();
            w.close().unwrap();
        }
        assert_eq!(vec, b"a:bc\nEOF\n");

        let mut raw = Vec::new();
        {
            let mut w = ArchiveWriter::new();
            w.set_bytes_per_block(32).unwrap();
            w.set_format(Box::new(LineFormat)).unwrap();
            w.open_writer(&mut raw).unwrap();
            // open_writer preserves default -1 padding
            assert_eq!(w.bytes_in_last_block(), -1);
            w.close().unwrap();
        }
        assert_eq!(raw.len(), 32);
        assert_eq!(&raw[..4], b"EOF\n");
    }

    #[test]
    fn open_filename_creates_sets_skip_file_and_handles_errors() {
        let path = temp_test_path("filename");
        let _ = fs::remove_file(&path);

        {
            let mut w = ArchiveWriter::new();
            w.set_format(Box::new(LineFormat)).unwrap();
            w.open_filename(Some(&path)).unwrap();
            assert!(w.skip_file().is_some());
            assert_eq!(w.bytes_in_last_block(), 1);

            let (dev, ino) = w.skip_file().unwrap();
            let mut self_entry = ArchiveEntry::new();
            self_entry.set_pathname("self");
            self_entry.set_dev(dev);
            self_entry.set_ino(ino);
            assert_eq!(
                w.write_header(&self_entry).unwrap_err().status(),
                ArchiveStatus::Failed
            );

            let mut e = ArchiveEntry::new();
            e.set_pathname("file");
            w.write_header(&e).unwrap();
            w.write_data(b"data").unwrap();
            w.close().unwrap();
        }

        let content = fs::read(&path).unwrap();
        assert_eq!(content, b"file:data\nEOF\n");
        let _ = fs::remove_file(&path);

        // Opening in a nonexistent directory fails cleanly with Fatal.
        let bad_path = PathBuf::from("/nonexistent_dir_libarchive_rs_xyz/out.tar");
        let mut w_bad = ArchiveWriter::new();
        w_bad.set_format(Box::new(LineFormat)).unwrap();
        let err = w_bad.open_filename(Some(&bad_path)).unwrap_err();
        assert!(err.is_fatal());
        assert!(err.message().contains("Failed to open"));
    }

    #[test]
    fn open_fd_file_and_pipe_defaults() {
        let path = temp_test_path("fd_file");
        let _ = fs::remove_file(&path);

        // Borrowed fd: sets skip_file, unpadded default, does NOT close fd.
        let mut file = fs::OpenOptions::new()
            .create(true)
            .truncate(true)
            .read(true)
            .write(true)
            .open(&path)
            .unwrap();
        {
            let mut w = ArchiveWriter::new();
            w.set_format(Box::new(LineFormat)).unwrap();
            w.open_fd(file.as_fd()).unwrap();
            assert!(w.skip_file().is_some());
            assert_eq!(w.bytes_in_last_block(), 1);
            let mut e = ArchiveEntry::new();
            e.set_pathname("fd");
            w.write_header(&e).unwrap();
            w.write_data(b"ok").unwrap();
            w.close().unwrap();
        }
        // File descriptor is still open and readable.
        file.seek(SeekFrom::Start(0)).unwrap();
        let mut got = Vec::new();
        file.read_to_end(&mut got).unwrap();
        assert_eq!(got, b"fd:ok\nEOF\n");

        // open_file_ref leaves bytes_in_last_block untouched (matches archive_write_open_FILE).
        let file2 = fs::OpenOptions::new()
            .create(true)
            .truncate(true)
            .read(true)
            .write(true)
            .open(&path)
            .unwrap();
        {
            let mut w = ArchiveWriter::new();
            w.set_bytes_per_block(32).unwrap();
            w.set_format(Box::new(LineFormat)).unwrap();
            w.open_file_ref(&file2).unwrap();
            assert_eq!(w.bytes_in_last_block(), -1);
            w.close().unwrap();
        }
        assert_eq!(fs::read(&path).unwrap().len(), 32);

        // open_file owns and closes File.
        let file3 = fs::OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .open(&path)
            .unwrap();
        {
            let mut w = ArchiveWriter::new();
            w.set_bytes_per_block(16).unwrap();
            w.set_bytes_in_last_block(1).unwrap();
            w.set_format(Box::new(LineFormat)).unwrap();
            w.open_file(file3).unwrap();
            w.close().unwrap();
        }
        assert_eq!(fs::read(&path).unwrap(), b"EOF\n");
        let _ = fs::remove_file(&path);

        // Pipe fd (FIFO-like): defaults bytes_in_last_block to 0 (padded to full block).
        let (mut reader, write_end) = std::io::pipe().unwrap();
        let write_fd: OwnedFd = write_end.into();
        {
            let mut w = ArchiveWriter::new();
            w.set_bytes_per_block(64).unwrap();
            w.set_format(Box::new(LineFormat)).unwrap();
            w.open_owned_fd(write_fd).unwrap();
            assert!(w.skip_file().is_none());
            assert_eq!(w.bytes_in_last_block(), 0);
            w.close().unwrap();
        }
        let mut pipe_out = Vec::new();
        reader.read_to_end(&mut pipe_out).unwrap();
        assert_eq!(pipe_out.len(), 64);
        assert_eq!(&pipe_out[..4], b"EOF\n");
        assert!(pipe_out[4..].iter().all(|&b| b == 0));

        // Character device (/dev/null): defaults bytes_in_last_block to 0 and no skip_file.
        let devnull = fs::OpenOptions::new()
            .write(true)
            .open("/dev/null")
            .unwrap();
        {
            let mut w = ArchiveWriter::new();
            w.set_bytes_per_block(64).unwrap();
            w.set_format(Box::new(LineFormat)).unwrap();
            w.open_fd(devnull.as_fd()).unwrap();
            assert!(w.skip_file().is_none());
            assert_eq!(w.bytes_in_last_block(), 0);
            w.close().unwrap();
        }
    }

    #[test]
    fn open_callbacks_blocking_partial_writes_overrun_and_lifecycle() {
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::{Arc, Mutex};

        let chunks: Arc<Mutex<Vec<Vec<u8>>>> = Arc::new(Mutex::new(Vec::new()));
        let opened = Arc::new(AtomicBool::new(false));
        let closed = Arc::new(AtomicBool::new(false));
        let freed = Arc::new(AtomicBool::new(false));

        {
            let chunks_w = Arc::clone(&chunks);
            let opened_cb = Arc::clone(&opened);
            let closed_cb = Arc::clone(&closed);
            let freed_cb = Arc::clone(&freed);

            // Simulate partial writes (at most 5 bytes per callback call)
            let sink = CallbackWriteSink::new(move |buf: &[u8]| {
                let n = buf.len().min(5);
                chunks_w.lock().unwrap().push(buf[..n].to_vec());
                Ok(n)
            })
            .with_open(move || {
                opened_cb.store(true, Ordering::Relaxed);
                Ok(())
            })
            .with_close(move || {
                closed_cb.store(true, Ordering::Relaxed);
                Ok(())
            })
            .with_free(move || {
                freed_cb.store(true, Ordering::Relaxed);
                Ok(())
            });

            let mut w = ArchiveWriter::new();
            w.set_bytes_per_block(8).unwrap();
            w.set_bytes_in_last_block(0).unwrap();
            w.set_format(Box::new(LineFormat)).unwrap();
            w.open_callbacks(sink).unwrap();
            assert!(opened.load(Ordering::Relaxed));

            let mut e = ArchiveEntry::new();
            e.set_pathname("ab");
            w.write_header(&e).unwrap();
            w.write_data(b"1234").unwrap();
            w.close().unwrap();
            assert!(closed.load(Ordering::Relaxed));
        }
        assert!(freed.load(Ordering::Relaxed));
        let flattened: Vec<u8> = chunks.lock().unwrap().iter().flatten().copied().collect();
        // "ab:1234\nEOF\n" = 12 bytes -> padded to 16 (2 blocks of 8)
        assert_eq!(flattened.len(), 16);
        assert_eq!(&flattened[..12], b"ab:1234\nEOF\n");
        assert!(flattened[12..].iter().all(|&b| b == 0));

        // Open callback failure triggers close cleanup and sets FATAL.
        let closed_on_fail = Arc::new(AtomicBool::new(false));
        let closed_on_fail_cb = Arc::clone(&closed_on_fail);
        let failing_sink = CallbackWriteSink::new(|buf: &[u8]| Ok(buf.len()))
            .with_open(|| Err(ArchiveError::fatal(ARCHIVE_ERRNO_MISC, "open boom")))
            .with_close(move || {
                closed_on_fail_cb.store(true, Ordering::Relaxed);
                Ok(())
            });
        let mut w_fail = ArchiveWriter::new();
        let err = w_fail.open_callbacks(failing_sink).unwrap_err();
        assert!(err.is_fatal());
        assert_eq!(err.message(), "open boom");
        assert!(closed_on_fail.load(Ordering::Relaxed));
        assert_eq!(w_fail.state(), ArchiveState::FATAL);

        // Write overrun detection ("write overrun").
        let overrun_sink = CallbackWriteSink::new(|buf: &[u8]| Ok(buf.len() + 10));
        let mut w_over = ArchiveWriter::new();
        w_over.set_bytes_per_block(0).unwrap();
        w_over.set_format(Box::new(LineFormat)).unwrap();
        w_over.open_callbacks(overrun_sink).unwrap();
        let mut e = ArchiveEntry::new();
        e.set_pathname("x");
        let err = w_over.write_header(&e).unwrap_err();
        assert!(err.is_fatal());
        assert_eq!(err.message(), "write overrun");
    }
}
