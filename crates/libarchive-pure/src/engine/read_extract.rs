//! Sparse-aware payload extraction into POSIX file descriptors and
//! [`ArchiveWriteDisk`] extractors.
//!
//! Mirrors `libarchive/archive_read_data_into_fd.c`,
//! `libarchive/archive_read_extract.c`, and
//! `libarchive/archive_read_extract2.c` in 100% safe Rust.

use std::io::Write;
use std::os::fd::BorrowedFd;
use std::path::Path;

use crate::core::codes::ExtractFlags;
use crate::core::error::{
    err_combine, ArchiveError, ArchiveResult, ArchiveStatus, ARCHIVE_ERRNO_FILE_FORMAT,
    ARCHIVE_ERRNO_MISC,
};
use crate::core::state::{ArchiveMagic, ArchiveState};
use crate::disk::write_disk::ArchiveWriteDisk;
use crate::entry::entry::ArchiveEntry;
use rustix::fs::{fcntl_getfl, fstat, seek, FileType, OFlags, RawMode, SeekFrom};
use rustix::io::Errno;

use crate::engine::read::{ArchiveReader, DataBlock};

/// Maximum single `write(2)` chunk size matching `MAX_WRITE` in
/// `archive_read_data_into_fd.c` (1 MiB).
const MAX_WRITE: usize = 1024 * 1024;

/// Chunk size used when zero-padding sparse holes on non-seekable descriptors
/// (16 KiB, matching `nulls_size` in `archive_read_data_into_fd.c`).
const NULLS_CHUNK_SIZE: usize = 16 * 1024;

#[allow(clippy::unnecessary_cast)]
fn lseek_available(fd: BorrowedFd<'_>) -> bool {
    let Ok(st) = fstat(fd) else {
        return false;
    };
    if FileType::from_raw_mode(st.st_mode as RawMode) != FileType::RegularFile {
        return false;
    }
    if let Ok(flags) = fcntl_getfl(fd) {
        // O_APPEND defeats lseek's sparse file purpose.
        if flags.contains(OFlags::APPEND) {
            return false;
        }
    }
    true
}

fn write_all_fd(fd: BorrowedFd<'_>, mut data: &[u8]) -> Result<usize, ArchiveError> {
    let mut total = 0usize;
    while !data.is_empty() {
        let to_write = data.len().min(MAX_WRITE);
        match rustix::io::write(fd, &data[..to_write]) {
            Ok(0) => {
                return Err(ArchiveError::fatal(
                    ARCHIVE_ERRNO_MISC,
                    "Write error: wrote 0 bytes",
                ));
            }
            Ok(n) => {
                total += n;
                data = &data[n..];
            }
            Err(Errno::INTR) => continue,
            Err(err) => {
                return Err(ArchiveError::fatal(err.raw_os_error(), "Write error"));
            }
        }
    }
    Ok(total)
}

fn clamp_block_to_declared_size(
    offset: i64,
    data_len: usize,
    declared_size: Option<i64>,
) -> ArchiveResult<(i64, usize, bool)> {
    if offset < 0 {
        return Err(ArchiveError::failed(
            ARCHIVE_ERRNO_FILE_FORMAT,
            format!("Negative data block offset ({offset})"),
        ));
    }

    let mut target_offset = offset;
    let mut write_len = data_len;
    let mut overran = false;

    if let Some(decl) = declared_size {
        if decl >= 0 {
            if target_offset > decl {
                target_offset = decl;
                write_len = 0;
                overran = true;
            } else {
                let allowed = decl
                    .checked_sub(target_offset)
                    .and_then(|v| u64::try_from(v).ok())
                    .ok_or_else(|| {
                        ArchiveError::failed(ARCHIVE_ERRNO_MISC, "Data offset arithmetic overflow")
                    })?;
                if (write_len as u64) > allowed {
                    write_len = usize::try_from(allowed).unwrap_or(write_len);
                    overran = true;
                }
            }
        }
    }

    Ok((target_offset, write_len, overran))
}

fn pad_fd_to(
    fd: BorrowedFd<'_>,
    can_lseek: bool,
    fd_base_offset: u64,
    target_offset: i64,
    mut actual_offset: i64,
) -> ArchiveResult<i64> {
    if target_offset <= actual_offset {
        return Ok(actual_offset);
    }

    if can_lseek {
        let delta = target_offset
            .checked_sub(actual_offset)
            .ok_or_else(|| ArchiveError::fatal(ARCHIVE_ERRNO_MISC, "Seek offset overflow"))?;
        let landed = seek(fd, SeekFrom::Current(delta))
            .map_err(|err| ArchiveError::fatal(err.raw_os_error(), "Seek error"))?;
        let target_u64 = u64::try_from(target_offset)
            .map_err(|_| ArchiveError::fatal(ARCHIVE_ERRNO_MISC, "Seek offset overflow"))?;
        let expected = fd_base_offset
            .checked_add(target_u64)
            .ok_or_else(|| ArchiveError::fatal(ARCHIVE_ERRNO_MISC, "Seek offset overflow"))?;
        if landed != expected {
            return Err(ArchiveError::fatal(ARCHIVE_ERRNO_MISC, "Seek error"));
        }
        return Ok(target_offset);
    }

    let zeros = [0u8; NULLS_CHUNK_SIZE];
    while target_offset > actual_offset {
        let gap = target_offset
            .checked_sub(actual_offset)
            .and_then(|v| u64::try_from(v).ok())
            .ok_or_else(|| ArchiveError::fatal(ARCHIVE_ERRNO_MISC, "Write offset overflow"))?;
        let to_write = gap.min(NULLS_CHUNK_SIZE as u64) as usize;
        let written = write_all_fd(fd, &zeros[..to_write])?;
        let written_i64 = i64::try_from(written)
            .map_err(|_| ArchiveError::fatal(ARCHIVE_ERRNO_MISC, "Write offset overflow"))?;
        actual_offset = actual_offset
            .checked_add(written_i64)
            .ok_or_else(|| ArchiveError::fatal(ARCHIVE_ERRNO_MISC, "Write offset overflow"))?;
    }
    Ok(actual_offset)
}

fn pad_writer_to<W: Write>(
    writer: &mut W,
    target_offset: i64,
    mut actual_offset: i64,
) -> ArchiveResult<i64> {
    if target_offset <= actual_offset {
        return Ok(actual_offset);
    }
    let zeros = [0u8; NULLS_CHUNK_SIZE];
    while target_offset > actual_offset {
        let gap = target_offset
            .checked_sub(actual_offset)
            .and_then(|v| u64::try_from(v).ok())
            .ok_or_else(|| ArchiveError::fatal(ARCHIVE_ERRNO_MISC, "Write offset overflow"))?;
        let to_write = gap.min(NULLS_CHUNK_SIZE as u64) as usize;
        writer
            .write_all(&zeros[..to_write])
            .map_err(|err| ArchiveError::from_io(ArchiveStatus::Fatal, &err))?;
        let step_i64 = i64::try_from(to_write)
            .map_err(|_| ArchiveError::fatal(ARCHIVE_ERRNO_MISC, "Write offset overflow"))?;
        actual_offset = actual_offset
            .checked_add(step_i64)
            .ok_or_else(|| ArchiveError::fatal(ARCHIVE_ERRNO_MISC, "Write offset overflow"))?;
    }
    Ok(actual_offset)
}

impl<'a> ArchiveReader<'a> {
    // -----------------------------------------------------------------------
    // read_data_into_fd (`archive_read_data_into_fd.c`)
    // -----------------------------------------------------------------------

    /// Copy the current entry's payload directly into POSIX file descriptor
    /// `fd`, creating sparse holes via `lseek` when `fd` is a seekable regular
    /// file without `O_APPEND` (`archive_read_data_into_fd`).
    ///
    /// Enforces `entry_bytes_declared` so a misbehaving or malicious stream
    /// cannot write past the size declared in the entry header.
    pub fn read_data_into_fd(&mut self, fd: BorrowedFd<'_>) -> ArchiveResult<()> {
        self.base.check_magic(
            ArchiveMagic::Read,
            ArchiveState::DATA,
            "archive_read_data_into_fd",
        )?;

        let declared_size = self.entry_bytes_declared;
        let mut can_lseek = lseek_available(fd);
        let fd_offset = if can_lseek {
            match seek(fd, SeekFrom::Current(0)) {
                Ok(off) => off,
                Err(_) => {
                    can_lseek = false;
                    0
                }
            }
        } else {
            0
        };

        let mut actual_offset: i64 = 0;

        loop {
            match self.read_data_block_raw()? {
                DataBlock::Data {
                    data,
                    offset,
                    status,
                } => {
                    if status != ArchiveStatus::Ok {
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

                    let (target_offset, write_len, overran) =
                        match clamp_block_to_declared_size(offset, data.len(), declared_size) {
                            Ok(v) => v,
                            Err(err) => {
                                self.base.record_error(&err);
                                return Err(err);
                            }
                        };

                    if target_offset > actual_offset {
                        match pad_fd_to(fd, can_lseek, fd_offset, target_offset, actual_offset) {
                            Ok(new_off) => actual_offset = new_off,
                            Err(err) => {
                                self.base.record_error(&err);
                                return Err(err);
                            }
                        }
                    }

                    if write_len > 0 {
                        match write_all_fd(fd, &data[..write_len]) {
                            Ok(written) => {
                                let written_i64 = i64::try_from(written).map_err(|_| {
                                    let err = ArchiveError::fatal(
                                        ARCHIVE_ERRNO_MISC,
                                        "Write offset overflow",
                                    );
                                    self.base.record_error(&err);
                                    err
                                })?;
                                actual_offset =
                                    actual_offset.checked_add(written_i64).ok_or_else(|| {
                                        let err = ArchiveError::fatal(
                                            ARCHIVE_ERRNO_MISC,
                                            "Write offset overflow",
                                        );
                                        self.base.record_error(&err);
                                        err
                                    })?;
                            }
                            Err(err) => {
                                self.base.record_error(&err);
                                return Err(err);
                            }
                        }
                    }

                    if overran {
                        let decl = declared_size.unwrap_or(0);
                        let err = ArchiveError::failed(
                            ARCHIVE_ERRNO_MISC,
                            format!(
                                "Actual entry size exceeds the declared size ({decl}); truncated output at the declared size"
                            ),
                        );
                        self.base.record_error(&err);
                        return Err(err);
                    }
                }
                DataBlock::Eof { offset: eof_offset } => {
                    if eof_offset > actual_offset {
                        let trailing_overran =
                            declared_size.is_some_and(|d| d >= 0 && eof_offset > d);
                        let target_offset = if trailing_overran {
                            declared_size.unwrap_or(eof_offset)
                        } else {
                            eof_offset
                        };
                        if target_offset > actual_offset {
                            match pad_fd_to(fd, can_lseek, fd_offset, target_offset, actual_offset)
                            {
                                Ok(new_off) => actual_offset = new_off,
                                Err(err) => {
                                    self.base.record_error(&err);
                                    return Err(err);
                                }
                            }
                        }
                        if trailing_overran {
                            let decl = declared_size.unwrap_or(0);
                            let err = ArchiveError::failed(
                                ARCHIVE_ERRNO_MISC,
                                format!(
                                    "Actual entry size exceeds the declared size ({decl}); truncated output at the declared size"
                                ),
                            );
                            self.base.record_error(&err);
                            return Err(err);
                        }
                    }
                    break;
                }
            }
        }

        if can_lseek {
            let final_off = match seek(fd, SeekFrom::Current(0)) {
                Ok(off) => off,
                Err(err) => {
                    let aerr = ArchiveError::fatal(err.raw_os_error(), "Seek error");
                    self.base.record_error(&aerr);
                    return Err(aerr);
                }
            };
            if final_off.checked_sub(fd_offset) != u64::try_from(actual_offset).ok() {
                let err = ArchiveError::fatal(ARCHIVE_ERRNO_MISC, "Seek error");
                self.base.record_error(&err);
                return Err(err);
            }
        }

        Ok(())
    }

    /// Copy the current entry's payload into any [`std::io::Write`] sink,
    /// zero-filling sparse holes and enforcing `entry_bytes_declared`.
    pub fn read_data_into_writer<W: Write>(&mut self, writer: &mut W) -> ArchiveResult<u64> {
        self.base.check_magic(
            ArchiveMagic::Read,
            ArchiveState::DATA,
            "archive_read_data_into_writer",
        )?;

        let declared_size = self.entry_bytes_declared;
        let mut actual_offset: i64 = 0;

        loop {
            match self.read_data_block_raw()? {
                DataBlock::Data {
                    data,
                    offset,
                    status,
                } => {
                    if status != ArchiveStatus::Ok {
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

                    let (target_offset, write_len, overran) =
                        match clamp_block_to_declared_size(offset, data.len(), declared_size) {
                            Ok(v) => v,
                            Err(err) => {
                                self.base.record_error(&err);
                                return Err(err);
                            }
                        };

                    if target_offset > actual_offset {
                        match pad_writer_to(writer, target_offset, actual_offset) {
                            Ok(new_off) => actual_offset = new_off,
                            Err(err) => {
                                self.base.record_error(&err);
                                return Err(err);
                            }
                        }
                    }

                    if write_len > 0 {
                        if let Err(err) = writer.write_all(&data[..write_len]) {
                            let aerr = ArchiveError::from_io(ArchiveStatus::Fatal, &err);
                            self.base.record_error(&aerr);
                            return Err(aerr);
                        }
                        let written_i64 = i64::try_from(write_len).map_err(|_| {
                            let err =
                                ArchiveError::fatal(ARCHIVE_ERRNO_MISC, "Write offset overflow");
                            self.base.record_error(&err);
                            err
                        })?;
                        actual_offset =
                            actual_offset.checked_add(written_i64).ok_or_else(|| {
                                let err = ArchiveError::fatal(
                                    ARCHIVE_ERRNO_MISC,
                                    "Write offset overflow",
                                );
                                self.base.record_error(&err);
                                err
                            })?;
                    }

                    if overran {
                        let decl = declared_size.unwrap_or(0);
                        let err = ArchiveError::failed(
                            ARCHIVE_ERRNO_MISC,
                            format!(
                                "Actual entry size exceeds the declared size ({decl}); truncated output at the declared size"
                            ),
                        );
                        self.base.record_error(&err);
                        return Err(err);
                    }
                }
                DataBlock::Eof { offset: eof_offset } => {
                    if eof_offset > actual_offset {
                        let trailing_overran =
                            declared_size.is_some_and(|d| d >= 0 && eof_offset > d);
                        let target_offset = if trailing_overran {
                            declared_size.unwrap_or(eof_offset)
                        } else {
                            eof_offset
                        };
                        if target_offset > actual_offset {
                            match pad_writer_to(writer, target_offset, actual_offset) {
                                Ok(new_off) => actual_offset = new_off,
                                Err(err) => {
                                    self.base.record_error(&err);
                                    return Err(err);
                                }
                            }
                        }
                        if trailing_overran {
                            let decl = declared_size.unwrap_or(0);
                            let err = ArchiveError::failed(
                                ARCHIVE_ERRNO_MISC,
                                format!(
                                    "Actual entry size exceeds the declared size ({decl}); truncated output at the declared size"
                                ),
                            );
                            self.base.record_error(&err);
                            return Err(err);
                        }
                    }
                    break;
                }
            }
        }

        Ok(u64::try_from(actual_offset).unwrap_or(0))
    }

    // -----------------------------------------------------------------------
    // extract / extract2 (`archive_read_extract.c`, `archive_read_extract2.c`)
    // -----------------------------------------------------------------------

    /// Record `(dev, ino)` of a file that extraction must refuse to overwrite
    /// (typically the archive file itself; `archive_read_extract_set_skip_file`).
    pub fn extract_set_skip_file(&mut self, dev: u64, ino: i64) {
        if self
            .base
            .check_magic(
                ArchiveMagic::Read,
                ArchiveState::ANY,
                "archive_read_extract_set_skip_file",
            )
            .is_ok()
        {
            self.skip_file = Some((dev, ino));
        }
    }

    /// Return the configured do-not-overwrite `(dev, ino)`, if set.
    #[inline]
    pub const fn extract_skip_file(&self) -> Option<(u64, i64)> {
        self.skip_file
    }

    /// Register a progress callback invoked after each extracted data block
    /// (`archive_read_extract_set_progress_callback`).
    pub fn extract_set_progress_callback<F>(&mut self, callback: F)
    where
        F: FnMut() + Send + 'a,
    {
        self.extract_progress = Some(Box::new(callback));
    }

    /// Borrow the lazily-initialized internal [`ArchiveWriteDisk`] used by
    /// [`Self::extract`], if it has been created.
    #[inline]
    pub fn extract_disk_mut(&mut self) -> Option<&mut ArchiveWriteDisk> {
        self.extract_disk.as_mut()
    }

    /// Anchor the internal [`ArchiveWriteDisk`] used by [`Self::extract`] to
    /// `dir` without changing the process working directory.
    pub fn extract_set_root_dir(&mut self, dir: impl AsRef<Path>) -> ArchiveResult<()> {
        if let Some(ad) = self.extract_disk.as_mut() {
            if let Err(err) = ad.set_root_dir(dir) {
                self.base.record_error(&err);
                return Err(err);
            }
            return Ok(());
        }
        let mut ad = match ArchiveWriteDisk::in_dir(dir) {
            Ok(ad) => ad,
            Err(err) => {
                self.base.record_error(&err);
                return Err(err);
            }
        };
        if let Err(err) = ad.set_standard_lookup() {
            self.base.record_error(&err);
            return Err(err);
        }
        self.extract_disk = Some(ad);
        Ok(())
    }

    /// Convenience extraction using an internal lazily-created
    /// [`ArchiveWriteDisk`] configured with standard uid/gid lookup and `flags`
    /// (`archive_read_extract`).
    ///
    /// Deferred directory permission/mtime fixups on the internal extractor are
    /// flushed automatically when [`Self::close`] is called or the reader is
    /// dropped.
    pub fn extract(
        &mut self,
        entry: &ArchiveEntry,
        flags: ExtractFlags,
    ) -> ArchiveResult<ArchiveStatus> {
        let mut ad = match self.extract_disk.take() {
            Some(ad) => ad,
            None => {
                let mut new_ad = ArchiveWriteDisk::new();
                if let Err(err) = new_ad.set_standard_lookup() {
                    self.base.record_error(&err);
                    return Err(err);
                }
                new_ad
            }
        };

        let opt_res = ad.set_options(flags);
        if let Err(err) = opt_res {
            self.extract_disk = Some(ad);
            self.base.record_error(&err);
            return Err(err);
        }

        let res = self.extract2(entry, &mut ad);
        self.extract_disk = Some(ad);
        res
    }

    /// Extract `entry` and its payload using caller-provided
    /// [`ArchiveWriteDisk`] `ad` (`archive_read_extract2`).
    ///
    /// Matches `archive_read_extract2.c` error-clamping semantics:
    /// - Disk write errors from `ad` (`write_header`, `write_data_block`,
    ///   `finish_entry`) are clamped to [`ArchiveStatus::Warn`] and copied onto
    ///   the reader's error state so callers can log them and continue reading
    ///   subsequent entries.
    /// - Stream read errors from the archive itself are propagated unmodified.
    pub fn extract2(
        &mut self,
        entry: &ArchiveEntry,
        ad: &mut ArchiveWriteDisk,
    ) -> ArchiveResult<ArchiveStatus> {
        if let Some((dev, ino)) = self.skip_file {
            let _ = ad.set_skip_file(dev, ino);
        }

        let mut reader_err: Option<ArchiveError> = None;
        let mut status = ArchiveStatus::Ok;

        match ad.write_header(entry) {
            Ok(()) => {
                if ad.needs_data() && (!entry.size_is_set() || entry.size() > 0) {
                    match self.copy_data_to_disk(ad, !entry.size_is_set()) {
                        Ok(st) => {
                            status = st;
                        }
                        Err(err) => {
                            reader_err = Some(err);
                        }
                    }
                }
            }
            Err(err) => {
                status = ArchiveStatus::Warn;
                self.base.set_error(err.errno(), err.message());
            }
        }

        let finish_status = match ad.finish_entry() {
            Ok(()) => ArchiveStatus::Ok,
            Err(err) => {
                if reader_err.is_none() && status == ArchiveStatus::Ok {
                    self.base.set_error(err.errno(), err.message());
                }
                ArchiveStatus::Warn
            }
        };

        if let Some(err) = reader_err {
            return Err(err);
        }

        Ok(err_combine(status, finish_status))
    }

    fn copy_data_to_disk(
        &mut self,
        ad: &mut ArchiveWriteDisk,
        preserve_eof_hole: bool,
    ) -> ArchiveResult<ArchiveStatus> {
        let mut last_written_end: i64 = 0;
        let mut last_written_byte_zero = false;
        let mut max_hole_end: i64 = 0;

        loop {
            let block = self.read_data_block_raw()?;
            match block {
                DataBlock::Eof { offset } => {
                    if preserve_eof_hole {
                        let target_end = offset.max(max_hole_end);
                        let extend_to = if target_end > last_written_end {
                            Some(target_end)
                        } else if last_written_end > 0
                            && last_written_byte_zero
                            && ad.options().contains(ExtractFlags::SPARSE)
                        {
                            Some(last_written_end)
                        } else {
                            None
                        };

                        if let Some(end) = extend_to {
                            // `ArchiveWriteDisk::write_data_inner` ignores empty slices and
                            // skips trailing zero runs when `ExtractFlags::SPARSE` is set,
                            // while `finalize_file_size` is a no-op for entries without a
                            // declared size. Seeking to `end - 1` and writing a single NUL
                            // byte with `SPARSE` temporarily disabled preserves the sparse
                            // hole and extends the file to `end`.
                            let saved_opts = ad.options();
                            let had_sparse = saved_opts.contains(ExtractFlags::SPARSE);
                            if had_sparse {
                                let _ = ad.set_options(saved_opts - ExtractFlags::SPARSE);
                            }
                            let res = ad.write_data_block(&[0u8], end - 1);
                            if had_sparse {
                                let _ = ad.set_options(saved_opts);
                            }
                            if let Err(err) = res {
                                self.base.set_error(err.errno(), err.message());
                                return Ok(ArchiveStatus::Warn);
                            }
                        }
                    }
                    return Ok(ArchiveStatus::Ok);
                }
                DataBlock::Data {
                    data,
                    offset,
                    status,
                } => {
                    if status != ArchiveStatus::Ok {
                        return Ok(status);
                    }
                    if let Err(err) = ad.write_data_block(data, offset) {
                        self.base.set_error(err.errno(), err.message());
                        return Ok(ArchiveStatus::Warn);
                    }
                    if !data.is_empty() {
                        let end =
                            offset.saturating_add(i64::try_from(data.len()).unwrap_or(i64::MAX));
                        if end > last_written_end {
                            last_written_end = end;
                            last_written_byte_zero = data.last() == Some(&0);
                        } else if end == last_written_end && data.last() != Some(&0) {
                            last_written_byte_zero = false;
                        }
                    } else if offset > max_hole_end {
                        max_hole_end = offset;
                    }
                    if let Some(cb) = self.extract_progress.as_mut() {
                        cb();
                    }
                }
            }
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
    use std::fs::{File, OpenOptions as FsOpenOptions};
    use std::os::fd::AsFd;
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;
    use std::rc::Rc;

    use crate::core::codes::FormatCode;
    use crate::entry::entry::{AE_IFDIR, AE_IFREG};

    use crate::engine::read::{ReadContext, ReadDataStatus, ReadFormat};

    #[derive(Clone)]
    struct TestEntry {
        path: String,
        filetype: u32,
        perm: u32,
        declared_size: Option<i64>,
        blocks: Vec<(i64, Vec<u8>)>,
        eof_offset: i64,
        fail_read_data: bool,
    }

    struct ScriptedFormat {
        entries: Vec<TestEntry>,
        cur_entry: usize,
        cur_block: usize,
    }

    impl ScriptedFormat {
        fn new(entries: Vec<TestEntry>) -> Self {
            Self {
                entries,
                cur_entry: 0,
                cur_block: 0,
            }
        }
    }

    impl ReadFormat for ScriptedFormat {
        fn name(&self) -> &str {
            "scripted"
        }

        fn bid(&mut self, _ctx: &mut ReadContext<'_>, _best_bid: i32) -> ArchiveResult<i32> {
            Ok(50)
        }

        fn read_header(
            &mut self,
            ctx: &mut ReadContext<'_>,
            entry: &mut ArchiveEntry,
        ) -> ArchiveResult<ArchiveStatus> {
            if self.cur_entry >= self.entries.len() {
                return Ok(ArchiveStatus::Eof);
            }
            ctx.set_format(FormatCode::TAR_PAX_INTERCHANGE, "scripted");
            let spec = &self.entries[self.cur_entry];
            self.cur_entry += 1;
            self.cur_block = 0;

            entry.set_pathname(&spec.path);
            entry.set_filetype(spec.filetype);
            entry.set_perm(spec.perm);
            if let Some(sz) = spec.declared_size {
                entry.set_size(sz);
            }
            Ok(ArchiveStatus::Ok)
        }

        fn read_data(
            &mut self,
            _ctx: &mut ReadContext<'_>,
            buf: &mut Vec<u8>,
        ) -> ArchiveResult<ReadDataStatus> {
            let spec = &self.entries[self.cur_entry - 1];
            if spec.fail_read_data {
                return Err(ArchiveError::fatal(
                    ARCHIVE_ERRNO_MISC,
                    "simulated stream read error",
                ));
            }
            if self.cur_block >= spec.blocks.len() {
                return Ok(ReadDataStatus::Eof {
                    offset: spec.eof_offset,
                });
            }
            let (off, ref data) = spec.blocks[self.cur_block];
            self.cur_block += 1;
            buf.clear();
            buf.extend_from_slice(data);
            Ok(ReadDataStatus::Data {
                offset: off,
                len: data.len(),
            })
        }

        fn read_data_skip(&mut self, _ctx: &mut ReadContext<'_>) -> ArchiveResult<ArchiveStatus> {
            let spec = &self.entries[self.cur_entry - 1];
            self.cur_block = spec.blocks.len();
            Ok(ArchiveStatus::Ok)
        }
    }

    fn temp_extract_dir(tag: &str) -> PathBuf {
        let mut dir = std::env::temp_dir();
        let pid = std::process::id();
        static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let seq = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        dir.push(format!("libarchive_engine_extract_{tag}_{pid}_{seq}"));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn read_data_into_fd_handles_sparse_holes_append_and_declared_size_overrun() {
        let dir = temp_extract_dir("into_fd");

        // 1. Seekable regular file with leading + interior sparse holes.
        let sparse_entry = TestEntry {
            path: "sparse.bin".to_owned(),
            filetype: AE_IFREG,
            perm: 0o644,
            declared_size: Some(20),
            blocks: vec![(4, b"AB".to_vec()), (12, b"XYZ".to_vec())],
            eof_offset: 15,
            fail_read_data: false,
        };
        let mut reader = ArchiveReader::new();
        reader
            .register_format(Box::new(ScriptedFormat::new(vec![sparse_entry.clone()])))
            .unwrap();
        reader.open_memory(b"x").unwrap();
        let _ = reader.next_header().unwrap().unwrap();

        let out_path = dir.join("sparse_out.bin");
        let out_file = FsOpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .read(true)
            .open(&out_path)
            .unwrap();
        reader.read_data_into_fd(out_file.as_fd()).unwrap();
        drop(out_file);

        let contents = std::fs::read(&out_path).unwrap();
        let mut expected = vec![0u8; 4];
        expected.extend_from_slice(b"AB");
        expected.extend_from_slice(&[0u8; 6]);
        expected.extend_from_slice(b"XYZ");
        assert_eq!(contents, expected);

        // 2. O_APPEND file disables lseek and writes zero bytes explicitly.
        let append_path = dir.join("append_out.bin");
        let append_file = FsOpenOptions::new()
            .create(true)
            .append(true)
            .open(&append_path)
            .unwrap();
        let mut reader_app = ArchiveReader::new();
        reader_app
            .register_format(Box::new(ScriptedFormat::new(vec![sparse_entry])))
            .unwrap();
        reader_app.open_memory(b"x").unwrap();
        let _ = reader_app.next_header().unwrap().unwrap();
        reader_app.read_data_into_fd(append_file.as_fd()).unwrap();
        drop(append_file);
        assert_eq!(std::fs::read(&append_path).unwrap(), expected);

        // 3. Declared size overrun truncates output and returns Failed.
        let overrun_entry = TestEntry {
            path: "overrun.bin".to_owned(),
            filetype: AE_IFREG,
            perm: 0o644,
            declared_size: Some(5),
            blocks: vec![(0, b"0123456789".to_vec())],
            eof_offset: 10,
            fail_read_data: false,
        };
        let overrun_path = dir.join("overrun_out.bin");
        let overrun_file = File::create(&overrun_path).unwrap();
        let mut reader_over = ArchiveReader::new();
        reader_over
            .register_format(Box::new(ScriptedFormat::new(vec![overrun_entry])))
            .unwrap();
        reader_over.open_memory(b"x").unwrap();
        let _ = reader_over.next_header().unwrap().unwrap();
        let err = reader_over
            .read_data_into_fd(overrun_file.as_fd())
            .unwrap_err();
        drop(overrun_file);
        assert_eq!(err.status(), ArchiveStatus::Failed);
        assert!(err.message().contains("exceeds the declared size"));
        assert_eq!(std::fs::read(&overrun_path).unwrap(), b"01234");

        // 4. Trailing sparse hole overrun also returns Failed after capping.
        let trailing_overrun = TestEntry {
            path: "trail.bin".to_owned(),
            filetype: AE_IFREG,
            perm: 0o644,
            declared_size: Some(8),
            blocks: vec![(0, b"HI".to_vec())],
            eof_offset: 100,
            fail_read_data: false,
        };
        let mut sink_vec = Vec::new();
        let mut reader_trail = ArchiveReader::new();
        reader_trail
            .register_format(Box::new(ScriptedFormat::new(vec![trailing_overrun])))
            .unwrap();
        reader_trail.open_memory(b"x").unwrap();
        let _ = reader_trail.next_header().unwrap().unwrap();
        let err2 = reader_trail
            .read_data_into_writer(&mut sink_vec)
            .unwrap_err();
        assert_eq!(err2.status(), ArchiveStatus::Failed);
        assert_eq!(sink_vec, b"HI\0\0\0\0\0\0");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn extract2_writes_files_runs_progress_and_clamps_disk_errors_to_warn() {
        let dir = temp_extract_dir("extract2");

        let entries = vec![
            // Read-only directory containing a child file tests deferred permission fixup.
            TestEntry {
                path: "ro_dir".to_owned(),
                filetype: AE_IFDIR,
                perm: 0o555,
                declared_size: Some(0),
                blocks: vec![],
                eof_offset: 0,
                fail_read_data: false,
            },
            TestEntry {
                path: "ro_dir/child.txt".to_owned(),
                filetype: AE_IFREG,
                perm: 0o644,
                declared_size: Some(11),
                blocks: vec![(0, b"hello ".to_vec()), (6, b"world".to_vec())],
                eof_offset: 11,
                fail_read_data: false,
            },
            // Unsafe traversal path should fail in ArchiveWriteDisk, be clamped to
            // Warn by extract2, and allow the reader to continue to the next entry!
            TestEntry {
                path: "../escape.txt".to_owned(),
                filetype: AE_IFREG,
                perm: 0o644,
                declared_size: Some(4),
                blocks: vec![(0, b"evil".to_vec())],
                eof_offset: 4,
                fail_read_data: false,
            },
            TestEntry {
                path: "after_warn.txt".to_owned(),
                filetype: AE_IFREG,
                perm: 0o644,
                declared_size: Some(2),
                blocks: vec![(0, b"ok".to_vec())],
                eof_offset: 2,
                fail_read_data: false,
            },
        ];

        let progress_hits = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let progress_hits_c = std::sync::Arc::clone(&progress_hits);

        let mut reader = ArchiveReader::new();
        reader
            .register_format(Box::new(ScriptedFormat::new(entries)))
            .unwrap();
        reader.extract_set_progress_callback(move || {
            progress_hits_c.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        });
        reader.open_memory(b"x").unwrap();

        let mut disk = ArchiveWriteDisk::in_dir(&dir).unwrap();
        disk.set_options(ExtractFlags::PERM | ExtractFlags::SECURE_NODOTDOT)
            .unwrap();

        // Entry 1: ro_dir
        let (e1, _) = reader.next_header().unwrap().unwrap();
        assert_eq!(reader.extract2(&e1, &mut disk).unwrap(), ArchiveStatus::Ok);

        // Entry 2: ro_dir/child.txt (2 blocks -> 2 progress ticks)
        let (e2, _) = reader.next_header().unwrap().unwrap();
        assert_eq!(reader.extract2(&e2, &mut disk).unwrap(), ArchiveStatus::Ok);
        assert_eq!(progress_hits.load(std::sync::atomic::Ordering::Relaxed), 2);

        // Entry 3: ../escape.txt -> clamped to Warn, reader remains healthy!
        let (e3, _) = reader.next_header().unwrap().unwrap();
        let st3 = reader.extract2(&e3, &mut disk).unwrap();
        assert_eq!(st3, ArchiveStatus::Warn);
        assert!(reader.error_string().unwrap().contains(".."));

        // Entry 4: after_warn.txt -> extracted cleanly (implicit skip of e3's body worked!)
        let (e4, _) = reader.next_header().unwrap().unwrap();
        assert_eq!(reader.extract2(&e4, &mut disk).unwrap(), ArchiveStatus::Ok);
        assert_eq!(progress_hits.load(std::sync::atomic::Ordering::Relaxed), 3);

        disk.close().unwrap();

        assert_eq!(
            std::fs::read(dir.join("ro_dir/child.txt")).unwrap(),
            b"hello world"
        );
        assert_eq!(std::fs::read(dir.join("after_warn.txt")).unwrap(), b"ok");
        let ro_mode = std::fs::metadata(dir.join("ro_dir"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(ro_mode, 0o555);

        // Restore write permission before cleanup.
        let _ =
            std::fs::set_permissions(dir.join("ro_dir"), std::fs::Permissions::from_mode(0o755));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn extract2_propagates_fatal_reader_errors_unclamped() {
        let dir = temp_extract_dir("fatal_reader");
        let entries = vec![TestEntry {
            path: "boom.txt".to_owned(),
            filetype: AE_IFREG,
            perm: 0o644,
            declared_size: Some(10),
            blocks: vec![],
            eof_offset: 10,
            fail_read_data: true,
        }];

        let mut reader = ArchiveReader::new();
        reader
            .register_format(Box::new(ScriptedFormat::new(entries)))
            .unwrap();
        reader.open_memory(b"x").unwrap();

        let mut disk = ArchiveWriteDisk::in_dir(&dir).unwrap();
        let (entry, _) = reader.next_header().unwrap().unwrap();
        let err = reader.extract2(&entry, &mut disk).unwrap_err();
        assert!(err.is_fatal());
        assert_eq!(err.message(), "simulated stream read error");
        assert_eq!(reader.state(), ArchiveState::FATAL);

        let _ = disk.close();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn extract_convenience_initializes_internal_disk_and_closes_cleanly() {
        let dir = temp_extract_dir("extract_conv");
        let file_path = dir.join("convenience.txt");
        let entries = vec![TestEntry {
            path: "convenience.txt".to_owned(),
            filetype: AE_IFREG,
            perm: 0o644,
            declared_size: Some(10),
            blocks: vec![(0, b"convenient".to_vec())],
            eof_offset: 10,
            fail_read_data: false,
        }];

        let mut reader = ArchiveReader::new();
        reader
            .register_format(Box::new(ScriptedFormat::new(entries)))
            .unwrap();
        reader.open_memory(b"x").unwrap();
        assert!(reader.extract_disk_mut().is_none());
        reader.extract_set_root_dir(&dir).unwrap();
        assert!(reader.extract_disk_mut().is_some());

        let (entry, _) = reader.next_header().unwrap().unwrap();
        let st = reader.extract(&entry, ExtractFlags::PERM).unwrap();
        assert_eq!(st, ArchiveStatus::Ok, "err: {:?}", reader.error_string());
        reader.close().unwrap();

        assert_eq!(std::fs::read(&file_path).unwrap(), b"convenient");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn extract2_respects_needs_data_for_hardlinks_non_regular_and_skipped_entries() {
        let dir = temp_extract_dir("needs_data");
        std::fs::write(dir.join("existing.txt"), b"keep-me").unwrap();

        struct CountingFormat {
            step: usize,
            read_data_calls: std::sync::Arc<std::sync::atomic::AtomicUsize>,
        }

        impl ReadFormat for CountingFormat {
            fn name(&self) -> &str {
                "counting"
            }

            fn bid(&mut self, _: &mut ReadContext<'_>, _: i32) -> ArchiveResult<i32> {
                Ok(50)
            }

            fn read_header(
                &mut self,
                ctx: &mut ReadContext<'_>,
                entry: &mut ArchiveEntry,
            ) -> ArchiveResult<ArchiveStatus> {
                ctx.set_format(FormatCode::TAR_PAX_INTERCHANGE, "counting");
                self.step += 1;
                match self.step {
                    // 1. Existing file skipped by NO_OVERWRITE: must not stream data.
                    1 => {
                        entry.set_pathname("existing.txt");
                        entry.set_filetype(AE_IFREG);
                        entry.set_perm(0o644);
                        entry.set_size(12);
                        Ok(ArchiveStatus::Ok)
                    }
                    // 2. Non-regular entry (directory) with unset size: must not stream data.
                    2 => {
                        entry.set_pathname("unset_size_dir");
                        entry.set_filetype(AE_IFDIR);
                        entry.set_perm(0o755);
                        Ok(ArchiveStatus::Ok)
                    }
                    // 3. Hardlink to existing.txt with unset size: must not warn "Attempt to write to an empty file".
                    3 => {
                        entry.set_pathname("hardlink.txt");
                        entry.set_filetype(AE_IFREG);
                        entry.set_perm(0o644);
                        entry.set_hardlink("existing.txt");
                        Ok(ArchiveStatus::Ok)
                    }
                    _ => Ok(ArchiveStatus::Eof),
                }
            }

            fn read_data(
                &mut self,
                _: &mut ReadContext<'_>,
                buf: &mut Vec<u8>,
            ) -> ArchiveResult<ReadDataStatus> {
                self.read_data_calls
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                buf.clear();
                buf.extend_from_slice(b"unexpected!!");
                Ok(ReadDataStatus::Data {
                    offset: 0,
                    len: buf.len(),
                })
            }

            fn read_data_skip(&mut self, _: &mut ReadContext<'_>) -> ArchiveResult<ArchiveStatus> {
                Ok(ArchiveStatus::Ok)
            }
        }

        let read_data_calls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let progress_calls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let progress_calls_c = std::sync::Arc::clone(&progress_calls);

        let mut reader = ArchiveReader::new();
        reader
            .register_format(Box::new(CountingFormat {
                step: 0,
                read_data_calls: std::sync::Arc::clone(&read_data_calls),
            }))
            .unwrap();
        reader.extract_set_progress_callback(move || {
            progress_calls_c.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        });
        reader.open_memory(b"x").unwrap();

        let mut disk = ArchiveWriteDisk::in_dir(&dir).unwrap();
        disk.set_options(ExtractFlags::NO_OVERWRITE).unwrap();

        for _ in 0..3 {
            let (entry, _) = reader.next_header().unwrap().unwrap();
            let status = reader.extract2(&entry, &mut disk).unwrap();
            assert_eq!(
                status,
                ArchiveStatus::Ok,
                "err: {:?}",
                reader.error_string()
            );
        }
        assert!(reader.next_header().unwrap().is_none());
        disk.close().unwrap();

        assert_eq!(
            read_data_calls.load(std::sync::atomic::Ordering::Relaxed),
            0
        );
        assert_eq!(progress_calls.load(std::sync::atomic::Ordering::Relaxed), 0);
        assert_eq!(std::fs::read(dir.join("existing.txt")).unwrap(), b"keep-me");
        assert_eq!(std::fs::read(dir.join("hardlink.txt")).unwrap(), b"keep-me");
        assert!(dir.join("unset_size_dir").is_dir());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn extract2_preserves_trailing_sparse_holes_without_declared_size() {
        let dir = temp_extract_dir("trailing_sparse");

        let entries = vec![
            // Unset declared size with trailing hole after payload.
            TestEntry {
                path: "trail_plain.bin".to_owned(),
                filetype: AE_IFREG,
                perm: 0o644,
                declared_size: None,
                blocks: vec![(0, b"AB".to_vec())],
                eof_offset: 32,
                fail_read_data: false,
            },
            // Unset declared size with trailing hole and SPARSE extraction flag.
            TestEntry {
                path: "trail_sparse_flag.bin".to_owned(),
                filetype: AE_IFREG,
                perm: 0o644,
                declared_size: None,
                blocks: vec![(4, b"CD".to_vec())],
                eof_offset: 64,
                fail_read_data: false,
            },
            // Unset declared size consisting purely of a sparse hole.
            TestEntry {
                path: "all_hole.bin".to_owned(),
                filetype: AE_IFREG,
                perm: 0o644,
                declared_size: None,
                blocks: vec![],
                eof_offset: 16,
                fail_read_data: false,
            },
        ];

        let mut reader = ArchiveReader::new();
        reader
            .register_format(Box::new(ScriptedFormat::new(entries)))
            .unwrap();
        reader.open_memory(b"x").unwrap();

        let mut disk = ArchiveWriteDisk::in_dir(&dir).unwrap();

        // Entry 1 without ExtractFlags::SPARSE
        let (e1, _) = reader.next_header().unwrap().unwrap();
        assert_eq!(reader.extract2(&e1, &mut disk).unwrap(), ArchiveStatus::Ok);

        // Entries 2 & 3 with ExtractFlags::SPARSE enabled
        disk.set_options(ExtractFlags::SPARSE).unwrap();
        let (e2, _) = reader.next_header().unwrap().unwrap();
        assert_eq!(reader.extract2(&e2, &mut disk).unwrap(), ArchiveStatus::Ok);
        assert!(disk.options().contains(ExtractFlags::SPARSE));

        let (e3, _) = reader.next_header().unwrap().unwrap();
        assert_eq!(reader.extract2(&e3, &mut disk).unwrap(), ArchiveStatus::Ok);
        assert!(disk.options().contains(ExtractFlags::SPARSE));

        disk.close().unwrap();

        let mut exp1 = b"AB".to_vec();
        exp1.resize(32, 0);
        assert_eq!(std::fs::read(dir.join("trail_plain.bin")).unwrap(), exp1);

        let mut exp2 = vec![0u8; 4];
        exp2.extend_from_slice(b"CD");
        exp2.resize(64, 0);
        assert_eq!(
            std::fs::read(dir.join("trail_sparse_flag.bin")).unwrap(),
            exp2
        );

        assert_eq!(
            std::fs::read(dir.join("all_hole.bin")).unwrap(),
            vec![0u8; 16]
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn read_data_into_fd_and_writer_reject_negative_offsets_without_overflow() {
        let dir = temp_extract_dir("neg_offset");

        let cases = [
            // Would overflow `decl - target_offset` in debug / wrap in release.
            (Some(i64::MAX), -10i64, b"boom".to_vec()),
            // Would inflate allowed length from 4 to 104 and bypass declared_size.
            (Some(4), -100i64, b"0123456789".to_vec()),
            // Unset declared size must still reject negative offsets.
            (None, -1i64, b"bad".to_vec()),
        ];

        for (idx, (declared_size, neg_offset, payload)) in cases.into_iter().enumerate() {
            let entry = TestEntry {
                path: format!("neg_{idx}.bin"),
                filetype: AE_IFREG,
                perm: 0o644,
                declared_size,
                blocks: vec![(neg_offset, payload)],
                eof_offset: 0,
                fail_read_data: false,
            };

            // 1. read_data_into_fd
            let out_path = dir.join(format!("neg_fd_{idx}.bin"));
            let out_file = File::create(&out_path).unwrap();
            let mut r_fd = ArchiveReader::new();
            r_fd.register_format(Box::new(ScriptedFormat::new(vec![entry.clone()])))
                .unwrap();
            r_fd.open_memory(b"x").unwrap();
            let _ = r_fd.next_header().unwrap().unwrap();
            let err_fd = r_fd.read_data_into_fd(out_file.as_fd()).unwrap_err();
            drop(out_file);
            assert_eq!(err_fd.status(), ArchiveStatus::Failed);
            assert!(err_fd.message().contains("Negative"));
            assert!(std::fs::read(&out_path).unwrap().is_empty());

            // 2. read_data_into_writer
            let mut r_wr = ArchiveReader::new();
            r_wr.register_format(Box::new(ScriptedFormat::new(vec![entry])))
                .unwrap();
            r_wr.open_memory(b"x").unwrap();
            let _ = r_wr.next_header().unwrap().unwrap();
            let mut sink = Vec::new();
            let err_wr = r_wr.read_data_into_writer(&mut sink).unwrap_err();
            assert_eq!(err_wr.status(), ArchiveStatus::Failed);
            assert!(err_wr.message().contains("Negative"));
            assert!(sink.is_empty());
        }

        let _ = std::fs::remove_dir_all(&dir);
    }
}
