//! Streaming Shar (`ARCHIVE_FORMAT_SHAR_BASE`) and Shardump
//! (`ARCHIVE_FORMAT_SHAR_DUMP`) write-only format implementations matching
//! `libarchive/archive_write_set_format_shar.c` (libarchive 3.8.12).
//!
//! - `SharWriteFormat` (`shar`): encodes regular file payloads via
//!   `sed 's/^X//' > <path> << 'SHAR_END'`.
//! - `SharDumpWriteFormat` (`shardump`): encodes binary-safe payloads via
//!   `uudecode -p > <path> << 'SHAR_END'` and emits `chmod`, `chown`, and
//!   `chflags` metadata restoration commands.
//!
//! Both formats suppress last-block padding (`bytes_in_last_block = 1`) on
//! close, avoid redundant `mkdir -p` invocations, and stream output in bounded
//! 64 KiB work buffers in 100% safe Rust (`#![forbid(unsafe_code)]`).

use std::borrow::Cow;
use std::fmt::Write as _;

use libarchive_core::codes::FormatCode;
use libarchive_core::error::{ArchiveError, ArchiveResult, ArchiveStatus, ARCHIVE_ERRNO_MISC};
use libarchive_engine::write::{ArchiveWriter, WriteContext, WriteFormat, WriteFormatFactory};
use libarchive_entry::entry::{ArchiveEntry, AE_IFBLK, AE_IFCHR, AE_IFDIR, AE_IFIFO, AE_IFREG};

/// Threshold at which `work` is flushed in sed mode (matches `ensured = 65533`
/// in `archive_write_set_format_shar.c`).
const SED_FLUSH_THRESHOLD: usize = 65_533;

/// Threshold at which `work` is flushed in uuencode / finish_entry paths.
const WORK_FLUSH_THRESHOLD: usize = 65_536;

/// Maximum raw input bytes encoded per uuencode output line.
const UUENCODE_LINE_BYTES: usize = 45;

/// Shell metacharacters quoted by `shar_quote`.
const SHELL_META: &[u8] = b"\n \t'`\";&<>()|*?{}[]\\$!#^~";

/// Quote all shell metacharacters in `input`, appending to `out`.
///
/// Mirrors `shar_quote()` in `archive_write_set_format_shar.c`:
/// - When `in_shell` is `true`, `\n` is emitted as `"\n"`; otherwise as `\n`.
/// - All other shell metacharacters are prefixed with `\`.
fn shar_quote(out: &mut Vec<u8>, input: &[u8], in_shell: bool) {
    for &b in input {
        if b == b'\n' {
            if in_shell {
                out.extend_from_slice(b"\"\n\"");
            } else {
                out.extend_from_slice(b"\\n");
            }
        } else if SHELL_META.contains(&b) {
            out.push(b'\\');
            out.push(b);
        } else {
            out.push(b);
        }
    }
}

/// Encode a single 6-bit value using POSIX uuencode mapping (`0` -> `` ` ``).
#[inline]
const fn uuenc(c: u8) -> u8 {
    if c != 0 {
        (c & 0o77) + b' '
    } else {
        b'`'
    }
}

/// Uuencode a 3-byte group into 4 ASCII characters.
#[inline]
fn uuencode_group(in3: [u8; 3], out: &mut Vec<u8>) {
    let t = (u32::from(in3[0]) << 16) | (u32::from(in3[1]) << 8) | u32::from(in3[2]);
    out.push(uuenc(((t >> 18) & 0x3f) as u8));
    out.push(uuenc(((t >> 12) & 0x3f) as u8));
    out.push(uuenc(((t >> 6) & 0x3f) as u8));
    out.push(uuenc((t & 0x3f) as u8));
}

/// Uuencode one line of `1..=45` bytes into `work`.
fn uuencode_line(work: &mut Vec<u8>, inbuf: &[u8]) {
    debug_assert!(inbuf.len() <= UUENCODE_LINE_BYTES);
    work.push(uuenc(inbuf.len() as u8));
    let (chunks, rem) = inbuf.as_chunks::<3>();
    for &chunk in chunks {
        uuencode_group(chunk, work);
    }
    match rem {
        [a] => uuencode_group([*a, 0, 0], work),
        [a, b] => uuencode_group([*a, *b, 0], work),
        _ => {}
    }
    work.push(b'\n');
}

/// Shared state for both `shar` and `shardump` writers.
#[derive(Debug)]
struct SharInner {
    dump: bool,
    end_of_line: bool,
    entry: Option<ArchiveEntry>,
    has_data: bool,
    last_dir: Option<Vec<u8>>,
    outbuff: [u8; UUENCODE_LINE_BYTES],
    outpos: usize,
    wrote_header: bool,
    work: Vec<u8>,
    quoted_name: Vec<u8>,
}

impl SharInner {
    const fn new(dump: bool) -> Self {
        Self {
            dump,
            end_of_line: false,
            entry: None,
            has_data: false,
            last_dir: None,
            outbuff: [0u8; UUENCODE_LINE_BYTES],
            outpos: 0,
            wrote_header: false,
            work: Vec::new(),
            quoted_name: Vec::new(),
        }
    }

    fn flush_work(&mut self, ctx: &mut WriteContext<'_>) -> ArchiveResult<()> {
        if !self.work.is_empty() {
            ctx.write_output(&self.work)?;
            self.work.clear();
        }
        Ok(())
    }

    fn write_header(
        &mut self,
        ctx: &mut WriteContext<'_>,
        entry: &ArchiveEntry,
    ) -> ArchiveResult<ArchiveStatus> {
        let Some(name) = entry.pathname_bytes().filter(|n| !n.is_empty()) else {
            return Err(ArchiveError::failed(
                ARCHIVE_ERRNO_MISC,
                "Can't record entry in shar file without pathname",
            ));
        };

        if !self.wrote_header {
            self.work
                .extend_from_slice(b"#!/bin/sh\n# This is a shell archive\n");
            self.wrote_header = true;
        }

        // Reset per-entry streaming state and save a clone for finish_entry.
        self.has_data = false;
        self.end_of_line = false;
        self.outpos = 0;
        self.entry = Some(entry.clone());

        let filetype = entry.filetype();
        match filetype {
            AE_IFREG => {}
            AE_IFDIR => {
                // Don't bother trying to recreate '.' or './'.
                if name == b"." || name == b"./" {
                    return Ok(ArchiveStatus::Ok);
                }
            }
            AE_IFIFO | AE_IFCHR | AE_IFBLK => {}
            _ => {
                if entry.hardlink_bytes().is_none() && entry.symlink_bytes().is_none() {
                    self.entry = None;
                    ctx.entry_filetype_unsupported(entry, "shar");
                    return Ok(ArchiveStatus::Warn);
                }
            }
        }

        self.quoted_name.clear();
        shar_quote(&mut self.quoted_name, name, true);

        // Stock preparation for all file types.
        self.work.extend_from_slice(b"echo x ");
        self.work.extend_from_slice(&self.quoted_name);
        self.work.push(b'\n');

        // Ensure parent directory exists for non-directory entries while
        // avoiding redundant `mkdir -p` commands.
        if filetype != AE_IFDIR {
            if let Some(slash_pos) = name.iter().rposition(|&b| b == b'/') {
                let parent = &name[..slash_pos];
                if parent != b"." {
                    let already_created = match self.last_dir.as_deref() {
                        Some(last) if last == parent => true,
                        Some(last)
                            if parent.len() < last.len()
                                && last.starts_with(parent)
                                && last[parent.len()] == b'/' =>
                        {
                            true
                        }
                        _ => false,
                    };
                    if !already_created {
                        self.work.extend_from_slice(b"mkdir -p ");
                        shar_quote(&mut self.work, parent, true);
                        self.work.extend_from_slice(b" > /dev/null 2>&1\n");
                        self.last_dir = Some(parent.to_vec());
                    }
                }
            }
        }

        // Handle file-type specific creation commands.
        if let Some(linkname) = entry.hardlink_bytes() {
            self.work.extend_from_slice(b"ln -f ");
            shar_quote(&mut self.work, linkname, true);
            self.work.push(b' ');
            self.work.extend_from_slice(&self.quoted_name);
            self.work.push(b'\n');
        } else if let Some(linkname) = entry.symlink_bytes() {
            self.work.extend_from_slice(b"ln -fs ");
            shar_quote(&mut self.work, linkname, true);
            self.work.push(b' ');
            self.work.extend_from_slice(&self.quoted_name);
            self.work.push(b'\n');
        } else {
            match filetype {
                AE_IFREG => {
                    if entry.size() == 0 {
                        // More portable than `touch`.
                        self.work.extend_from_slice(b"test -e ");
                        self.work.extend_from_slice(&self.quoted_name);
                        self.work.extend_from_slice(b" || :> ");
                        self.work.extend_from_slice(&self.quoted_name);
                        self.work.push(b'\n');
                    } else {
                        if self.dump {
                            let mode = entry.mode() & 0o777;
                            self.work.extend_from_slice(b"uudecode -p > ");
                            self.work.extend_from_slice(&self.quoted_name);
                            self.work.extend_from_slice(b" << 'SHAR_END'\n");
                            let mut prefix = String::with_capacity(16);
                            let _ = write!(prefix, "begin {mode:o} ");
                            self.work.extend_from_slice(prefix.as_bytes());
                            shar_quote(&mut self.work, name, false);
                            self.work.push(b'\n');
                        } else {
                            self.work.extend_from_slice(b"sed 's/^X//' > ");
                            self.work.extend_from_slice(&self.quoted_name);
                            self.work.extend_from_slice(b" << 'SHAR_END'\n");
                        }
                        self.has_data = true;
                        self.end_of_line = true;
                        self.outpos = 0;
                    }
                }
                AE_IFDIR => {
                    self.work.extend_from_slice(b"mkdir -p ");
                    self.work.extend_from_slice(&self.quoted_name);
                    self.work.extend_from_slice(b" > /dev/null 2>&1\n");
                    // Record created directory, trimming a single trailing '/'.
                    let trimmed = name.strip_suffix(b"/").unwrap_or(name);
                    self.last_dir = Some(trimmed.to_vec());
                }
                AE_IFIFO => {
                    self.work.extend_from_slice(b"mkfifo ");
                    self.work.extend_from_slice(&self.quoted_name);
                    self.work.push(b'\n');
                }
                AE_IFCHR => {
                    self.work.extend_from_slice(b"mknod ");
                    self.work.extend_from_slice(&self.quoted_name);
                    let mut dev = String::with_capacity(32);
                    let _ = writeln!(dev, " c {} {}", entry.rdevmajor(), entry.rdevminor());
                    self.work.extend_from_slice(dev.as_bytes());
                }
                AE_IFBLK => {
                    self.work.extend_from_slice(b"mknod ");
                    self.work.extend_from_slice(&self.quoted_name);
                    let mut dev = String::with_capacity(32);
                    let _ = writeln!(dev, " b {} {}", entry.rdevmajor(), entry.rdevminor());
                    self.work.extend_from_slice(dev.as_bytes());
                }
                _ => {
                    return Ok(ArchiveStatus::Warn);
                }
            }
        }

        Ok(ArchiveStatus::Ok)
    }

    fn write_data(&mut self, ctx: &mut WriteContext<'_>, data: &[u8]) -> ArchiveResult<usize> {
        if self.dump {
            self.write_data_uuencode(ctx, data)
        } else {
            self.write_data_sed(ctx, data)
        }
    }

    fn write_data_sed(&mut self, ctx: &mut WriteContext<'_>, data: &[u8]) -> ArchiveResult<usize> {
        if !self.has_data || data.is_empty() {
            return Ok(0);
        }

        if self.work.len() > SED_FLUSH_THRESHOLD {
            self.flush_work(ctx)?;
        }

        if self.end_of_line {
            self.work.push(b'X');
            self.end_of_line = false;
        }

        let len = data.len();
        for (idx, &b) in data.iter().enumerate() {
            self.work.push(b);
            if b == b'\n' {
                if idx + 1 == len {
                    self.end_of_line = true;
                } else {
                    self.work.push(b'X');
                }
            }
            if self.work.len() >= SED_FLUSH_THRESHOLD {
                self.flush_work(ctx)?;
            }
        }

        Ok(len)
    }

    fn write_data_uuencode(
        &mut self,
        ctx: &mut WriteContext<'_>,
        mut data: &[u8],
    ) -> ArchiveResult<usize> {
        if !self.has_data {
            return Ok(0);
        }

        let total_len = data.len();
        if total_len == 0 {
            return Ok(0);
        }

        if self.outpos != 0 {
            let need = UUENCODE_LINE_BYTES - self.outpos;
            let take = need.min(data.len());
            self.outbuff[self.outpos..self.outpos + take].copy_from_slice(&data[..take]);
            self.outpos += take;
            data = &data[take..];

            if self.outpos < UUENCODE_LINE_BYTES {
                return Ok(total_len);
            }

            let line = self.outbuff;
            self.outpos = 0;
            uuencode_line(&mut self.work, &line);
            if self.work.len() >= WORK_FLUSH_THRESHOLD {
                self.flush_work(ctx)?;
            }
        }

        while data.len() >= UUENCODE_LINE_BYTES {
            let (chunk, rest) = data.split_at(UUENCODE_LINE_BYTES);
            uuencode_line(&mut self.work, chunk);
            data = rest;

            if self.work.len() >= WORK_FLUSH_THRESHOLD {
                self.flush_work(ctx)?;
            }
        }

        if !data.is_empty() {
            self.outbuff[..data.len()].copy_from_slice(data);
            self.outpos = data.len();
        }

        Ok(total_len)
    }

    fn finish_entry(&mut self, ctx: &mut WriteContext<'_>) -> ArchiveResult<ArchiveStatus> {
        let Some(mut entry) = self.entry.take() else {
            return Ok(ArchiveStatus::Ok);
        };

        if self.dump {
            if self.has_data {
                if self.outpos > 0 {
                    let line = self.outbuff;
                    let len = self.outpos;
                    self.outpos = 0;
                    uuencode_line(&mut self.work, &line[..len]);
                }
                self.work.extend_from_slice(b"`\nend\nSHAR_END\n");
            }

            let pathname = entry.pathname_bytes().unwrap_or(b"");

            // Restore mode.
            let mode = entry.mode() & 0o7777;
            let mut cmd = String::with_capacity(16);
            let _ = write!(cmd, "chmod {mode:o} ");
            self.work.extend_from_slice(cmd.as_bytes());
            shar_quote(&mut self.work, pathname, true);
            self.work.push(b'\n');

            // Restore owner/group if present.
            let uname = entry.uname_bytes();
            let gname = entry.gname_bytes();
            if uname.is_some() || gname.is_some() {
                self.work.extend_from_slice(b"chown ");
                if let Some(u) = uname {
                    shar_quote(&mut self.work, u, true);
                }
                if let Some(g) = gname {
                    self.work.push(b':');
                    shar_quote(&mut self.work, g, true);
                }
                self.work.push(b' ');
                shar_quote(&mut self.work, pathname, true);
                self.work.push(b'\n');
            }

            // Restore BSD/Linux file flags if present.
            if let Some(flags) = entry.fflags_text().map(str::to_owned) {
                let pathname = entry.pathname_bytes().unwrap_or(b"");
                self.work.extend_from_slice(b"chflags ");
                shar_quote(&mut self.work, flags.as_bytes(), true);
                self.work.push(b' ');
                shar_quote(&mut self.work, pathname, true);
                self.work.push(b'\n');
            }
        } else if self.has_data {
            if !self.end_of_line {
                self.work.push(b'\n');
            }
            self.work.extend_from_slice(b"SHAR_END\n");
        }

        self.has_data = false;
        self.end_of_line = false;
        self.outpos = 0;

        if self.work.len() >= WORK_FLUSH_THRESHOLD {
            self.flush_work(ctx)?;
        }

        Ok(ArchiveStatus::Ok)
    }

    fn close(&mut self, ctx: &mut WriteContext<'_>) -> ArchiveResult<ArchiveStatus> {
        // Only write trailer if at least one entry was started.
        if !self.wrote_header {
            return Ok(ArchiveStatus::Ok);
        }

        self.work.extend_from_slice(b"exit\n");
        self.flush_work(ctx)?;

        // Shar output is never block-padded.
        ctx.set_bytes_in_last_block(1);
        Ok(ArchiveStatus::Ok)
    }

    fn cleanup(&mut self) {
        self.entry = None;
        self.last_dir = None;
        self.work.clear();
        self.quoted_name.clear();
    }
}

// ---------------------------------------------------------------------------
// SharWriteFormat (`ARCHIVE_FORMAT_SHAR_BASE`)
// ---------------------------------------------------------------------------

/// Streaming shell-archive (`shar`) writer using `sed` encoding.
#[derive(Debug)]
pub struct SharWriteFormat {
    inner: SharInner,
}

impl Default for SharWriteFormat {
    fn default() -> Self {
        Self::new()
    }
}

impl SharWriteFormat {
    /// Construct a new `shar` writer.
    #[inline]
    pub const fn new() -> Self {
        Self {
            inner: SharInner::new(false),
        }
    }
}

impl WriteFormat for SharWriteFormat {
    fn name(&self) -> &str {
        "shar"
    }

    fn format_code(&self) -> FormatCode {
        FormatCode::SHAR_BASE
    }

    fn format_display_name(&self) -> Cow<'static, str> {
        Cow::Borrowed("shar")
    }

    fn supports_options(&self) -> bool {
        false
    }

    fn write_header(
        &mut self,
        ctx: &mut WriteContext<'_>,
        entry: &ArchiveEntry,
    ) -> ArchiveResult<ArchiveStatus> {
        self.inner.write_header(ctx, entry)
    }

    fn write_data(&mut self, ctx: &mut WriteContext<'_>, data: &[u8]) -> ArchiveResult<usize> {
        self.inner.write_data(ctx, data)
    }

    fn finish_entry(&mut self, ctx: &mut WriteContext<'_>) -> ArchiveResult<ArchiveStatus> {
        self.inner.finish_entry(ctx)
    }

    fn close(&mut self, ctx: &mut WriteContext<'_>) -> ArchiveResult<ArchiveStatus> {
        self.inner.close(ctx)
    }

    fn cleanup(&mut self) -> ArchiveResult<()> {
        self.inner.cleanup();
        Ok(())
    }
}

/// Stateless [`WriteFormatFactory`] for [`SharWriteFormat`].
#[derive(Debug, Default, Clone, Copy)]
pub struct SharWriteFormatFactory;

impl WriteFormatFactory for SharWriteFormatFactory {
    fn name(&self) -> &'static str {
        "shar"
    }

    fn format_code(&self) -> FormatCode {
        FormatCode::SHAR_BASE
    }

    fn create(&self) -> Box<dyn WriteFormat> {
        Box::new(SharWriteFormat::new())
    }
}

/// Configure `writer` to emit the `shar` format
/// (`archive_write_set_format_shar`).
pub fn set_format_shar(writer: &mut ArchiveWriter<'_>) -> ArchiveResult<ArchiveStatus> {
    writer.set_format(Box::new(SharWriteFormat::new()))
}

// ---------------------------------------------------------------------------
// SharDumpWriteFormat (`ARCHIVE_FORMAT_SHAR_DUMP`)
// ---------------------------------------------------------------------------

/// Streaming shell-archive dump (`shardump`) writer using `uudecode` encoding
/// and `chmod`/`chown`/`chflags` metadata restoration.
#[derive(Debug)]
pub struct SharDumpWriteFormat {
    inner: SharInner,
}

impl Default for SharDumpWriteFormat {
    fn default() -> Self {
        Self::new()
    }
}

impl SharDumpWriteFormat {
    /// Construct a new `shardump` writer.
    #[inline]
    pub const fn new() -> Self {
        Self {
            inner: SharInner::new(true),
        }
    }
}

impl WriteFormat for SharDumpWriteFormat {
    fn name(&self) -> &str {
        "shardump"
    }

    fn format_code(&self) -> FormatCode {
        FormatCode::SHAR_DUMP
    }

    fn format_display_name(&self) -> Cow<'static, str> {
        Cow::Borrowed("shar dump")
    }

    fn supports_options(&self) -> bool {
        false
    }

    fn write_header(
        &mut self,
        ctx: &mut WriteContext<'_>,
        entry: &ArchiveEntry,
    ) -> ArchiveResult<ArchiveStatus> {
        self.inner.write_header(ctx, entry)
    }

    fn write_data(&mut self, ctx: &mut WriteContext<'_>, data: &[u8]) -> ArchiveResult<usize> {
        self.inner.write_data(ctx, data)
    }

    fn finish_entry(&mut self, ctx: &mut WriteContext<'_>) -> ArchiveResult<ArchiveStatus> {
        self.inner.finish_entry(ctx)
    }

    fn close(&mut self, ctx: &mut WriteContext<'_>) -> ArchiveResult<ArchiveStatus> {
        self.inner.close(ctx)
    }

    fn cleanup(&mut self) -> ArchiveResult<()> {
        self.inner.cleanup();
        Ok(())
    }
}

/// Stateless [`WriteFormatFactory`] for [`SharDumpWriteFormat`].
#[derive(Debug, Default, Clone, Copy)]
pub struct SharDumpWriteFormatFactory;

impl WriteFormatFactory for SharDumpWriteFormatFactory {
    fn name(&self) -> &'static str {
        "shardump"
    }

    fn format_code(&self) -> FormatCode {
        FormatCode::SHAR_DUMP
    }

    fn create(&self) -> Box<dyn WriteFormat> {
        Box::new(SharDumpWriteFormat::new())
    }
}

/// Configure `writer` to emit the `shardump` format
/// (`archive_write_set_format_shar_dump`).
pub fn set_format_shar_dump(writer: &mut ArchiveWriter<'_>) -> ArchiveResult<ArchiveStatus> {
    writer.set_format(Box::new(SharDumpWriteFormat::new()))
}

// ---------------------------------------------------------------------------
// Unit tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use libarchive_entry::entry::{AE_IFLNK, AE_IFSOCK};

    #[test]
    fn shar_empty_archive_emits_zero_bytes() {
        let mut out = Vec::new();
        {
            let mut writer = ArchiveWriter::new();
            set_format_shar(&mut writer).unwrap();
            assert_eq!(writer.format(), FormatCode::SHAR_BASE);
            assert_eq!(writer.format_name(), Some("shar"));
            writer.open_vec(&mut out).unwrap();
            writer.close().unwrap();
        }
        assert!(out.is_empty());
    }

    #[test]
    fn shar_writes_sed_files_dirs_links_devices_and_quotes_metachars() {
        let mut out = Vec::new();
        {
            let mut writer = ArchiveWriter::new();
            set_format_shar(&mut writer).unwrap();
            // Even with block padding enabled initially, shar disables padding on close.
            writer.set_bytes_per_block(10_240).unwrap();
            writer.set_bytes_in_last_block(0).unwrap();
            writer.open_vec(&mut out).unwrap();

            // Directory "." is silently skipped.
            let mut dot = ArchiveEntry::new();
            dot.set_pathname(".");
            dot.set_filetype(AE_IFDIR);
            dot.set_perm(0o755);
            writer.write_header(&dot).unwrap();

            // Regular file without trailing newline (sed adds newline before SHAR_END).
            let mut f1 = ArchiveEntry::new();
            f1.set_pathname("dir/sub/hello world.txt");
            f1.set_filetype(AE_IFREG);
            f1.set_perm(0o644);
            f1.set_size(11);
            writer.write_header(&f1).unwrap();
            writer.write_data_all(b"line1\nline2").unwrap();
            writer.finish_entry().unwrap();

            // Second file in parent "dir" should NOT emit redundant `mkdir -p dir`.
            let mut f2 = ArchiveEntry::new();
            f2.set_pathname("dir/empty.txt");
            f2.set_filetype(AE_IFREG);
            f2.set_size(0);
            writer.write_header(&f2).unwrap();

            // Hardlink.
            let mut hl = ArchiveEntry::new();
            hl.set_pathname("dir/hardlink");
            hl.set_filetype(AE_IFREG);
            hl.set_hardlink("dir/sub/hello world.txt");
            writer.write_header(&hl).unwrap();

            // Symlink.
            let mut sl = ArchiveEntry::new();
            sl.set_pathname("dir/symlink");
            sl.set_filetype(AE_IFLNK);
            sl.set_symlink("target$name");
            writer.write_header(&sl).unwrap();

            // FIFO, char device, block device.
            let mut fifo = ArchiveEntry::new();
            fifo.set_pathname("pipe");
            fifo.set_filetype(AE_IFIFO);
            writer.write_header(&fifo).unwrap();

            let mut chr = ArchiveEntry::new();
            chr.set_pathname("null");
            chr.set_filetype(AE_IFCHR);
            chr.set_rdevmajor(1);
            chr.set_rdevminor(3);
            writer.write_header(&chr).unwrap();

            let mut blk = ArchiveEntry::new();
            blk.set_pathname("sda");
            blk.set_filetype(AE_IFBLK);
            blk.set_rdevmajor(8);
            blk.set_rdevminor(0);
            writer.write_header(&blk).unwrap();

            // Socket returns ARCHIVE_WARN.
            let mut sock = ArchiveEntry::new();
            sock.set_pathname("sock");
            sock.set_filetype(AE_IFSOCK);
            let status = writer.write_header(&sock).unwrap();
            assert_eq!(status, ArchiveStatus::Warn);

            writer.close().unwrap();
        }

        let script = String::from_utf8(out).unwrap();
        assert!(script.starts_with("#!/bin/sh\n# This is a shell archive\n"));
        assert!(script.ends_with("exit\n"));
        assert!(script.contains("echo x dir/sub/hello\\ world.txt\n"));
        assert!(script.contains("mkdir -p dir/sub > /dev/null 2>&1\n"));
        assert!(!script.contains("mkdir -p dir > /dev/null 2>&1\n"));
        assert!(script.contains(
            "sed 's/^X//' > dir/sub/hello\\ world.txt << 'SHAR_END'\nXline1\nXline2\nSHAR_END\n"
        ));
        assert!(script.contains("test -e dir/empty.txt || :> dir/empty.txt\n"));
        assert!(script.contains("ln -f dir/sub/hello\\ world.txt dir/hardlink\n"));
        assert!(script.contains("ln -fs target\\$name dir/symlink\n"));
        assert!(script.contains("mkfifo pipe\n"));
        assert!(script.contains("mknod null c 1 3\n"));
        assert!(script.contains("mknod sda b 8 0\n"));
        assert!(!script.contains("echo x sock\n"));
    }

    #[test]
    fn shardump_writes_uuencoded_data_and_metadata_commands() {
        let mut out = Vec::new();
        {
            let mut writer = ArchiveWriter::new();
            set_format_shar_dump(&mut writer).unwrap();
            assert_eq!(writer.format(), FormatCode::SHAR_DUMP);
            assert_eq!(writer.format_name(), Some("shar dump"));
            writer.open_vec(&mut out).unwrap();

            // Write 45 bytes in two chunks + 3 bytes to exercise partial outbuff
            // boundary and exact 45-byte rollover.
            let payload: Vec<u8> = (0u8..48).collect();
            let mut entry = ArchiveEntry::new();
            entry.set_pathname("bin/data\nfile");
            entry.set_filetype(AE_IFREG);
            entry.set_perm(0o755);
            entry.set_size(payload.len() as i64);
            entry.set_uname("alice");
            entry.set_gname("staff");
            entry.copy_fflags_text("nodump");
            writer.write_header(&entry).unwrap();
            writer.write_data_all(&payload[..20]).unwrap();
            writer.write_data_all(&payload[20..45]).unwrap();
            writer.write_data_all(&payload[45..]).unwrap();
            writer.finish_entry().unwrap();
            writer.close().unwrap();
        }

        let script = String::from_utf8(out).unwrap();
        assert!(script.starts_with("#!/bin/sh\n# This is a shell archive\n"));
        assert!(script.contains("uudecode -p > bin/data\"\n\"file << 'SHAR_END'\n"));
        assert!(script.contains("begin 755 bin/data\\nfile\n"));
        assert!(script.contains("`\nend\nSHAR_END\n"));
        assert!(script.contains("chmod 755 bin/data\"\n\"file\n"));
        assert!(script.contains("chown alice:staff bin/data\"\n\"file\n"));
        assert!(script.contains("chflags nodump bin/data\"\n\"file\n"));
        assert!(script.ends_with("exit\n"));

        // Verify the uuencoded block decodes back to the exact 48 bytes.
        let begin_idx = script.find("begin 755 ").unwrap();
        let after_begin = &script[begin_idx..];
        let body_start = after_begin.find('\n').unwrap() + 1;
        let end_idx = after_begin.find("\nend\n").unwrap();
        let uu_lines = &after_begin[body_start..end_idx];

        let mut decoded = Vec::new();
        for line in uu_lines.lines() {
            let bytes = line.as_bytes();
            let count = ((bytes[0].wrapping_sub(b' ')) & 0o77) as usize;
            if count == 0 {
                break;
            }
            let mut pos = 1;
            let mut remaining = count;
            while remaining > 0 {
                let d0 = (bytes[pos].wrapping_sub(b' ')) & 0o77;
                let d1 = (bytes[pos + 1].wrapping_sub(b' ')) & 0o77;
                let d2 = (bytes[pos + 2].wrapping_sub(b' ')) & 0o77;
                let d3 = (bytes[pos + 3].wrapping_sub(b' ')) & 0o77;
                pos += 4;
                let b0 = (d0 << 2) | (d1 >> 4);
                let b1 = (d1 << 4) | (d2 >> 2);
                let b2 = (d2 << 6) | d3;
                decoded.push(b0);
                if remaining > 1 {
                    decoded.push(b1);
                }
                if remaining > 2 {
                    decoded.push(b2);
                }
                remaining = remaining.saturating_sub(3);
            }
        }
        let expected: Vec<u8> = (0u8..48).collect();
        assert_eq!(decoded, expected);
    }

    #[test]
    fn shar_rejects_missing_pathname() {
        let mut out = Vec::new();
        let mut writer = ArchiveWriter::new();
        set_format_shar(&mut writer).unwrap();
        writer.open_vec(&mut out).unwrap();

        let mut entry = ArchiveEntry::new();
        entry.set_filetype(AE_IFREG);
        let err = writer.write_header(&entry).unwrap_err();
        assert_eq!(err.status(), ArchiveStatus::Failed);
        assert!(err.message().contains("without pathname"));
    }

    #[test]
    fn shar_sed_handles_trailing_newline_and_multi_chunk_streaming() {
        let mut out = Vec::new();
        {
            let mut writer = ArchiveWriter::new();
            set_format_shar(&mut writer).unwrap();
            writer.open_vec(&mut out).unwrap();

            let mut entry = ArchiveEntry::new();
            entry.set_pathname("multi.txt");
            entry.set_filetype(AE_IFREG);
            entry.set_size(12);
            writer.write_header(&entry).unwrap();
            // Chunk ends with '\n', next chunk continues with new line ending in '\n'.
            writer.write_data_all(b"first\n").unwrap();
            writer.write_data_all(b"second\n").unwrap();
            writer.finish_entry().unwrap();
            writer.close().unwrap();
        }
        let script = String::from_utf8(out).unwrap();
        assert!(script
            .contains("sed 's/^X//' > multi.txt << 'SHAR_END'\nXfirst\nXsecond\nSHAR_END\nexit\n"));
    }

    #[test]
    fn shardump_handles_dir_trailing_slash_partial_chown_and_large_stream() {
        let big = vec![b'A'; 80_000];
        let mut out = Vec::new();
        {
            let mut writer = ArchiveWriter::new();
            set_format_shar_dump(&mut writer).unwrap();
            writer.open_vec(&mut out).unwrap();

            let mut dir = ArchiveEntry::new();
            dir.set_pathname("top/");
            dir.set_filetype(AE_IFDIR);
            dir.set_perm(0o750);
            dir.set_uname("root");
            writer.write_header(&dir).unwrap();
            writer.finish_entry().unwrap();

            // File directly under `top` should not re-emit `mkdir -p top`.
            let mut f = ArchiveEntry::new();
            f.set_pathname("top/big.bin");
            f.set_filetype(AE_IFREG);
            f.set_perm(0o600);
            f.set_size(big.len() as i64);
            f.set_gname("wheel");
            writer.write_header(&f).unwrap();
            writer.write_data_all(&big).unwrap();
            writer.finish_entry().unwrap();

            writer.close().unwrap();
        }
        let script = String::from_utf8(out).unwrap();
        assert!(script.contains("mkdir -p top/ > /dev/null 2>&1\n"));
        assert!(!script.contains("mkdir -p top > /dev/null 2>&1\n"));
        assert!(script.contains("chown root top/\n"));
        assert!(script.contains("chown :wheel top/big.bin\n"));
        assert!(script.ends_with("exit\n"));
    }
}
