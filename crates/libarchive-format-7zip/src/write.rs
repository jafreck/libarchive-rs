//! Streaming 7-Zip (`.7z`) [`WriteFormat`] implementation in 100% safe Rust.
//!
//! Mirrors `libarchive/archive_write_set_format_7zip.c`:
//! - Compression options: `copy`/`store`, `deflate`, `bzip2`, `lzma1` (default),
//!   `lzma2`, `ppmd` (PPMd7), and `zstd`, plus `compression-level` and `threads`.
//! - O(1)-memory temporary-file-backed streaming payload assembly.
//! - UTF-16LE filenames (`StringConv`), UTF-8 symlink payloads, NTFS Windows
//!   `FILETIME` timestamps (`mtime`, `ctime`, `atime`), Windows + Unix mode
//!   attributes (`FILE_ATTRIBUTE_UNIX_EXTENSION`), and directory deduplication.
//! - Unencoded (`kHeader`) and LZMA1/LZMA2 encoded (`kEncodedHeader`) headers.

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
#[cfg(not(unix))]
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use libarchive_core::codes::FormatCode;
use libarchive_core::endian::{be64enc, le32enc, le64enc};
use libarchive_core::error::{
    ArchiveError, ArchiveResult, ArchiveStatus, ARCHIVE_ERRNO_FILE_FORMAT, ARCHIVE_ERRNO_MISC,
};
use libarchive_core::options::OptionOutcome;
use libarchive_core::string::StringConv;
use libarchive_core::time::unix_to_ntfs;
use libarchive_crypto::{crc32, crc32_update, random_u64};
use libarchive_engine::{WriteContext, WriteFormat, WriteFormatFactory};
use libarchive_entry::{ArchiveEntry, AE_IFDIR, AE_IFLNK, AE_IFREG};
use libarchive_filters::zstd::{
    ZSTD_DEFAULT_COMPRESSION_LEVEL, ZSTD_MAX_COMPRESSION_LEVEL, ZSTD_MIN_COMPRESSION_LEVEL,
};
use libarchive_filters::{
    Bzip2Encoder, RawDeflateEncoder, RawLzma1Encoder, RawLzma2Encoder, ZstdEncoder,
    ZstdEncoderOptions,
};
use libarchive_ppmd::{
    ByteOut, Ppmd7, Ppmd7zRangeEnc, PPMD7_DEFAULT_MEM_SIZE, PPMD7_DEFAULT_ORDER,
};

use crate::bcj::{
    CODEC_BZ2, CODEC_COPY, CODEC_DEFLATE, CODEC_LZMA, CODEC_LZMA2, CODEC_PPMD, CODEC_ZSTD,
};
use crate::read::SEVENZIP_SIGNATURE;

// ---------------------------------------------------------------------------
// 7-Zip Format Constants (archive_write_set_format_7zip.c)
// ---------------------------------------------------------------------------

const K_END: u64 = 0x00;
const K_HEADER: u64 = 0x01;
const K_MAIN_STREAMS_INFO: u64 = 0x04;
const K_FILES_INFO: u64 = 0x05;
const K_PACK_INFO: u64 = 0x06;
const K_UNPACK_INFO: u64 = 0x07;
const K_SUB_STREAMS_INFO: u64 = 0x08;
const K_SIZE: u64 = 0x09;
const K_CRC: u64 = 0x0A;
const K_FOLDER: u64 = 0x0B;
const K_CODERS_UNPACK_SIZE: u64 = 0x0C;
const K_NUM_UNPACK_STREAM: u64 = 0x0D;
const K_EMPTY_STREAM: u64 = 0x0E;
const K_EMPTY_FILE: u64 = 0x0F;
const K_NAME: u64 = 0x11;
const K_CTIME: u64 = 0x12;
const K_ATIME: u64 = 0x13;
const K_MTIME: u64 = 0x14;
const K_ATTRIBUTES: u64 = 0x15;
const K_ENCODED_HEADER: u64 = 0x17;

// Windows file attribute constants.
const FILE_ATTRIBUTE_READONLY: u32 = 0x0000_0001;
const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x0000_0010;
const FILE_ATTRIBUTE_ARCHIVE: u32 = 0x0000_0020;
const FILE_ATTRIBUTE_UNIX_EXTENSION: u32 = 0x0000_8000;

// Zstandard version metadata written into the 5-byte 7-Zip-zstd DProps block.
const ZSTD_PROP_VERSION_MAJOR: u8 = 1;
const ZSTD_PROP_VERSION_MINOR: u8 = 5;

// Streaming buffer size (60 KiB, matching C `wbuff[512 * 20 * 6]`).
const STREAM_BUF_SIZE: usize = 512 * 20 * 6;
const MAX_TEMP_CREATE_ATTEMPTS: usize = 64;

// Timestamp array indices.
const TIME_MTIME: usize = 0;
const TIME_ATIME: usize = 1;
const TIME_CTIME: usize = 2;

static TEMP_FILE_COUNTER: AtomicU64 = AtomicU64::new(0);

// ---------------------------------------------------------------------------
// Temporary File Backing for Streaming Payload Assembly
// ---------------------------------------------------------------------------

struct TempPayloadFile {
    file: File,
    bytes_written: u64,
    #[cfg(not(unix))]
    path: PathBuf,
}

impl TempPayloadFile {
    fn create() -> ArchiveResult<Self> {
        let dir = std::env::temp_dir();
        let pid = std::process::id();

        for _ in 0..MAX_TEMP_CREATE_ATTEMPTS {
            let seq = TEMP_FILE_COUNTER.fetch_add(1, Ordering::Relaxed);
            let rand_bits = random_u64().unwrap_or_else(|_| {
                let nanos = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_nanos() as u64)
                    .unwrap_or(0);
                nanos
                    .wrapping_mul(0x9E37_79B9_7F4A_7C15)
                    .wrapping_add(seq.wrapping_mul(0xBF58_476D_1CE4_E5B9))
            });
            let path = dir.join(format!("libarchive_7z_{pid}_{seq:x}_{rand_bits:016x}.tmp"));

            let mut opts = OpenOptions::new();
            opts.read(true).write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }

            match opts.open(&path) {
                Ok(file) => {
                    #[cfg(unix)]
                    {
                        // Unlink immediately so disk space is reclaimed even on abrupt exit.
                        let _ = std::fs::remove_file(&path);
                    }
                    return Ok(Self {
                        file,
                        bytes_written: 0,
                        #[cfg(not(unix))]
                        path,
                    });
                }
                Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(err) => {
                    return Err(ArchiveError::from_io_with_context(
                        ArchiveStatus::Fatal,
                        "Couldn't create temporary file",
                        &err,
                    ));
                }
            }
        }

        Err(ArchiveError::fatal(
            ARCHIVE_ERRNO_MISC,
            "Couldn't create temporary file",
        ))
    }

    fn write_all_temp(&mut self, mut buf: &[u8]) -> ArchiveResult<()> {
        while !buf.is_empty() {
            match self.file.write(buf) {
                Ok(0) => {
                    return Err(ArchiveError::fatal(
                        ARCHIVE_ERRNO_MISC,
                        "write function failed",
                    ));
                }
                Ok(n) => {
                    self.bytes_written = self
                        .bytes_written
                        .checked_add(n as u64)
                        .ok_or_else(|| ArchiveError::fatal(ARCHIVE_ERRNO_MISC, "Size overflow"))?;
                    buf = &buf[n..];
                }
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(err) => {
                    return Err(ArchiveError::from_io_with_context(
                        ArchiveStatus::Fatal,
                        "write function failed",
                        &err,
                    ));
                }
            }
        }
        Ok(())
    }

    fn copy_out(
        &mut self,
        offset: u64,
        mut length: u64,
        ctx: &mut WriteContext<'_>,
    ) -> ArchiveResult<()> {
        if self.bytes_written > 0 {
            self.file.seek(SeekFrom::Start(offset)).map_err(|err| {
                ArchiveError::from_io_with_context(ArchiveStatus::Fatal, "lseek failed", &err)
            })?;
        }

        let mut buf = vec![0u8; STREAM_BUF_SIZE];
        while length > 0 {
            let want = usize::try_from(length.min(buf.len() as u64)).unwrap_or(buf.len());
            match self.file.read(&mut buf[..want]) {
                Ok(0) => {
                    return Err(ArchiveError::fatal(
                        ARCHIVE_ERRNO_FILE_FORMAT,
                        "Truncated 7-Zip archive",
                    ));
                }
                Ok(n) => {
                    ctx.write_output(&buf[..n])?;
                    length -= n as u64;
                }
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(err) => {
                    return Err(ArchiveError::from_io_with_context(
                        ArchiveStatus::Fatal,
                        "Can't read temporary file",
                        &err,
                    ));
                }
            }
        }
        Ok(())
    }
}

#[cfg(not(unix))]
impl Drop for TempPayloadFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

// ---------------------------------------------------------------------------
// Buffered Counting Temp Sink for Streaming Compressors
// ---------------------------------------------------------------------------

struct TempSink {
    file: Option<TempPayloadFile>,
    buf: Vec<u8>,
    total_out: u64,
    encoded_crc32: u32,
    track_encoded_crc32: bool,
}

impl TempSink {
    fn new(file: Option<TempPayloadFile>, track_encoded_crc32: bool) -> Self {
        Self {
            file,
            buf: Vec::with_capacity(STREAM_BUF_SIZE),
            total_out: 0,
            encoded_crc32: 0,
            track_encoded_crc32,
        }
    }

    fn flush_buf(&mut self) -> ArchiveResult<()> {
        if self.buf.is_empty() {
            return Ok(());
        }
        if self.file.is_none() {
            self.file = Some(TempPayloadFile::create()?);
        }
        if let Some(ref mut file) = self.file {
            file.write_all_temp(&self.buf)?;
        }
        if self.track_encoded_crc32 {
            self.encoded_crc32 = crc32_update(self.encoded_crc32, &self.buf);
        }
        self.buf.clear();
        Ok(())
    }

    #[inline]
    fn push_byte(&mut self, b: u8) -> ArchiveResult<()> {
        self.total_out = self
            .total_out
            .checked_add(1)
            .ok_or_else(|| ArchiveError::fatal(ARCHIVE_ERRNO_MISC, "Compressed size overflow"))?;
        self.buf.push(b);
        if self.buf.len() >= STREAM_BUF_SIZE {
            self.flush_buf()?;
        }
        Ok(())
    }

    fn write_bytes(&mut self, mut data: &[u8]) -> ArchiveResult<()> {
        if data.is_empty() {
            return Ok(());
        }
        self.total_out = self
            .total_out
            .checked_add(data.len() as u64)
            .ok_or_else(|| ArchiveError::fatal(ARCHIVE_ERRNO_MISC, "Compressed size overflow"))?;

        while !data.is_empty() {
            let space = STREAM_BUF_SIZE.saturating_sub(self.buf.len());
            if space == 0 {
                self.flush_buf()?;
                continue;
            }
            let take = data.len().min(space);
            self.buf.extend_from_slice(&data[..take]);
            data = &data[take..];
            if self.buf.len() >= STREAM_BUF_SIZE {
                self.flush_buf()?;
            }
        }
        Ok(())
    }

    fn finish_and_take(mut self) -> ArchiveResult<(Option<TempPayloadFile>, u64, u32)> {
        self.flush_buf()?;
        Ok((self.file, self.total_out, self.encoded_crc32))
    }
}

impl Write for TempSink {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.write_bytes(buf).map_err(io::Error::from)?;
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.flush_buf().map_err(io::Error::from)
    }
}

struct PpmdByteSink {
    sink: TempSink,
    err: Option<ArchiveError>,
}

impl ByteOut for PpmdByteSink {
    #[inline]
    fn write_byte(&mut self, byte: u8) {
        if self.err.is_some() {
            return;
        }
        if let Err(err) = self.sink.push_byte(byte) {
            self.err = Some(err);
        }
    }
}

// ---------------------------------------------------------------------------
// Universal Streaming Compressor (Copy/Deflate/BZip2/LZMA1/LZMA2/PPMd/Zstd)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct CoderSpec {
    codec: u64,
    props: Vec<u8>,
}

struct StreamsInfoSpec<'a> {
    offset: u64,
    pack_size: u64,
    unpack_size: u64,
    coders: &'a [CoderSpec],
    nonempty_files: &'a [FileEntry],
    substreams: bool,
    header_crc: u32,
}

enum ActiveEncoder {
    Copy(TempSink),
    Deflate(RawDeflateEncoder<TempSink>),
    Bzip2(Box<Bzip2Encoder<TempSink>>),
    Lzma1(Box<RawLzma1Encoder<TempSink>>),
    Lzma2(Box<RawLzma2Encoder<TempSink>>),
    Ppmd {
        model: Box<Ppmd7>,
        range_enc: Ppmd7zRangeEnc,
        out: PpmdByteSink,
    },
    Zstd(Box<ZstdEncoder<TempSink>>),
}

struct FinishedStream {
    temp_file: Option<TempPayloadFile>,
    coder: CoderSpec,
    total_in: u64,
    total_out: u64,
    precode_crc32: u32,
    encoded_crc32: u32,
}

struct CompressorStream {
    codec: u64,
    props: Vec<u8>,
    encoder: ActiveEncoder,
    total_in: u64,
    precode_crc32: u32,
    track_precode_crc32: bool,
}

impl CompressorStream {
    fn new(
        codec: u64,
        level: i32,
        lzma_dict_override: Option<u32>,
        temp_file: Option<TempPayloadFile>,
        track_precode_crc32: bool,
        track_encoded_crc32: bool,
    ) -> ArchiveResult<Self> {
        let sink = TempSink::new(temp_file, track_encoded_crc32);
        let (encoder, props) = match codec {
            CODEC_COPY => (ActiveEncoder::Copy(sink), Vec::new()),
            CODEC_DEFLATE => {
                let lvl = level.clamp(0, 9) as u32;
                (
                    ActiveEncoder::Deflate(RawDeflateEncoder::new(sink, lvl)),
                    Vec::new(),
                )
            }
            CODEC_BZ2 => {
                let lvl = level.clamp(1, 9) as u8;
                (
                    ActiveEncoder::Bzip2(Box::new(Bzip2Encoder::new(sink, lvl))),
                    Vec::new(),
                )
            }
            CODEC_LZMA => {
                let lvl = level.clamp(0, 9) as u32;
                // Emit an LZMA1 end-of-payload marker matching liblzma's
                // `lzma_raw_encoder` used by C libarchive.
                let enc = match lzma_dict_override {
                    Some(dict) => RawLzma1Encoder::with_dict_size(sink, lvl, dict, true)?,
                    None => RawLzma1Encoder::new(sink, lvl, true)?,
                };
                let props = enc.props_bytes().to_vec();
                (ActiveEncoder::Lzma1(Box::new(enc)), props)
            }
            CODEC_LZMA2 => {
                let lvl = level.clamp(0, 9) as u32;
                let enc = match lzma_dict_override {
                    Some(dict) => RawLzma2Encoder::with_dict_size(sink, lvl, dict)?,
                    None => RawLzma2Encoder::new(sink, lvl)?,
                };
                let props = vec![enc.dict_prop()];
                (ActiveEncoder::Lzma2(Box::new(enc)), props)
            }
            CODEC_PPMD => {
                let model =
                    Ppmd7::new(PPMD7_DEFAULT_ORDER, PPMD7_DEFAULT_MEM_SIZE).map_err(|_| {
                        ArchiveError::fatal(ARCHIVE_ERRNO_MISC, "Couldn't allocate memory for PPMd")
                    })?;
                let mut range_enc = Ppmd7zRangeEnc::new();
                range_enc.init();
                let mut props = vec![0u8; 5];
                props[0] = PPMD7_DEFAULT_ORDER as u8;
                le32enc(&mut props[1..5], PPMD7_DEFAULT_MEM_SIZE);
                (
                    ActiveEncoder::Ppmd {
                        model: Box::new(model),
                        range_enc,
                        out: PpmdByteSink { sink, err: None },
                    },
                    props,
                )
            }
            CODEC_ZSTD => {
                let opts = ZstdEncoderOptions::new()
                    .with_level(level)
                    .with_checksum(false);
                let enc = ZstdEncoder::with_options(sink, opts)?;
                // 5-byte DProps layout matching 7-Zip-zstd / p7zip-zstd / C libarchive.
                let props = vec![
                    ZSTD_PROP_VERSION_MAJOR,
                    ZSTD_PROP_VERSION_MINOR,
                    level as u8,
                    0,
                    0,
                ];
                (ActiveEncoder::Zstd(Box::new(enc)), props)
            }
            _ => (ActiveEncoder::Copy(sink), Vec::new()),
        };

        Ok(Self {
            codec,
            props,
            encoder,
            total_in: 0,
            precode_crc32: 0,
            track_precode_crc32,
        })
    }

    fn write_all(&mut self, data: &[u8]) -> ArchiveResult<()> {
        if data.is_empty() {
            return Ok(());
        }
        if self.track_precode_crc32 {
            self.precode_crc32 = crc32_update(self.precode_crc32, data);
        }
        self.total_in = self
            .total_in
            .checked_add(data.len() as u64)
            .ok_or_else(|| ArchiveError::fatal(ARCHIVE_ERRNO_MISC, "Uncompressed size overflow"))?;

        match &mut self.encoder {
            ActiveEncoder::Copy(sink) => sink.write_bytes(data),
            ActiveEncoder::Deflate(enc) => enc.write_all(data).map_err(|err| {
                ArchiveError::fatal(
                    ARCHIVE_ERRNO_MISC,
                    format!("Deflate compression failed: {err}"),
                )
            }),
            ActiveEncoder::Bzip2(enc) => enc.write_all(data).map_err(|err| {
                ArchiveError::fatal(
                    ARCHIVE_ERRNO_MISC,
                    format!("Bzip2 compression failed: {err}"),
                )
            }),
            ActiveEncoder::Lzma1(enc) => enc.write_all(data).map_err(|err| {
                ArchiveError::fatal(
                    ARCHIVE_ERRNO_MISC,
                    format!("lzma compression failed: {err}"),
                )
            }),
            ActiveEncoder::Lzma2(enc) => enc.write_all(data).map_err(|err| {
                ArchiveError::fatal(
                    ARCHIVE_ERRNO_MISC,
                    format!("lzma compression failed: {err}"),
                )
            }),
            ActiveEncoder::Ppmd {
                model,
                range_enc,
                out,
            } => {
                for &b in data {
                    model.encode_symbol(range_enc, out, b).map_err(|err| {
                        ArchiveError::fatal(
                            ARCHIVE_ERRNO_MISC,
                            format!("PPMd compression failed: {err}"),
                        )
                    })?;
                    if let Some(err) = out.err.take() {
                        return Err(err);
                    }
                }
                Ok(())
            }
            ActiveEncoder::Zstd(enc) => enc.write_all(data).map_err(|err| {
                ArchiveError::fatal(
                    ARCHIVE_ERRNO_MISC,
                    format!("zstd compression failed: {err}"),
                )
            }),
        }
    }

    fn write_encoded_u64(&mut self, val: u64) -> ArchiveResult<()> {
        let (buf, len) = encode_uint64(val);
        self.write_all(&buf[..len])
    }

    fn finish(self) -> ArchiveResult<FinishedStream> {
        let sink = match self.encoder {
            ActiveEncoder::Copy(sink) => sink,
            ActiveEncoder::Deflate(enc) => enc.finish()?,
            ActiveEncoder::Bzip2(enc) => enc.finish()?,
            ActiveEncoder::Lzma1(enc) => enc.finish()?,
            ActiveEncoder::Lzma2(enc) => enc.finish()?,
            ActiveEncoder::Ppmd {
                mut range_enc,
                mut out,
                ..
            } => {
                range_enc.flush_data(&mut out);
                if let Some(err) = out.err.take() {
                    return Err(err);
                }
                out.sink
            }
            ActiveEncoder::Zstd(enc) => enc.finish()?,
        };
        let (temp_file, total_out, encoded_crc32) = sink.finish_and_take()?;
        Ok(FinishedStream {
            temp_file,
            coder: CoderSpec {
                codec: self.codec,
                props: self.props,
            },
            total_in: self.total_in,
            total_out,
            precode_crc32: self.precode_crc32,
            encoded_crc32,
        })
    }
}

/// Encode a 64-bit unsigned integer into 7-Zip's variable-length representation.
#[inline]
fn encode_uint64(mut val: u64) -> ([u8; 9], usize) {
    let mut numdata = [0u8; 9];
    let mut mask: u64 = 0x80;
    let mut i = 1usize;
    while i < numdata.len() {
        if val < mask {
            numdata[0] |= val as u8;
            return (numdata, i);
        }
        numdata[i] = val as u8;
        val >>= 8;
        numdata[0] |= mask as u8;
        mask >>= 1;
        i += 1;
    }
    (numdata, numdata.len())
}

// ---------------------------------------------------------------------------
// File Entry Metadata Record
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct FileEntry {
    /// UTF-16LE filename WITHOUT trailing 2-byte NUL terminator (for sorting/length).
    utf16name: Vec<u8>,
    size: u64,
    times: [Option<(i64, u32)>; 3],
    mode: u32,
    crc32: u32,
    is_dir: bool,
}

/// Directory deduplication key matching `file_cmp_node` in C:
/// order first by UTF-16LE byte length, then lexicographically by UTF-16LE bytes.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct DirKey {
    name_len: usize,
    utf16name: Vec<u8>,
}

// ---------------------------------------------------------------------------
// SevenZipWriter
// ---------------------------------------------------------------------------

/// Streaming 7-Zip (`.7z`) [`WriteFormat`] implementation.
pub struct SevenZipWriter {
    temp_file: Option<TempPayloadFile>,
    stream: Option<CompressorStream>,

    nonempty_files: Vec<FileEntry>,
    empty_files: Vec<FileEntry>,
    dir_entries: BTreeMap<DirKey, FileEntry>,

    cur_file_index: Option<usize>,
    total_number_entry: usize,
    total_number_empty_entry: usize,
    total_number_dir_entry: usize,
    total_bytes_entry_name: u64,
    total_number_time_defined: [usize; 3],

    entry_bytes_remaining: u64,
    entry_crc32: u32,

    opt_compression: u64,
    opt_compression_level: i32,
    opt_zstd_compression_level: i32,
    opt_threads: i32,

    sconv_utf16le: Option<StringConv>,
    closed: bool,
}

impl Default for SevenZipWriter {
    fn default() -> Self {
        Self::new()
    }
}

impl SevenZipWriter {
    /// Create a new 7-Zip writer with libarchive defaults (`lzma1`, level `6`,
    /// zstd default level `3`, `threads = 1`).
    pub fn new() -> Self {
        Self {
            temp_file: None,
            stream: None,
            nonempty_files: Vec::new(),
            empty_files: Vec::new(),
            dir_entries: BTreeMap::new(),
            cur_file_index: None,
            total_number_entry: 0,
            total_number_empty_entry: 0,
            total_number_dir_entry: 0,
            total_bytes_entry_name: 0,
            total_number_time_defined: [0; 3],
            entry_bytes_remaining: 0,
            entry_crc32: 0,
            opt_compression: CODEC_LZMA,
            opt_compression_level: 6,
            opt_zstd_compression_level: ZSTD_DEFAULT_COMPRESSION_LEVEL,
            opt_threads: 1,
            sconv_utf16le: None,
            closed: false,
        }
    }

    fn parse_threads(value: Option<&str>) -> Option<i32> {
        let s = value.filter(|v| !v.is_empty())?;
        let parsed: i64 = s.parse().ok()?;
        if parsed < 0 || parsed > i64::from(i32::MAX) {
            return None;
        }
        if parsed == 0 {
            let cpus = std::thread::available_parallelism()
                .map(|n| n.get().min(i32::MAX as usize) as i32)
                .unwrap_or(1);
            Some(cpus)
        } else {
            Some(parsed as i32)
        }
    }

    fn extract_symlink_utf8(entry: &ArchiveEntry) -> ArchiveResult<Vec<u8>> {
        if let Some(s) = entry.symlink() {
            return Ok(s.as_bytes().to_vec());
        }
        if let Some(raw) = entry.symlink_bytes() {
            if let Ok(s) = std::str::from_utf8(raw) {
                return Ok(s.as_bytes().to_vec());
            }
            if let Ok(conv) = StringConv::to_charset("UTF-8", false) {
                if let Ok(res) = conv.convert(raw) {
                    if !res.had_errors {
                        return Ok(res.bytes);
                    }
                }
            }
        }
        Err(ArchiveError::failed(
            ARCHIVE_ERRNO_MISC,
            "symlink path could not be converted to UTF-8",
        ))
    }

    fn build_file_entry(
        &mut self,
        ctx: &mut WriteContext<'_>,
        entry: &ArchiveEntry,
    ) -> ArchiveResult<(FileEntry, Option<Vec<u8>>, ArchiveStatus)> {
        if self.sconv_utf16le.is_none() {
            self.sconv_utf16le = Some(
                StringConv::to_charset("UTF-16LE", true)
                    .map_err(|err| err.with_status(ArchiveStatus::Fatal))?,
            );
        }

        let mut status = ArchiveStatus::Ok;
        let raw_name = entry.pathname_bytes().unwrap_or(&[]);
        let conv = self
            .sconv_utf16le
            .as_ref()
            .expect("sconv_utf16le initialized above");
        let converted = conv
            .convert(raw_name)
            .map_err(|err| err.with_status(ArchiveStatus::Fatal))?;
        if converted.had_errors {
            ctx.set_error(
                ARCHIVE_ERRNO_MISC,
                "A filename cannot be converted to UTF-16LE;You should disable making Joliet extension",
            );
            status = ArchiveStatus::Warn;
        }

        let mode = entry.mode();
        let filetype = entry.filetype();
        let mut is_dir = false;
        let mut symlink_payload: Option<Vec<u8>> = None;
        let size: u64 = if filetype == AE_IFREG {
            let sz = entry.size();
            if sz < 0 {
                return Err(ArchiveError::failed(
                    ARCHIVE_ERRNO_MISC,
                    "Negative entry size",
                ));
            }
            sz as u64
        } else if filetype == AE_IFDIR {
            is_dir = true;
            0
        } else if filetype == AE_IFLNK {
            let link_bytes = Self::extract_symlink_utf8(entry)?;
            let len = link_bytes.len() as u64;
            symlink_payload = Some(link_bytes);
            len
        } else {
            0
        };

        let mut times = [None; 3];
        if entry.mtime_is_set() {
            times[TIME_MTIME] = Some((entry.mtime(), entry.mtime_nsec()));
        }
        if entry.atime_is_set() {
            times[TIME_ATIME] = Some((entry.atime(), entry.atime_nsec()));
        }
        if entry.ctime_is_set() {
            times[TIME_CTIME] = Some((entry.ctime(), entry.ctime_nsec()));
        }

        Ok((
            FileEntry {
                utf16name: converted.bytes,
                size,
                times,
                mode,
                crc32: 0,
                is_dir,
            },
            symlink_payload,
            status,
        ))
    }

    fn init_payload_encoder(&mut self) -> ArchiveResult<()> {
        let level = if self.opt_compression == CODEC_ZSTD {
            self.opt_zstd_compression_level
        } else {
            let lvl = self.opt_compression_level;
            if !(0..=9).contains(&lvl) {
                return Err(ArchiveError::fatal(
                    ARCHIVE_ERRNO_MISC,
                    format!("compression-level option value `{lvl}' out of range 0-9"),
                ));
            }
            lvl
        };

        let temp_file = self.temp_file.take();
        let stream =
            CompressorStream::new(self.opt_compression, level, None, temp_file, false, false)?;
        self.stream = Some(stream);
        Ok(())
    }

    /// Estimate an upper bound on the uncompressed `kHeader` byte size so
    /// LZMA1/LZMA2 header compression does not allocate an oversized multi-MiB
    /// dictionary for tiny headers.
    fn estimate_header_dict_size(&self, level: i32) -> u32 {
        // Preset dictionary ceiling by level (matches LZMA presets 0..=9).
        let preset_max: u32 = match level.clamp(0, 9) {
            0 => 256 * 1024,
            1 => 1024 * 1024,
            2 => 2 * 1024 * 1024,
            3 | 4 => 4 * 1024 * 1024,
            5 | 6 => 8 * 1024 * 1024,
            7 => 16 * 1024 * 1024,
            8 => 32 * 1024 * 1024,
            _ => 64 * 1024 * 1024,
        };
        let approx = self
            .total_bytes_entry_name
            .saturating_add((self.total_number_entry as u64).saturating_mul(64))
            .saturating_add(512);
        let clamped = approx.min(u64::from(preset_max)) as u32;
        clamped
            .checked_next_power_of_two()
            .unwrap_or(preset_max)
            .clamp(64 * 1024, preset_max)
    }

    fn write_substreams_info(
        stream: &mut CompressorStream,
        nonempty_files: &[FileEntry],
        coder: &CoderSpec,
    ) -> ArchiveResult<()> {
        stream.write_encoded_u64(K_SUB_STREAMS_INFO)?;

        if nonempty_files.len() > 1 && coder.codec != CODEC_COPY {
            stream.write_encoded_u64(K_NUM_UNPACK_STREAM)?;
            stream.write_encoded_u64(nonempty_files.len() as u64)?;

            stream.write_encoded_u64(K_SIZE)?;
            // 7-Zip writes sizes for the first N - 1 substreams; the last is inferred.
            for file in &nonempty_files[..nonempty_files.len() - 1] {
                stream.write_encoded_u64(file.size)?;
            }
        }

        // Write CRC-32 for all non-empty streams (`AllAreDefined = 1`).
        stream.write_encoded_u64(K_CRC)?;
        stream.write_encoded_u64(1)?;
        let mut crc_buf = [0u8; 4];
        for file in nonempty_files {
            le32enc(&mut crc_buf, file.crc32);
            stream.write_all(&crc_buf)?;
        }

        stream.write_encoded_u64(K_END)?;
        Ok(())
    }

    fn write_streams_info(
        stream: &mut CompressorStream,
        spec: &StreamsInfoSpec<'_>,
    ) -> ArchiveResult<()> {
        let num_folders: usize =
            if spec.substreams && spec.coders.first().is_some_and(|c| c.codec == CODEC_COPY) {
                spec.nonempty_files.len()
            } else {
                1
            };

        // PackInfo
        stream.write_encoded_u64(K_PACK_INFO)?;
        stream.write_encoded_u64(spec.offset)?;
        stream.write_encoded_u64(num_folders as u64)?;
        stream.write_encoded_u64(K_SIZE)?;
        if num_folders > 1 {
            for file in spec.nonempty_files {
                stream.write_encoded_u64(file.size)?;
            }
        } else {
            stream.write_encoded_u64(spec.pack_size)?;
        }
        stream.write_encoded_u64(K_END)?;

        // UnPackInfo
        stream.write_encoded_u64(K_UNPACK_INFO)?;
        stream.write_encoded_u64(K_FOLDER)?;
        stream.write_encoded_u64(num_folders as u64)?;
        stream.write_encoded_u64(0)?; // External = 0

        let mut codec_buff = [0u8; 8];
        for _ in 0..num_folders {
            stream.write_encoded_u64(spec.coders.len() as u64)?;
            for coder in spec.coders {
                be64enc(&mut codec_buff, coder.codec);
                let mut codec_size = 8usize;
                while codec_size > 0 && codec_buff[8 - codec_size] == 0 {
                    codec_size -= 1;
                }
                if codec_size == 0 {
                    codec_size = 1;
                }
                let flag = if coder.props.is_empty() {
                    codec_size as u64
                } else {
                    (codec_size as u64) | 0x20
                };
                stream.write_encoded_u64(flag)?;

                let id_len = codec_size & 0x0f;
                stream.write_all(&codec_buff[8 - id_len..8])?;

                if !coder.props.is_empty() {
                    stream.write_encoded_u64(coder.props.len() as u64)?;
                    stream.write_all(&coder.props)?;
                }
            }
        }

        // CodersUnPackSize
        stream.write_encoded_u64(K_CODERS_UNPACK_SIZE)?;
        if num_folders > 1 {
            for file in spec.nonempty_files {
                stream.write_encoded_u64(file.size)?;
            }
        } else {
            stream.write_encoded_u64(spec.unpack_size)?;
        }

        if !spec.substreams {
            stream.write_encoded_u64(K_CRC)?;
            stream.write_encoded_u64(1)?; // AllAreDefined = 1
            let mut crc_buf = [0u8; 4];
            le32enc(&mut crc_buf, spec.header_crc);
            stream.write_all(&crc_buf)?;
        }

        // End of UnPackInfo
        stream.write_encoded_u64(K_END)?;

        if spec.substreams {
            if let Some(primary) = spec.coders.first() {
                Self::write_substreams_info(stream, spec.nonempty_files, primary)?;
            }
        }

        // End of StreamsInfo
        stream.write_encoded_u64(K_END)?;
        Ok(())
    }

    fn write_time_property(
        stream: &mut CompressorStream,
        all_files: &[&FileEntry],
        defined_count: usize,
        prop_id: u64,
        time_index: usize,
    ) -> ArchiveResult<()> {
        if defined_count == 0 {
            return Ok(());
        }

        let total = all_files.len();
        stream.write_encoded_u64(prop_id)?;

        if defined_count == total {
            let prop_size = (total as u64)
                .checked_mul(8)
                .and_then(|n| n.checked_add(2))
                .ok_or_else(|| ArchiveError::fatal(ARCHIVE_ERRNO_MISC, "Header size overflow"))?;
            stream.write_encoded_u64(prop_size)?;
            stream.write_encoded_u64(1)?; // AllAreDefined = 1
        } else {
            let bitvec_len = ((total as u64) + 7) >> 3;
            let prop_size = (defined_count as u64)
                .checked_mul(8)
                .and_then(|n| n.checked_add(bitvec_len))
                .and_then(|n| n.checked_add(2))
                .ok_or_else(|| ArchiveError::fatal(ARCHIVE_ERRNO_MISC, "Header size overflow"))?;
            stream.write_encoded_u64(prop_size)?;
            stream.write_encoded_u64(0)?; // AllAreDefined = 0

            let mut byte = 0u8;
            let mut mask = 0x80u8;
            for file in all_files {
                if file.times[time_index].is_some() {
                    byte |= mask;
                }
                mask >>= 1;
                if mask == 0 {
                    stream.write_all(&[byte])?;
                    byte = 0;
                    mask = 0x80;
                }
            }
            if mask != 0x80 {
                stream.write_all(&[byte])?;
            }
        }

        stream.write_encoded_u64(0)?; // External = 0

        let mut ft_buf = [0u8; 8];
        for file in all_files {
            if let Some((secs, nsecs)) = file.times[time_index] {
                let ntfs = unix_to_ntfs(secs, nsecs);
                le64enc(&mut ft_buf, ntfs);
                stream.write_all(&ft_buf)?;
            }
        }

        Ok(())
    }

    fn write_header_body(
        &self,
        stream: &mut CompressorStream,
        all_files: &[&FileEntry],
        data_offset: u64,
        data_size: u64,
        data_unpacksize: u64,
        data_coder: &CoderSpec,
    ) -> ArchiveResult<()> {
        stream.write_encoded_u64(K_HEADER)?;

        // MainStreamsInfo (omitted when archive contains only empty entries).
        if !self.nonempty_files.is_empty() {
            stream.write_encoded_u64(K_MAIN_STREAMS_INFO)?;
            Self::write_streams_info(
                stream,
                &StreamsInfoSpec {
                    offset: data_offset,
                    pack_size: data_size,
                    unpack_size: data_unpacksize,
                    coders: std::slice::from_ref(data_coder),
                    nonempty_files: &self.nonempty_files,
                    substreams: true,
                    header_crc: 0,
                },
            )?;
        }

        // FilesInfo
        stream.write_encoded_u64(K_FILES_INFO)?;
        stream.write_encoded_u64(all_files.len() as u64)?;

        // kEmptyStream
        if self.total_number_empty_entry > 0 {
            stream.write_encoded_u64(K_EMPTY_STREAM)?;
            stream.write_encoded_u64(((all_files.len() as u64) + 7) >> 3)?;

            let mut byte = 0u8;
            let mut mask = 0x80u8;
            for file in all_files {
                if file.size == 0 {
                    byte |= mask;
                }
                mask >>= 1;
                if mask == 0 {
                    stream.write_all(&[byte])?;
                    byte = 0;
                    mask = 0x80;
                }
            }
            if mask != 0x80 {
                stream.write_all(&[byte])?;
            }
        }

        // kEmptyFile (present iff there is at least one 0-byte non-directory entry)
        if self.total_number_empty_entry > self.total_number_dir_entry {
            stream.write_encoded_u64(K_EMPTY_FILE)?;
            stream.write_encoded_u64(((self.total_number_empty_entry as u64) + 7) >> 3)?;

            let mut byte = 0u8;
            let mut mask = 0x80u8;
            for file in all_files {
                if file.size > 0 {
                    continue;
                }
                if !file.is_dir {
                    byte |= mask;
                }
                mask >>= 1;
                if mask == 0 {
                    stream.write_all(&[byte])?;
                    byte = 0;
                    mask = 0x80;
                }
            }
            if mask != 0x80 {
                stream.write_all(&[byte])?;
            }
        }

        // kName (UTF-16LE NUL-terminated filenames)
        let name_prop_size = self
            .total_bytes_entry_name
            .checked_add(1)
            .ok_or_else(|| ArchiveError::fatal(ARCHIVE_ERRNO_MISC, "Header name size overflow"))?;
        stream.write_encoded_u64(K_NAME)?;
        stream.write_encoded_u64(name_prop_size)?;
        stream.write_encoded_u64(0)?; // External = 0
        for file in all_files {
            stream.write_all(&file.utf16name)?;
            stream.write_all(&[0u8, 0u8])?;
        }

        // Timestamps: MTime, CTime, ATime (matching C write order)
        Self::write_time_property(
            stream,
            all_files,
            self.total_number_time_defined[TIME_MTIME],
            K_MTIME,
            TIME_MTIME,
        )?;
        Self::write_time_property(
            stream,
            all_files,
            self.total_number_time_defined[TIME_CTIME],
            K_CTIME,
            TIME_CTIME,
        )?;
        Self::write_time_property(
            stream,
            all_files,
            self.total_number_time_defined[TIME_ATIME],
            K_ATIME,
            TIME_ATIME,
        )?;

        // kAttributes (low 16 bits = Windows attrs + UNIX extension flag; high 16 bits = Unix mode)
        let attr_prop_size = (all_files.len() as u64)
            .checked_mul(4)
            .and_then(|n| n.checked_add(2))
            .ok_or_else(|| ArchiveError::fatal(ARCHIVE_ERRNO_MISC, "Header size overflow"))?;
        stream.write_encoded_u64(K_ATTRIBUTES)?;
        stream.write_encoded_u64(attr_prop_size)?;
        stream.write_encoded_u64(1)?; // AllAreDefined = 1
        stream.write_encoded_u64(0)?; // External = 0

        let mut attr_buf = [0u8; 4];
        for file in all_files {
            let mut attr: u32 = if file.is_dir {
                FILE_ATTRIBUTE_DIRECTORY
            } else {
                FILE_ATTRIBUTE_ARCHIVE
            };
            if (file.mode & 0o222) == 0 {
                attr |= FILE_ATTRIBUTE_READONLY;
            }
            attr |= FILE_ATTRIBUTE_UNIX_EXTENSION;
            attr |= (file.mode & 0xFFFF) << 16;
            le32enc(&mut attr_buf, attr);
            stream.write_all(&attr_buf)?;
        }

        // End of FilesInfo
        stream.write_encoded_u64(K_END)?;
        // End of Header
        stream.write_encoded_u64(K_END)?;
        Ok(())
    }
}

impl WriteFormat for SevenZipWriter {
    #[inline]
    fn name(&self) -> &str {
        "7zip"
    }

    #[inline]
    fn format_code(&self) -> FormatCode {
        FormatCode::SEVEN_ZIP
    }

    #[inline]
    fn format_display_name(&self) -> Cow<'static, str> {
        Cow::Borrowed("7zip")
    }

    fn set_option(&mut self, key: &str, value: Option<&str>) -> ArchiveResult<OptionOutcome> {
        match key {
            "compression" => {
                match value {
                    None | Some("copy" | "COPY" | "store" | "STORE") => {
                        self.opt_compression = CODEC_COPY;
                    }
                    Some("deflate" | "DEFLATE") => {
                        self.opt_compression = CODEC_DEFLATE;
                    }
                    Some("bzip2" | "BZIP2") => {
                        self.opt_compression = CODEC_BZ2;
                    }
                    Some("lzma1" | "LZMA1") => {
                        self.opt_compression = CODEC_LZMA;
                    }
                    Some("lzma2" | "LZMA2") => {
                        self.opt_compression = CODEC_LZMA2;
                    }
                    Some("zstd" | "ZSTD") => {
                        self.opt_compression = CODEC_ZSTD;
                    }
                    Some("ppmd" | "PPMD" | "PPMd") => {
                        self.opt_compression = CODEC_PPMD;
                    }
                    Some(other) => {
                        return Err(ArchiveError::failed(
                            ARCHIVE_ERRNO_MISC,
                            format!("Unknown compression name: `{other}'"),
                        ));
                    }
                }
                Ok(OptionOutcome::Ok)
            }
            "compression-level" => {
                let Some(val) = value.filter(|v| !v.is_empty()) else {
                    return Err(ArchiveError::failed(
                        ARCHIVE_ERRNO_MISC,
                        "Option 'compression-level' requires an argument",
                    ));
                };
                let Ok(lvl) = val.parse::<i64>() else {
                    return Err(ArchiveError::failed(
                        ARCHIVE_ERRNO_MISC,
                        format!("parsing compression-level option value failed `{val}'"),
                    ));
                };
                let min_level = i64::from(0.min(ZSTD_MIN_COMPRESSION_LEVEL));
                let max_level = i64::from(ZSTD_MAX_COMPRESSION_LEVEL);
                if lvl < min_level || lvl > max_level {
                    return Err(ArchiveError::failed(
                        ARCHIVE_ERRNO_MISC,
                        format!("compression-level option value `{lvl}' out of range"),
                    ));
                }
                self.opt_compression_level = lvl as i32;
                self.opt_zstd_compression_level = lvl as i32;
                Ok(OptionOutcome::Ok)
            }
            "threads" => match Self::parse_threads(value) {
                Some(threads) => {
                    self.opt_threads = threads;
                    Ok(OptionOutcome::Ok)
                }
                None => Ok(OptionOutcome::UnknownOption),
            },
            _ => Ok(OptionOutcome::UnknownOption),
        }
    }

    fn write_header(
        &mut self,
        ctx: &mut WriteContext<'_>,
        entry: &ArchiveEntry,
    ) -> ArchiveResult<ArchiveStatus> {
        self.cur_file_index = None;
        self.entry_bytes_remaining = 0;

        let (file, symlink_payload, status) = self.build_file_entry(ctx, entry)?;

        // Deduplicate directories using the same ordering key as C's rbtree.
        if file.size == 0 && file.is_dir {
            let key = DirKey {
                name_len: file.utf16name.len(),
                utf16name: file.utf16name.clone(),
            };
            if self.dir_entries.contains_key(&key) {
                return Ok(ArchiveStatus::Ok);
            }
            let name_bytes_with_nul = (file.utf16name.len() as u64)
                .checked_add(2)
                .ok_or_else(|| ArchiveError::fatal(ARCHIVE_ERRNO_MISC, "Name length overflow"))?;
            self.total_bytes_entry_name = self
                .total_bytes_entry_name
                .checked_add(name_bytes_with_nul)
                .ok_or_else(|| ArchiveError::fatal(ARCHIVE_ERRNO_MISC, "Name length overflow"))?;
            for ti in 0..3 {
                if file.times[ti].is_some() {
                    self.total_number_time_defined[ti] += 1;
                }
            }
            self.total_number_entry += 1;
            self.total_number_empty_entry += 1;
            self.total_number_dir_entry += 1;
            self.dir_entries.insert(key, file);
            return Ok(status);
        }

        // Initialize the payload compressor on the first non-empty entry before mutating lists.
        if file.size > 0 && self.nonempty_files.is_empty() {
            self.init_payload_encoder()?;
        }

        let name_bytes_with_nul = (file.utf16name.len() as u64)
            .checked_add(2)
            .ok_or_else(|| ArchiveError::fatal(ARCHIVE_ERRNO_MISC, "Name length overflow"))?;
        self.total_bytes_entry_name = self
            .total_bytes_entry_name
            .checked_add(name_bytes_with_nul)
            .ok_or_else(|| ArchiveError::fatal(ARCHIVE_ERRNO_MISC, "Name length overflow"))?;
        for ti in 0..3 {
            if file.times[ti].is_some() {
                self.total_number_time_defined[ti] += 1;
            }
        }
        self.total_number_entry += 1;

        if file.size == 0 {
            self.total_number_empty_entry += 1;
            self.empty_files.push(file);
            return Ok(status);
        }

        let file_size = file.size;
        let idx = self.nonempty_files.len();
        self.nonempty_files.push(file);
        self.cur_file_index = Some(idx);
        self.entry_bytes_remaining = file_size;
        self.entry_crc32 = 0;

        // Symlinks store their UTF-8 target string directly as file contents.
        if let Some(link_bytes) = symlink_payload {
            if !link_bytes.is_empty() {
                let stream = self
                    .stream
                    .as_mut()
                    .ok_or_else(|| ArchiveError::fatal(ARCHIVE_ERRNO_MISC, "Missing encoder"))?;
                stream.write_all(&link_bytes)?;
                self.entry_crc32 = crc32_update(self.entry_crc32, &link_bytes);
                self.entry_bytes_remaining -= link_bytes.len() as u64;
            }
        }

        Ok(status)
    }

    fn write_data(&mut self, _ctx: &mut WriteContext<'_>, data: &[u8]) -> ArchiveResult<usize> {
        let Some(_idx) = self.cur_file_index else {
            return Ok(0);
        };
        let to_write = usize::try_from(self.entry_bytes_remaining.min(data.len() as u64))
            .unwrap_or(data.len());
        if to_write == 0 {
            return Ok(0);
        }
        let stream = self
            .stream
            .as_mut()
            .ok_or_else(|| ArchiveError::fatal(ARCHIVE_ERRNO_MISC, "Missing encoder"))?;
        stream.write_all(&data[..to_write])?;
        self.entry_crc32 = crc32_update(self.entry_crc32, &data[..to_write]);
        self.entry_bytes_remaining -= to_write as u64;
        Ok(to_write)
    }

    fn finish_entry(&mut self, _ctx: &mut WriteContext<'_>) -> ArchiveResult<ArchiveStatus> {
        let Some(idx) = self.cur_file_index.take() else {
            return Ok(ArchiveStatus::Ok);
        };
        const ZERO_BUF: [u8; 4096] = [0u8; 4096];
        while self.entry_bytes_remaining > 0 {
            let chunk = usize::try_from(self.entry_bytes_remaining.min(ZERO_BUF.len() as u64))
                .unwrap_or(ZERO_BUF.len());
            let stream = self
                .stream
                .as_mut()
                .ok_or_else(|| ArchiveError::fatal(ARCHIVE_ERRNO_MISC, "Missing encoder"))?;
            stream.write_all(&ZERO_BUF[..chunk])?;
            self.entry_crc32 = crc32_update(self.entry_crc32, &ZERO_BUF[..chunk]);
            self.entry_bytes_remaining -= chunk as u64;
        }
        self.nonempty_files[idx].crc32 = self.entry_crc32;
        Ok(ArchiveStatus::Ok)
    }

    fn close(&mut self, ctx: &mut WriteContext<'_>) -> ArchiveResult<ArchiveStatus> {
        if self.closed {
            return Ok(ArchiveStatus::Ok);
        }
        self.closed = true;

        let (header_offset, header_size, header_crc32) = if self.total_number_entry > 0 {
            // 1. Finalize payload compressor stream (if any non-empty entries exist).
            let (data_offset, data_size, data_unpacksize, data_coder) =
                if let Some(payload_stream) = self.stream.take() {
                    let finished = payload_stream.finish()?;
                    self.temp_file = finished.temp_file;
                    (0u64, finished.total_out, finished.total_in, finished.coder)
                } else {
                    (
                        0u64,
                        0u64,
                        0u64,
                        CoderSpec {
                            codec: self.opt_compression,
                            props: Vec::new(),
                        },
                    )
                };

            // Build unified entry order: non-empty files, empty files, then deduplicated dirs.
            let mut all_files: Vec<&FileEntry> = Vec::with_capacity(self.total_number_entry);
            all_files.extend(self.nonempty_files.iter());
            all_files.extend(self.empty_files.iter());
            all_files.extend(self.dir_entries.values());

            // 2. Choose header compression matching 7z / C libarchive rules.
            let mut header_compression = match self.opt_compression {
                CODEC_LZMA2 | CODEC_COPY => self.opt_compression,
                _ => CODEC_LZMA,
            };
            if self.total_number_entry == 1 {
                header_compression = CODEC_COPY;
            }
            let header_level = self.opt_compression_level.clamp(0, 9);
            let header_dict = if matches!(header_compression, CODEC_LZMA | CODEC_LZMA2) {
                Some(self.estimate_header_dict_size(header_level))
            } else {
                None
            };

            let mut hdr_stream = CompressorStream::new(
                header_compression,
                header_level,
                header_dict,
                self.temp_file.take(),
                true,  // PRECODE_CRC32
                false, // not needed here
            )?;
            self.write_header_body(
                &mut hdr_stream,
                &all_files,
                data_offset,
                data_size,
                data_unpacksize,
                &data_coder,
            )?;
            let finished_hdr = hdr_stream.finish()?;
            self.temp_file = finished_hdr.temp_file;

            let mut hdr_offset = data_offset
                .checked_add(data_size)
                .ok_or_else(|| ArchiveError::fatal(ARCHIVE_ERRNO_MISC, "Header offset overflow"))?;
            let mut hdr_size = finished_hdr.total_out;
            let mut hdr_crc32 = finished_hdr.precode_crc32;
            let hdr_unpacksize = finished_hdr.total_in;

            // 3. Wrap compressed header in an uncompressed kEncodedHeader descriptor.
            if header_compression != CODEC_COPY {
                let mut enc_hdr_stream = CompressorStream::new(
                    CODEC_COPY,
                    0,
                    None,
                    self.temp_file.take(),
                    false,
                    true, // ENCODED_CRC32
                )?;
                enc_hdr_stream.write_encoded_u64(K_ENCODED_HEADER)?;
                Self::write_streams_info(
                    &mut enc_hdr_stream,
                    &StreamsInfoSpec {
                        offset: hdr_offset,
                        pack_size: hdr_size,
                        unpack_size: hdr_unpacksize,
                        coders: std::slice::from_ref(&finished_hdr.coder),
                        nonempty_files: &[],
                        substreams: false,
                        header_crc: hdr_crc32,
                    },
                )?;
                let finished_enc = enc_hdr_stream.finish()?;
                self.temp_file = finished_enc.temp_file;

                hdr_offset = hdr_offset.checked_add(hdr_size).ok_or_else(|| {
                    ArchiveError::fatal(ARCHIVE_ERRNO_MISC, "Header offset overflow")
                })?;
                hdr_size = finished_enc.total_out;
                hdr_crc32 = finished_enc.encoded_crc32;
            }

            (hdr_offset, hdr_size, hdr_crc32)
        } else {
            (0u64, 0u64, 0u32)
        };

        // 4. Emit the 32-byte 7-Zip StartHeader followed by the temp payload + header stream.
        let mut start_hdr = [0u8; 32];
        start_hdr[0..6].copy_from_slice(&SEVENZIP_SIGNATURE);
        start_hdr[6] = 0; // Major version
        start_hdr[7] = 3; // Minor version
        le64enc(&mut start_hdr[12..20], header_offset);
        le64enc(&mut start_hdr[20..28], header_size);
        le32enc(&mut start_hdr[28..32], header_crc32);
        let start_crc = crc32(&start_hdr[12..32]);
        le32enc(&mut start_hdr[8..12], start_crc);

        ctx.write_output(&start_hdr)?;

        if let Some(ref mut temp) = self.temp_file {
            let length = temp.bytes_written;
            if length > 0 {
                temp.copy_out(0, length, ctx)?;
            }
        }

        // Release temp file immediately upon completion.
        self.temp_file = None;
        Ok(ArchiveStatus::Ok)
    }

    fn cleanup(&mut self) -> ArchiveResult<()> {
        self.stream = None;
        self.temp_file = None;
        self.nonempty_files.clear();
        self.empty_files.clear();
        self.dir_entries.clear();
        self.cur_file_index = None;
        Ok(())
    }
}

/// Stateless factory for [`SevenZipWriter`].
#[derive(Debug, Default, Clone, Copy)]
pub struct SevenZipWriteFactory;

impl WriteFormatFactory for SevenZipWriteFactory {
    #[inline]
    fn name(&self) -> &'static str {
        "7zip"
    }

    #[inline]
    fn format_code(&self) -> FormatCode {
        FormatCode::SEVEN_ZIP
    }

    #[inline]
    fn create(&self) -> Box<dyn WriteFormat> {
        Box::new(SevenZipWriter::new())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::read::SevenZipReadFactory;
    use libarchive_core::endian::le64dec;
    use libarchive_engine::{ArchiveReader, ArchiveWriter};

    fn read_back(bytes: &[u8]) -> Vec<(ArchiveEntry, Vec<u8>)> {
        let mut reader = ArchiveReader::new();
        reader
            .set_format_from_factory(&SevenZipReadFactory)
            .unwrap();
        reader.open_memory(bytes).unwrap();
        let mut out = Vec::new();
        while let Some((entry, _)) = reader.next_header().unwrap() {
            let mut data = Vec::new();
            let mut buf = [0u8; 8192];
            loop {
                let n = reader.read_data(&mut buf).unwrap();
                if n == 0 {
                    break;
                }
                data.extend_from_slice(&buf[..n]);
            }
            out.push((entry, data));
        }
        out
    }

    fn write_archive(
        options: Option<&str>,
        items: &[(&ArchiveEntry, &[u8])],
    ) -> ArchiveResult<Vec<u8>> {
        let mut sink = Vec::new();
        let mut writer = ArchiveWriter::new();
        writer.set_format_from_factory(&SevenZipWriteFactory)?;
        if let Some(opts) = options {
            writer.set_options(Some(opts))?;
        }
        writer.open_vec(&mut sink)?;
        for (entry, payload) in items {
            writer.write_header(entry)?;
            if !payload.is_empty() {
                let written = writer.write_data(payload)?;
                assert_eq!(written, payload.len());
            }
            writer.finish_entry()?;
        }
        writer.close()?;
        drop(writer);
        Ok(sink)
    }

    fn make_reg(name: &str, mode: u32, size: usize) -> ArchiveEntry {
        let mut e = ArchiveEntry::new();
        e.set_pathname(name);
        e.set_filetype(AE_IFREG);
        e.set_mode(AE_IFREG | (mode & 0o7777));
        e.set_size(size as i64);
        e
    }

    fn make_dir(name: &str, mode: u32) -> ArchiveEntry {
        let mut e = ArchiveEntry::new();
        e.set_pathname(name);
        e.set_filetype(AE_IFDIR);
        e.set_mode(AE_IFDIR | (mode & 0o7777));
        e
    }

    fn make_symlink(name: &str, target: &str) -> ArchiveEntry {
        let mut e = ArchiveEntry::new();
        e.set_pathname(name);
        e.set_filetype(AE_IFLNK);
        e.set_mode(AE_IFLNK | 0o777);
        e.set_symlink(target);
        e
    }

    #[test]
    fn writer_factory_and_empty_archive() {
        let factory = SevenZipWriteFactory;
        assert_eq!(factory.name(), "7zip");
        assert_eq!(factory.format_code(), FormatCode::SEVEN_ZIP);

        let archive = write_archive(None, &[]).unwrap();
        assert_eq!(archive.len(), 32);
        assert_eq!(&archive[0..6], &SEVENZIP_SIGNATURE);
        assert_eq!(archive[6], 0);
        assert_eq!(archive[7], 3);
        assert_eq!(le64dec(&archive[12..20]), Some(0));
        assert_eq!(le64dec(&archive[20..28]), Some(0));
        assert_eq!(read_back(&archive).len(), 0);
    }

    #[test]
    fn roundtrip_all_seven_compression_methods_multi_entry() {
        let payload_a: Vec<u8> = (0..12_000)
            .map(|i| b"The quick brown fox jumps over the lazy dog 0123456789\n"[i % 55])
            .collect();
        let payload_b: Vec<u8> = (0..4096).map(|i| ((i * 37 + 13) & 0xFF) as u8).collect();

        let mut e1 = make_reg("alpha.txt", 0o644, payload_a.len());
        e1.set_mtime(1_700_000_000, 123_456_700);
        let mut e2 = make_reg("nested/beta.bin", 0o755, payload_b.len());
        e2.set_mtime(1_700_000_123, 987_654_300);
        let e3 = make_reg("empty.txt", 0o444, 0);
        let e4 = make_dir("nested", 0o755);

        let cases = [
            "compression=copy",
            "compression=store",
            "compression=deflate,compression-level=6",
            "compression=bzip2,compression-level=5",
            "compression=lzma1,compression-level=1",
            "compression=lzma2,compression-level=1",
            "compression=ppmd",
            "compression=zstd,compression-level=3,threads=2",
        ];

        for opts in cases {
            let archive = write_archive(
                Some(opts),
                &[(&e1, &payload_a), (&e2, &payload_b), (&e3, &[]), (&e4, &[])],
            )
            .unwrap_or_else(|err| panic!("write failed for `{opts}`: {err}"));

            let mut entries = read_back(&archive);
            assert_eq!(entries.len(), 4, "entry count mismatch for `{opts}`");

            assert_eq!(entries[0].0.pathname(), Some("alpha.txt"));
            assert_eq!(entries[0].0.mode(), AE_IFREG | 0o644);
            assert_eq!(entries[0].0.mtime(), 1_700_000_000);
            assert_eq!(entries[0].0.mtime_nsec(), 123_456_700);
            assert_eq!(entries[0].1, payload_a, "payload_a mismatch for `{opts}`");

            assert_eq!(entries[1].0.pathname(), Some("nested/beta.bin"));
            assert_eq!(entries[1].0.mode(), AE_IFREG | 0o755);
            assert_eq!(entries[1].0.mtime(), 1_700_000_123);
            assert_eq!(entries[1].0.mtime_nsec(), 987_654_300);
            assert_eq!(entries[1].1, payload_b, "payload_b mismatch for `{opts}`");

            assert_eq!(entries[2].0.pathname(), Some("empty.txt"));
            assert_eq!(entries[2].0.mode(), AE_IFREG | 0o444);
            assert_eq!(entries[2].0.fflags_text(), Some("rdonly"));
            assert_eq!(entries[2].0.size(), 0);
            assert!(entries[2].1.is_empty());

            assert_eq!(entries[3].0.pathname(), Some("nested/"));
            assert_eq!(entries[3].0.filetype(), AE_IFDIR);
            assert_eq!(entries[3].0.mode(), AE_IFDIR | 0o755);
        }
    }

    #[test]
    fn single_entry_uses_unencoded_header_and_multi_entry_uses_encoded_header() {
        let data = b"single entry payload";
        let e1 = make_reg("only.txt", 0o644, data.len());
        let single = write_archive(
            Some("compression=lzma1,compression-level=1"),
            &[(&e1, data)],
        )
        .unwrap();
        let next_hdr_off = le64dec(&single[12..20]).unwrap() as usize;
        // Single entry -> unencoded kHeader (0x01), matching 7z / C libarchive.
        assert_eq!(single[32 + next_hdr_off], K_HEADER as u8);
        let read_single = read_back(&single);
        assert_eq!(read_single.len(), 1);
        assert_eq!(read_single[0].1, data);

        let e2 = make_reg("second.txt", 0o644, data.len());
        let multi_lzma1 = write_archive(
            Some("compression=lzma1,compression-level=1"),
            &[(&e1, data), (&e2, data)],
        )
        .unwrap();
        let next_hdr_off_m = le64dec(&multi_lzma1[12..20]).unwrap() as usize;
        // Multiple entries with LZMA1 -> kEncodedHeader (0x17).
        assert_eq!(multi_lzma1[32 + next_hdr_off_m], K_ENCODED_HEADER as u8);
        assert_eq!(read_back(&multi_lzma1).len(), 2);

        let multi_copy =
            write_archive(Some("compression=copy"), &[(&e1, data), (&e2, data)]).unwrap();
        let next_hdr_off_c = le64dec(&multi_copy[12..20]).unwrap() as usize;
        // COPY keeps header unencoded (kHeader = 0x01).
        assert_eq!(multi_copy[32 + next_hdr_off_c], K_HEADER as u8);
        assert_eq!(read_back(&multi_copy).len(), 2);
    }

    #[test]
    fn utf16le_filenames_timestamps_symlinks_and_dir_dedup() {
        let mut e_unicode = make_reg("日本語/alpha_🚀.txt", 0o600, 5);
        e_unicode.set_mtime(1_650_000_000, 500_000_100);
        e_unicode.set_ctime(1_650_000_001, 200_000_200);
        e_unicode.set_atime(1_650_000_002, 300_000_300);

        // Partial timestamps: only mtime set on this entry.
        let mut e_partial = make_reg("partial_time.txt", 0o644, 3);
        e_partial.set_mtime(1_650_000_010, 0);

        let e_sym = make_symlink("link_to_unicode", "日本語/alpha_🚀.txt");
        let e_dir1 = make_dir("dir_b", 0o755);
        let e_dir2 = make_dir("a", 0o700);
        let e_dir_dup = make_dir("dir_b", 0o755);

        let archive = write_archive(
            Some("compression=lzma2,compression-level=1"),
            &[
                (&e_unicode, b"hello"),
                (&e_partial, b"xyz"),
                (&e_sym, &[]),
                (&e_dir1, &[]),
                (&e_dir2, &[]),
                (&e_dir_dup, &[]),
            ],
        )
        .unwrap();

        let entries = read_back(&archive);
        // Duplicate "dir_b" was deduplicated -> 5 entries total.
        assert_eq!(entries.len(), 5);

        assert_eq!(entries[0].0.pathname(), Some("日本語/alpha_🚀.txt"));
        assert_eq!(entries[0].0.mtime(), 1_650_000_000);
        assert_eq!(entries[0].0.mtime_nsec(), 500_000_100);
        assert_eq!(entries[0].0.ctime(), 1_650_000_001);
        assert_eq!(entries[0].0.ctime_nsec(), 200_000_200);
        assert_eq!(entries[0].0.atime(), 1_650_000_002);
        assert_eq!(entries[0].0.atime_nsec(), 300_000_300);
        assert_eq!(entries[0].1, b"hello");

        assert_eq!(entries[1].0.pathname(), Some("partial_time.txt"));
        assert!(entries[1].0.mtime_is_set());
        assert!(!entries[1].0.ctime_is_set());
        assert!(!entries[1].0.atime_is_set());
        assert_eq!(entries[1].1, b"xyz");

        assert_eq!(entries[2].0.pathname(), Some("link_to_unicode"));
        assert_eq!(entries[2].0.filetype(), AE_IFLNK);
        assert_eq!(entries[2].0.symlink(), Some("日本語/alpha_🚀.txt"));

        // Directories sorted by UTF-16LE length first ("a" len 2 before "dir_b" len 10).
        assert_eq!(entries[3].0.pathname(), Some("a/"));
        assert_eq!(entries[3].0.filetype(), AE_IFDIR);
        assert_eq!(entries[3].0.mode(), AE_IFDIR | 0o700);
        assert_eq!(entries[4].0.pathname(), Some("dir_b/"));
        assert_eq!(entries[4].0.filetype(), AE_IFDIR);
    }

    #[test]
    fn empty_entries_only_and_short_write_zero_padding() {
        // Archive containing only empty files and directories (no MainStreamsInfo).
        let d = make_dir("onlydir", 0o755);
        let z = make_reg("onlydir/zero.txt", 0o644, 0);
        let only_empty = write_archive(
            Some("compression=lzma1,compression-level=1"),
            &[(&d, &[]), (&z, &[])],
        )
        .unwrap();
        let read_empty = read_back(&only_empty);
        assert_eq!(read_empty.len(), 2);
        assert_eq!(read_empty[0].0.pathname(), Some("onlydir/zero.txt"));
        assert_eq!(read_empty[0].0.filetype(), AE_IFREG);
        assert_eq!(read_empty[1].0.pathname(), Some("onlydir/"));
        assert_eq!(read_empty[1].0.filetype(), AE_IFDIR);

        // Short write_data: entry declares 10 bytes, caller writes 4 -> 6 zero bytes padded.
        // Also test over-write capping on a second entry.
        let mut sink = Vec::new();
        let mut writer = ArchiveWriter::new();
        writer
            .set_format_from_factory(&SevenZipWriteFactory)
            .unwrap();
        writer.set_options(Some("compression=deflate")).unwrap();
        writer.open_vec(&mut sink).unwrap();
        let e = make_reg("padded.bin", 0o644, 10);
        writer.write_header(&e).unwrap();
        assert_eq!(writer.write_data(b"ABCD").unwrap(), 4);
        writer.finish_entry().unwrap();

        let e2 = make_reg("capped.bin", 0o644, 4);
        writer.write_header(&e2).unwrap();
        assert_eq!(writer.write_data(b"12345678").unwrap(), 4);
        writer.finish_entry().unwrap();
        writer.close().unwrap();
        drop(writer);

        let entries = read_back(&sink);
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].1, b"ABCD\0\0\0\0\0\0");
        assert_eq!(entries[1].1, b"1234");
    }

    #[test]
    fn option_validation_and_error_cases() {
        let mut writer = ArchiveWriter::new();
        writer
            .set_format_from_factory(&SevenZipWriteFactory)
            .unwrap();

        // Invalid compression name (explicit module preserves format error).
        let err = writer
            .set_options(Some("7zip:compression=bogus"))
            .unwrap_err();
        assert!(err.message().contains("Unknown compression name"));

        // Missing compression-level argument.
        assert!(writer.set_options(Some("7zip:compression-level=")).is_err());
        // Non-numeric compression-level.
        assert!(writer
            .set_options(Some("7zip:compression-level=abc"))
            .is_err());
        // Out-of-range compression-level (> 22).
        assert!(writer
            .set_options(Some("7zip:compression-level=99"))
            .is_err());
        // Unknown option rejected.
        assert!(writer.set_options(Some("7zip:nonexistent=1")).is_err());

        // Valid zstd level 15 rejected when paired with deflate on first non-empty entry.
        let e = make_reg("a.txt", 0o644, 4);
        let res = write_archive(
            Some("compression=deflate,compression-level=15"),
            &[(&e, b"test")],
        );
        assert!(res.is_err());
        assert!(res.unwrap_err().message().contains("out of range 0-9"));

        // Negative zstd level works for zstd.
        let zstd_neg = write_archive(
            Some("compression=zstd,compression-level=-3"),
            &[(&e, b"test")],
        )
        .unwrap();
        assert_eq!(read_back(&zstd_neg)[0].1, b"test");

        // threads=0 resolves to available parallelism cleanly.
        let t0 = write_archive(Some("compression=copy,threads=0"), &[(&e, b"test")]).unwrap();
        assert_eq!(read_back(&t0)[0].1, b"test");

        // Symlink without target fails cleanly (ARCHIVE_FAILED).
        let mut bad_sym = ArchiveEntry::new();
        bad_sym.set_pathname("broken_link");
        bad_sym.set_filetype(AE_IFLNK);
        bad_sym.set_mode(AE_IFLNK | 0o777);
        let err = write_archive(Some("compression=copy"), &[(&bad_sym, &[])]).unwrap_err();
        assert!(err
            .message()
            .contains("symlink path could not be converted to UTF-8"));

        // Invalid UTF-8 pathname emits ArchiveStatus::Warn while still archiving.
        let mut sink = Vec::new();
        let mut w = ArchiveWriter::new();
        w.set_format_from_factory(&SevenZipWriteFactory).unwrap();
        w.set_options(Some("compression=copy")).unwrap();
        w.open_vec(&mut sink).unwrap();
        let mut bad_name = ArchiveEntry::new();
        bad_name.set_pathname_bytes(b"bad\xFFname.txt");
        bad_name.set_filetype(AE_IFREG);
        bad_name.set_mode(AE_IFREG | 0o644);
        bad_name.set_size(2);
        let status = w.write_header(&bad_name).unwrap();
        assert_eq!(status, ArchiveStatus::Warn);
        w.write_data(b"ok").unwrap();
        w.finish_entry().unwrap();
        w.close().unwrap();
        drop(w);
        assert_eq!(read_back(&sink)[0].1, b"ok");
    }

    #[test]
    fn streaming_multi_buffer_temp_file_roundtrip() {
        // Exceeds STREAM_BUF_SIZE (60 KiB) and INLINE_PACK_LIMIT (256 KiB) with
        // pseudo-random incompressible data so both temp-file multi-flush and
        // streaming reader paths are exercised end-to-end.
        let mut state: u64 = 0x1234_5678_9ABC_DEF0;
        let big: Vec<u8> = (0..320 * 1024)
            .map(|_| {
                state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
                (state >> 33) as u8
            })
            .collect();
        let e1 = make_reg("chunk1.bin", 0o644, 160 * 1024);
        let e2 = make_reg("chunk2.bin", 0o644, 160 * 1024);

        for opts in ["compression=copy", "compression=zstd,compression-level=1"] {
            let archive = write_archive(
                Some(opts),
                &[(&e1, &big[..160 * 1024]), (&e2, &big[160 * 1024..])],
            )
            .unwrap();
            let got = read_back(&archive);
            assert_eq!(got.len(), 2, "opts={opts}");
            assert_eq!(got[0].1, &big[..160 * 1024], "opts={opts}");
            assert_eq!(got[1].1, &big[160 * 1024..], "opts={opts}");
        }
    }

    #[test]
    fn encode_uint64_boundary_values() {
        let cases: &[(u64, &[u8])] = &[
            (0x00, &[0x00]),
            (0x7F, &[0x7F]),
            (0x80, &[0x80, 0x80]),
            (0x3FFF, &[0xBF, 0xFF]),
            (0x4000, &[0xC0, 0x00, 0x40]),
            (
                u64::MAX,
                &[0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF],
            ),
        ];
        for &(val, expected) in cases {
            let (buf, len) = encode_uint64(val);
            assert_eq!(&buf[..len], expected, "val={val:#x}");
        }
    }
}
