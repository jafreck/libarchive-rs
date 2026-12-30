//! Streaming 7-Zip (`.7z`) [`ReadFormat`] implementation in 100% safe Rust.
//!
//! Mirrors `libarchive/archive_read_support_format_7zip.c`:
//! - Automatic bidding (`48`) for raw `.7z` archives and PE/ELF SFX archives.
//! - Primary codecs: Copy, raw DEFLATE, BZip2, LZMA1, LZMA2, PPMd7, and Zstd.
//! - Secondary filters: Byte Delta, single-stream BCJ (`x86`, `ARM`, `ARM-Thumb`,
//!   `ARM64`, `IA-64`, `PowerPC`, `SPARC`, `RISC-V`), and multi-stream `BCJ2`.
//! - Encoded headers, solid folders, list-mode lazy skipping, UTF-16LE pathnames,
//!   UTF-8 symlinks, NTFS nanosecond timestamps, Windows/Unix attributes & fflags,
//!   CRC-32 verification, encryption detection, and strict allocation bounds.

use std::io::{self, Cursor, Read};
use std::sync::mpsc::{self, Receiver, SyncSender};
use std::thread::{self, JoinHandle};

use libarchive_core::codes::{EncryptionStatus, FormatCode, ReadFormatCaps};
use libarchive_core::endian::{be16dec, be32dec, be64dec, le16dec, le32dec, le64dec};
use libarchive_core::error::{
    ArchiveError, ArchiveResult, ArchiveStatus, ARCHIVE_ERRNO_FILE_FORMAT, ARCHIVE_ERRNO_MISC,
};
use libarchive_core::string::StringConv;
use libarchive_core::time::ntfs_to_unix;
use libarchive_crypto::{crc32, crc32_update};
use libarchive_engine::{
    ReadContext, ReadDataStatus, ReadFormat, ReadFormatFactory, ReadStream, SeekWhence,
};
use libarchive_entry::{ArchiveEntry, AE_IFDIR, AE_IFLNK, AE_IFMT, AE_IFREG};
use libarchive_filters::{
    decode_lzma2_dict_size, Bzip2Decoder, InflateState, Lzma1Props, RawLzma1Decoder,
    RawLzma2Decoder, ZstdDecoder,
};
use libarchive_ppmd::{
    ByteIn, Ppmd7, Ppmd7zRangeDec, PPMD7_MAX_MEM_SIZE, PPMD7_MAX_ORDER, PPMD7_MIN_MEM_SIZE,
    PPMD7_MIN_ORDER,
};

use crate::bcj::{
    compressor_name, decode_codec_id, is_crypto_codec, is_supported_filter, Bcj2Decoder,
    BcjDecoder, DeltaDecoder, CODEC_BZ2, CODEC_COPY, CODEC_DEFLATE, CODEC_DELTA, CODEC_LZMA,
    CODEC_LZMA2, CODEC_PPMD, CODEC_X86_BCJ2, CODEC_ZSTD,
};

// ---------------------------------------------------------------------------
// Constants & Security Bounds
// ---------------------------------------------------------------------------

/// 6-byte 7-Zip archive magic signature (`"7z\xBC\xAF\x27\x1C"`).
pub const SEVENZIP_SIGNATURE: [u8; 6] = [b'7', b'z', 0xBC, 0xAF, 0x27, 0x1C];

const SFX_MIN_ADDR: u64 = 0x2_7000;
const SFX_MAX_ADDR: u64 = 0x8_0000;
const SFX_MAX_OFFSET: u64 = SFX_MAX_ADDR - SFX_MIN_ADDR;
const SFX_MAX_SEEK: u64 = 0x80_0000;

/// PE header offsets.
const PE_DOS_HDR_LEN: usize = 0x40;
const PE_DOS_HDR_ELFANEW_OFFSET: usize = 0x3C;
const PE_COFF_HDR_LEN: usize = 0x18;
const PE_COFF_HDR_SEC_CNT_OFFSET: usize = 0x06;
const PE_COFF_HDR_OPT_SZ_OFFSET: usize = 0x14;
const PE_SEC_HDR_LEN: usize = 0x28;
const PE_SEC_HDR_RAW_SZ_OFFSET: usize = 0x10;
const PE_SEC_HDR_RAW_ADDR_OFFSET: usize = 0x14;

/// ELF header offsets.
const ELF_HDR_MIN_LEN: usize = 0x40;
const ELF_HDR_EI_CLASS_OFFSET: usize = 0x04;
const ELF_HDR_EI_DATA_OFFSET: usize = 0x05;

/// Maximum PPMd7 model size (576 MiB, matching `MAX_DECODER_SIZE`).
const MAX_DECODER_SIZE: u32 = 576 * 1024 * 1024;
/// Maximum LZMA1/LZMA2 dictionary size (1 GiB).
const MAX_LZMA_DICT_SIZE: u32 = 1u32 << 30;
/// Maximum LZMA1/LZMA2 memory limit in KiB (1 GiB).
const MAX_LZMA_MEMLIMIT_KB: u32 = 1024 * 1024;
/// Maximum entry/stream/folder count (`UMAX_ENTRY`).
const UMAX_ENTRY: usize = 100_000_000;
/// Maximum single `read_data` chunk size (16 MiB).
const MAX_READ: usize = 16 * 1024 * 1024;
/// Maximum symlink target length (1 MiB).
const MAX_SYMLINK_SIZE: u64 = 1024 * 1024;
/// Maximum total memory for a single BCJ2 sub-stream (256 MiB).
const MAX_BCJ2_SUBSTREAM_BYTES: usize = 256 * 1024 * 1024;
/// Maximum `kName` table allocation (256 MiB).
const MAX_NAMES_BYTES: usize = 256 * 1024 * 1024;
/// Streaming uncompressed chunk buffer size (64 KiB).
const UBUFF_SIZE: usize = 64 * 1024;
/// Temporary main-stream decode buffer size for BCJ2 (32 KiB).
const BCJ2_TMP_BUF_SIZE: usize = 32 * 1024;
/// Compressed input buffer size for inline sans-I/O codecs (16 KiB).
const INPUT_BUF_SIZE: usize = 16 * 1024;
/// Pack streams up to this size decode inline without spawning a streaming worker.
const INLINE_PACK_LIMIT: u64 = 256 * 1024;

// 7-Zip header property IDs.
const K_END: u8 = 0x00;
const K_HEADER: u8 = 0x01;
const K_ARCHIVE_PROPERTIES: u8 = 0x02;
const K_MAIN_STREAMS_INFO: u8 = 0x04;
const K_FILES_INFO: u8 = 0x05;
const K_PACK_INFO: u8 = 0x06;
const K_UNPACK_INFO: u8 = 0x07;
const K_SUB_STREAMS_INFO: u8 = 0x08;
const K_SIZE: u8 = 0x09;
const K_CRC: u8 = 0x0A;
const K_FOLDER: u8 = 0x0B;
const K_CODERS_UNPACK_SIZE: u8 = 0x0C;
const K_NUM_UNPACK_STREAM: u8 = 0x0D;
const K_EMPTY_STREAM: u8 = 0x0E;
const K_EMPTY_FILE: u8 = 0x0F;
const K_ANTI: u8 = 0x10;
const K_NAME: u8 = 0x11;
const K_CTIME: u8 = 0x12;
const K_ATIME: u8 = 0x13;
const K_MTIME: u8 = 0x14;
const K_ATTRIBUTES: u8 = 0x15;
const K_ENCODED_HEADER: u8 = 0x17;
const K_DUMMY: u8 = 0x19;

// Windows file attribute flags.
const FILE_ATTRIBUTE_READONLY: u32 = 0x0000_0001;
const FILE_ATTRIBUTE_HIDDEN: u32 = 0x0000_0002;
const FILE_ATTRIBUTE_SYSTEM: u32 = 0x0000_0004;
const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x0000_0010;
const FILE_ATTRIBUTE_UNIX_EXTENSION: u32 = 0x0000_8000;

// Entry flags.
const MTIME_IS_SET: u32 = 1 << 0;
const ATIME_IS_SET: u32 = 1 << 1;
const CTIME_IS_SET: u32 = 1 << 2;
const CRC32_IS_SET: u32 = 1 << 3;
const HAS_STREAM: u32 = 1 << 4;

// ---------------------------------------------------------------------------
// 7-Zip Metadata Structures
// ---------------------------------------------------------------------------

#[derive(Debug, Default, Clone)]
struct Digests {
    defined: Vec<bool>,
    digests: Vec<u32>,
}

#[derive(Debug, Default, Clone)]
struct Coder {
    codec: u64,
    properties: Vec<u8>,
}

#[derive(Debug, Default, Clone, Copy)]
struct BindPair {
    in_index: usize,
    out_index: usize,
}

#[derive(Debug, Default, Clone)]
struct Folder {
    coders: Vec<Coder>,
    bind_pairs: Vec<BindPair>,
    num_packed_streams: usize,
    num_in_streams: usize,
    num_out_streams: usize,
    unpack_sizes: Vec<u64>,
    digest_defined: bool,
    digest: u32,
    num_unpack_streams: usize,
    pack_index: usize,
    skipped_bytes: u64,
}

impl Folder {
    fn uncompressed_size(&self) -> u64 {
        for n in (0..self.num_out_streams).rev() {
            if !self.bind_pairs.iter().any(|bp| bp.out_index == n) {
                return self.unpack_sizes.get(n).copied().unwrap_or(0);
            }
        }
        0
    }
}

#[derive(Debug, Default, Clone)]
struct PackInfo {
    pos: u64,
    num_pack_streams: usize,
    sizes: Vec<u64>,
    positions: Vec<u64>,
}

#[derive(Debug, Default, Clone)]
struct CodersInfo {
    folders: Vec<Folder>,
}

#[derive(Debug, Default, Clone)]
struct SubStreamsInfo {
    unpack_streams: usize,
    unpack_sizes: Vec<u64>,
    digests_defined: Vec<bool>,
    digests: Vec<u32>,
}

#[derive(Debug, Default, Clone)]
struct StreamsInfo {
    pi: PackInfo,
    ci: CodersInfo,
    ss: SubStreamsInfo,
}

#[derive(Debug, Default)]
struct HeaderParseScratch {
    empty_stream_bools: Option<Vec<bool>>,
    empty_file_bools: Option<Vec<bool>>,
    anti_bools: Option<Vec<bool>>,
}

#[derive(Debug, Default, Clone)]
struct SevenZipEntry {
    utf16name: Option<Vec<u8>>,
    folder_index: Option<usize>,
    ss_index: Option<usize>,
    flg: u32,
    mtime: i64,
    atime: i64,
    ctime: i64,
    mtime_ns: u32,
    atime_ns: u32,
    ctime_ns: u32,
    mode: u32,
    attr: u32,
}

// ---------------------------------------------------------------------------
// Streaming Codec Drivers (100% Safe, O(1) Memory)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
enum ReaderCodecSpec {
    Lzma1 {
        props: Lzma1Props,
        uncompressed_size: u64,
    },
    Lzma2 {
        dict_size: u32,
    },
    Bzip2,
    Zstd,
}

impl ReaderCodecSpec {
    fn build<R: Read + Send + 'static>(&self, reader: R) -> ArchiveResult<Box<dyn Read + Send>> {
        match *self {
            Self::Lzma1 {
                props,
                uncompressed_size,
            } => {
                let dec = RawLzma1Decoder::new(
                    reader,
                    props,
                    Some(uncompressed_size),
                    MAX_LZMA_MEMLIMIT_KB,
                )?;
                Ok(Box::new(dec))
            }
            Self::Lzma2 { dict_size } => {
                let dec = RawLzma2Decoder::new(reader, dict_size, MAX_LZMA_MEMLIMIT_KB)?;
                Ok(Box::new(dec))
            }
            Self::Bzip2 => Ok(Box::new(Bzip2Decoder::new(reader))),
            Self::Zstd => Ok(Box::new(ZstdDecoder::new(reader))),
        }
    }
}

fn map_reader_io_error(err: io::Error) -> ArchiveError {
    if let Some(aerr) = err.get_ref().and_then(|e| e.downcast_ref::<ArchiveError>()) {
        return aerr.clone();
    }
    ArchiveError::failed(
        ARCHIVE_ERRNO_MISC,
        format!("7-Zip decompression failed: {err}"),
    )
}

enum WorkerEvent {
    NeedInput(usize),
    Output(Vec<u8>),
    Error(ArchiveError),
}

struct ChannelByteReader {
    in_rx: Receiver<Vec<u8>>,
    evt_tx: SyncSender<WorkerEvent>,
    buf: Vec<u8>,
    pos: usize,
    eof: bool,
}

impl ChannelByteReader {
    fn new(in_rx: Receiver<Vec<u8>>, evt_tx: SyncSender<WorkerEvent>) -> Self {
        Self {
            in_rx,
            evt_tx,
            buf: Vec::new(),
            pos: 0,
            eof: false,
        }
    }
}

impl Read for ChannelByteReader {
    fn read(&mut self, dst: &mut [u8]) -> io::Result<usize> {
        if dst.is_empty() {
            return Ok(0);
        }
        if self.pos < self.buf.len() {
            let n = dst.len().min(self.buf.len() - self.pos);
            dst[..n].copy_from_slice(&self.buf[self.pos..self.pos + n]);
            self.pos += n;
            return Ok(n);
        }
        if self.eof {
            return Ok(0);
        }

        let want = dst.len().clamp(1, UBUFF_SIZE);
        if self.evt_tx.send(WorkerEvent::NeedInput(want)).is_err() {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "decompression cancelled",
            ));
        }
        match self.in_rx.recv() {
            Ok(chunk) => {
                if chunk.is_empty() {
                    self.eof = true;
                    return Ok(0);
                }
                let n = dst.len().min(chunk.len());
                dst[..n].copy_from_slice(&chunk[..n]);
                self.buf = chunk;
                self.pos = n;
                Ok(n)
            }
            Err(_) => Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "decompression cancelled",
            )),
        }
    }
}

struct StreamingDecoderWorker {
    cmd_tx: Option<SyncSender<usize>>,
    in_tx: Option<SyncSender<Vec<u8>>>,
    evt_rx: Receiver<WorkerEvent>,
    handle: Option<JoinHandle<()>>,
    eof: bool,
}

impl StreamingDecoderWorker {
    fn spawn(spec: ReaderCodecSpec) -> ArchiveResult<Self> {
        let (cmd_tx, cmd_rx) = mpsc::sync_channel::<usize>(1);
        let (in_tx, in_rx) = mpsc::sync_channel::<Vec<u8>>(1);
        let (evt_tx, evt_rx) = mpsc::sync_channel::<WorkerEvent>(1);

        let handle = thread::Builder::new()
            .name("7z-decode".to_owned())
            .spawn(move || {
                let mut req_len = match cmd_rx.recv() {
                    Ok(n) => n,
                    Err(_) => return,
                };

                let reader = ChannelByteReader::new(in_rx, evt_tx.clone());
                let mut decoder = match spec.build(reader) {
                    Ok(dec) => dec,
                    Err(err) => {
                        let _ = evt_tx.send(WorkerEvent::Error(err));
                        return;
                    }
                };

                loop {
                    let mut out = vec![0u8; req_len.clamp(1, UBUFF_SIZE)];
                    match decoder.read(&mut out) {
                        Ok(0) => {
                            let _ = evt_tx.send(WorkerEvent::Output(Vec::new()));
                            break;
                        }
                        Ok(n) => {
                            out.truncate(n);
                            if evt_tx.send(WorkerEvent::Output(out)).is_err() {
                                break;
                            }
                        }
                        Err(err) => {
                            let _ = evt_tx.send(WorkerEvent::Error(map_reader_io_error(err)));
                            break;
                        }
                    }

                    req_len = match cmd_rx.recv() {
                        Ok(n) => n,
                        Err(_) => break,
                    };
                }
            })
            .map_err(|err| {
                ArchiveError::fatal(
                    ARCHIVE_ERRNO_MISC,
                    format!("Failed to spawn 7-Zip decompression worker: {err}"),
                )
            })?;

        Ok(Self {
            cmd_tx: Some(cmd_tx),
            in_tx: Some(in_tx),
            evt_rx,
            handle: Some(handle),
            eof: false,
        })
    }

    fn read_chunk(
        &mut self,
        ctx: &mut ReadContext<'_>,
        pack_remaining: &mut u64,
        stream_offset: &mut u64,
        max_len: usize,
    ) -> ArchiveResult<Vec<u8>> {
        if self.eof {
            return Ok(Vec::new());
        }
        let Some(cmd_tx) = self.cmd_tx.as_ref() else {
            self.eof = true;
            return Ok(Vec::new());
        };
        if cmd_tx.send(max_len.clamp(1, UBUFF_SIZE)).is_err() {
            self.eof = true;
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_MISC,
                "Decompression worker terminated unexpectedly",
            ));
        }

        loop {
            match self.evt_rx.recv() {
                Ok(WorkerEvent::NeedInput(want)) => {
                    let take = usize::try_from((*pack_remaining).min(want as u64)).unwrap_or(want);
                    let mut chunk = if take == 0 {
                        Vec::new()
                    } else {
                        let mut buf = vec![0u8; take];
                        let n = ctx.read_into(&mut buf)?;
                        buf.truncate(n);
                        *pack_remaining -= n as u64;
                        *stream_offset = stream_offset.saturating_add(n as u64);
                        buf
                    };
                    if let Some(in_tx) = self.in_tx.as_ref() {
                        if in_tx.send(std::mem::take(&mut chunk)).is_err() {
                            self.eof = true;
                            return Err(ArchiveError::fatal(
                                ARCHIVE_ERRNO_MISC,
                                "Decompression worker terminated unexpectedly",
                            ));
                        }
                    }
                }
                Ok(WorkerEvent::Output(data)) => {
                    if data.is_empty() {
                        self.eof = true;
                    }
                    return Ok(data);
                }
                Ok(WorkerEvent::Error(err)) => {
                    self.eof = true;
                    return Err(err);
                }
                Err(_) => {
                    self.eof = true;
                    return Err(ArchiveError::fatal(
                        ARCHIVE_ERRNO_MISC,
                        "Decompression worker terminated unexpectedly",
                    ));
                }
            }
        }
    }
}

impl Drop for StreamingDecoderWorker {
    fn drop(&mut self) {
        self.cmd_tx.take();
        self.in_tx.take();
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

enum ReaderDriver {
    Pending(ReaderCodecSpec),
    Inline(Box<dyn Read + Send>),
    Streaming(StreamingDecoderWorker),
    Eof,
}

impl ReaderDriver {
    fn read_into(
        &mut self,
        ctx: &mut ReadContext<'_>,
        pack_remaining: &mut u64,
        stream_offset: &mut u64,
        out: &mut [u8],
    ) -> ArchiveResult<(usize, bool)> {
        if out.is_empty() {
            return Ok((0, false));
        }

        if let Self::Pending(spec) = self {
            let spec = spec.clone();
            if *pack_remaining <= INLINE_PACK_LIMIT {
                let mut raw = Vec::new();
                let target = usize::try_from(*pack_remaining).unwrap_or(0);
                raw.try_reserve_exact(target).map_err(|_| {
                    ArchiveError::fatal(ARCHIVE_ERRNO_MISC, "No memory for 7-Zip decompression")
                })?;
                raw.resize(target, 0);
                let mut filled = 0usize;
                while filled < target {
                    let n = ctx.read_into(&mut raw[filled..])?;
                    if n == 0 {
                        break;
                    }
                    filled += n;
                    *pack_remaining -= n as u64;
                    *stream_offset = stream_offset.saturating_add(n as u64);
                }
                raw.truncate(filled);
                let dec = spec.build(Cursor::new(raw))?;
                *self = Self::Inline(dec);
            } else {
                let worker = StreamingDecoderWorker::spawn(spec)?;
                *self = Self::Streaming(worker);
            }
        }

        match self {
            Self::Inline(dec) => match dec.read(out) {
                Ok(0) => {
                    *self = Self::Eof;
                    Ok((0, true))
                }
                Ok(n) => Ok((n, false)),
                Err(err) => Err(map_reader_io_error(err)),
            },
            Self::Streaming(worker) => {
                let chunk = worker.read_chunk(ctx, pack_remaining, stream_offset, out.len())?;
                if chunk.is_empty() {
                    *self = Self::Eof;
                    Ok((0, true))
                } else {
                    let n = chunk.len().min(out.len());
                    out[..n].copy_from_slice(&chunk[..n]);
                    Ok((n, false))
                }
            }
            Self::Eof => Ok((0, true)),
            Self::Pending(_) => unreachable!(),
        }
    }
}

struct PpmdContextByteIn<'a, 'b> {
    ctx: &'a mut ReadContext<'b>,
    in_buf: &'a mut [u8],
    in_pos: &'a mut usize,
    in_len: &'a mut usize,
    pack_remaining: &'a mut u64,
    stream_offset: &'a mut u64,
    overconsumed: bool,
    io_err: Option<ArchiveError>,
}

impl ByteIn for PpmdContextByteIn<'_, '_> {
    fn read_byte(&mut self) -> u8 {
        if *self.in_pos < *self.in_len {
            let b = self.in_buf[*self.in_pos];
            *self.in_pos += 1;
            return b;
        }
        if self.overconsumed || self.io_err.is_some() {
            return 0;
        }
        if *self.pack_remaining == 0 {
            self.overconsumed = true;
            return 0;
        }
        let want = usize::try_from((*self.pack_remaining).min(self.in_buf.len() as u64))
            .unwrap_or(self.in_buf.len());
        match self.ctx.read_into(&mut self.in_buf[..want]) {
            Ok(0) => {
                self.overconsumed = true;
                0
            }
            Ok(n) => {
                *self.pack_remaining -= n as u64;
                *self.stream_offset = self.stream_offset.saturating_add(n as u64);
                *self.in_pos = 1;
                *self.in_len = n;
                self.in_buf[0]
            }
            Err(err) => {
                self.io_err = Some(err);
                0
            }
        }
    }
}

enum PrimaryCodec {
    Copy,
    Deflate {
        inflate: InflateState,
        in_buf: Vec<u8>,
        in_pos: usize,
        in_len: usize,
        eof: bool,
    },
    Ppmd7 {
        model: Box<Ppmd7>,
        rc: Ppmd7zRangeDec,
        initialized: bool,
        failed: bool,
        in_buf: Vec<u8>,
        in_pos: usize,
        in_len: usize,
    },
    Reader(ReaderDriver),
}

impl PrimaryCodec {
    fn decode(
        &mut self,
        ctx: &mut ReadContext<'_>,
        pack_remaining: &mut u64,
        stream_offset: &mut u64,
        out: &mut [u8],
        raw_out_remaining: u64,
    ) -> ArchiveResult<(usize, bool)> {
        let cap = usize::try_from(raw_out_remaining.min(out.len() as u64)).unwrap_or(out.len());
        if cap == 0 {
            return Ok((0, true));
        }
        let out_slice = &mut out[..cap];

        match self {
            Self::Copy => {
                if *pack_remaining == 0 {
                    return Ok((0, true));
                }
                let want = usize::try_from((*pack_remaining).min(out_slice.len() as u64))
                    .unwrap_or(out_slice.len());
                let n = ctx.read_into(&mut out_slice[..want])?;
                if n == 0 {
                    return Err(ArchiveError::file_format("Truncated 7-Zip file body"));
                }
                *pack_remaining -= n as u64;
                *stream_offset = stream_offset.saturating_add(n as u64);
                Ok((n, *pack_remaining == 0))
            }
            Self::Deflate {
                inflate,
                in_buf,
                in_pos,
                in_len,
                eof,
            } => {
                if *eof {
                    return Ok((0, true));
                }
                let mut produced = 0usize;
                while produced < out_slice.len() {
                    if *in_pos == *in_len && *pack_remaining > 0 {
                        let want = usize::try_from((*pack_remaining).min(in_buf.len() as u64))
                            .unwrap_or(in_buf.len());
                        let n = ctx.read_into(&mut in_buf[..want])?;
                        if n == 0 {
                            return Err(ArchiveError::file_format("Truncated 7-Zip file body"));
                        }
                        *pack_remaining -= n as u64;
                        *stream_offset = stream_offset.saturating_add(n as u64);
                        *in_pos = 0;
                        *in_len = n;
                    }
                    let finish = *pack_remaining == 0 && *in_pos == *in_len;
                    let step = inflate
                        .decompress(
                            &in_buf[*in_pos..*in_len],
                            &mut out_slice[produced..],
                            finish,
                        )
                        .map_err(|err| err.with_status(ArchiveStatus::Failed))?;
                    *in_pos += step.consumed;
                    produced += step.produced;
                    if step.finished {
                        *eof = true;
                        break;
                    }
                    if step.consumed == 0 && step.produced == 0 {
                        if *pack_remaining == 0 {
                            *eof = true;
                        }
                        break;
                    }
                }
                Ok((produced, *eof))
            }
            Self::Ppmd7 {
                model,
                rc,
                initialized,
                failed,
                in_buf,
                in_pos,
                in_len,
            } => {
                if *failed {
                    return Err(ArchiveError::failed(
                        ARCHIVE_ERRNO_MISC,
                        "Decompression internal error",
                    ));
                }
                let mut byte_in = PpmdContextByteIn {
                    ctx,
                    in_buf,
                    in_pos,
                    in_len,
                    pack_remaining,
                    stream_offset,
                    overconsumed: false,
                    io_err: None,
                };
                if !*initialized {
                    if rc.init(&mut byte_in).is_err() {
                        *failed = true;
                        if let Some(err) = byte_in.io_err {
                            return Err(err);
                        }
                        if byte_in.overconsumed {
                            return Err(ArchiveError::file_format("Truncated 7z file data"));
                        }
                        return Err(ArchiveError::failed(
                            ARCHIVE_ERRNO_MISC,
                            "Failed to initialize PPMd range decoder",
                        ));
                    }
                    if let Some(err) = byte_in.io_err {
                        *failed = true;
                        return Err(err);
                    }
                    if byte_in.overconsumed {
                        *failed = true;
                        return Err(ArchiveError::file_format("Truncated 7z file data"));
                    }
                    *initialized = true;
                }

                let mut produced = 0usize;
                let mut hit_eof = false;
                while produced < out_slice.len() {
                    match model.decode_symbol(rc, &mut byte_in) {
                        Ok(Some(sym)) => {
                            if let Some(err) = byte_in.io_err {
                                *failed = true;
                                return Err(err);
                            }
                            if byte_in.overconsumed {
                                *failed = true;
                                return Err(ArchiveError::file_format("Truncated 7z file data"));
                            }
                            out_slice[produced] = sym;
                            produced += 1;
                        }
                        Ok(None) => {
                            hit_eof = true;
                            break;
                        }
                        Err(_) => {
                            *failed = true;
                            if let Some(err) = byte_in.io_err {
                                return Err(err);
                            }
                            if byte_in.overconsumed {
                                return Err(ArchiveError::file_format("Truncated 7z file data"));
                            }
                            return Err(ArchiveError::failed(
                                ARCHIVE_ERRNO_FILE_FORMAT,
                                "Failed to decode PPMd",
                            ));
                        }
                    }
                }
                Ok((produced, hit_eof))
            }
            Self::Reader(driver) => driver.read_into(ctx, pack_remaining, stream_offset, out_slice),
        }
    }
}

enum SecondaryFilter {
    None,
    Delta(Box<DeltaDecoder>),
    Bcj(BcjDecoder),
    Bcj2 {
        decoder: Box<Bcj2Decoder>,
        main_buf: Vec<u8>,
        main_pos: usize,
        main_len: usize,
    },
}

struct ActiveDecoder {
    primary: PrimaryCodec,
    filter: SecondaryFilter,
    raw_out_remaining: u64,
}

// ---------------------------------------------------------------------------
// SevenZipReader
// ---------------------------------------------------------------------------

/// Streaming 7-Zip (`.7z`) [`ReadFormat`] implementation.
pub struct SevenZipReader {
    si: StreamsInfo,

    central_dir_loaded: bool,
    header_is_being_read: bool,
    header_is_encoded: bool,
    header_bytes_remaining: u64,
    header_crc32: u32,
    header_offset: u64,
    seek_base: u64,

    entries: Vec<SevenZipEntry>,
    next_entry_index: usize,
    current_entry_index: Option<usize>,

    entry_offset: i64,
    entry_bytes_remaining: u64,
    entry_crc32: u32,
    end_of_entry: bool,

    uncompressed_buffer: Vec<u8>,
    uncompressed_pos: usize,
    uncompressed_len: usize,

    stream_offset: u64,

    folder_index: usize,
    folder_outbytes_remaining: u64,
    pack_stream_index: usize,
    pack_stream_remaining: usize,
    pack_stream_inbytes_remaining: u64,

    decoder: Option<ActiveDecoder>,

    sconv_utf16le: Option<StringConv>,
    sconv_utf8: Option<StringConv>,
    has_encrypted_entries: EncryptionStatus,
}

impl Default for SevenZipReader {
    fn default() -> Self {
        Self::new()
    }
}

impl SevenZipReader {
    /// Create a fresh 7-Zip format reader.
    pub fn new() -> Self {
        Self {
            si: StreamsInfo::default(),
            central_dir_loaded: false,
            header_is_being_read: false,
            header_is_encoded: false,
            header_bytes_remaining: 0,
            header_crc32: 0,
            header_offset: 0,
            seek_base: 0,
            entries: Vec::new(),
            next_entry_index: 0,
            current_entry_index: None,
            entry_offset: 0,
            entry_bytes_remaining: 0,
            entry_crc32: 0,
            end_of_entry: true,
            uncompressed_buffer: Vec::new(),
            uncompressed_pos: 0,
            uncompressed_len: 0,
            stream_offset: 0,
            folder_index: 0,
            folder_outbytes_remaining: 0,
            pack_stream_index: 0,
            pack_stream_remaining: 0,
            pack_stream_inbytes_remaining: 0,
            decoder: None,
            sconv_utf16le: None,
            sconv_utf8: None,
            has_encrypted_entries: EncryptionStatus::DontKnow,
        }
    }

    // -----------------------------------------------------------------------
    // Stream seeking & SFX scanning
    // -----------------------------------------------------------------------

    fn seek_compat(ctx: &mut ReadContext<'_>, offset: u64, compat: bool) -> ArchiveResult<()> {
        let off_i64 = i64::try_from(offset)
            .map_err(|_| ArchiveError::fatal(ARCHIVE_ERRNO_MISC, "Seek error"))?;
        if ctx.can_seek() {
            ctx.seek(off_i64, SeekWhence::Start)
                .map_err(|_| ArchiveError::fatal(ARCHIVE_ERRNO_MISC, "Seek error"))?;
            return Ok(());
        }
        if compat {
            let cur = ctx.position();
            if offset >= cur {
                let delta = offset - cur;
                if delta > 0 {
                    ctx.consume(delta)
                        .map_err(|_| ArchiveError::fatal(ARCHIVE_ERRNO_MISC, "Seek error"))?;
                }
                return Ok(());
            }
        }
        Err(ArchiveError::fatal(ARCHIVE_ERRNO_MISC, "Seek error"))
    }

    fn check_7zip_header_in_sfx(p: &[u8]) -> usize {
        if p.len() < 32 {
            return 6;
        }
        match p[5] {
            0x1C => {
                if p[..6] != SEVENZIP_SIGNATURE {
                    return 6;
                }
                let expected = le32dec(&p[8..12]).unwrap_or(0);
                if crc32(&p[12..32]) != expected {
                    return 6;
                }
                0
            }
            0x37 => 5,
            0x7A => 4,
            0xBC => 3,
            0xAF => 2,
            0x27 => 1,
            _ => 6,
        }
    }

    fn get_pe_sfx_offset(ctx: &mut ReadContext<'_>) -> ArchiveResult<u64> {
        let mut sfx_offset = SFX_MIN_ADDR;

        let h = ctx.peek(PE_DOS_HDR_LEN)?;
        if h.len() < PE_DOS_HDR_LEN {
            return Err(ArchiveError::file_format("Truncated 7-Zip file body"));
        }
        if h[0] != b'M' || h[1] != b'Z' {
            return Ok(sfx_offset);
        }
        let pe_off = u64::from(le32dec(&h[PE_DOS_HDR_ELFANEW_OFFSET..]).unwrap_or(0));
        if pe_off > SFX_MAX_SEEK {
            return Err(ArchiveError::file_format("Couldn't find out 7-Zip header"));
        }
        let pe_off_usize = usize::try_from(pe_off)
            .map_err(|_| ArchiveError::file_format("Couldn't find out 7-Zip header"))?;
        let coff_end = pe_off_usize
            .checked_add(PE_COFF_HDR_LEN)
            .ok_or_else(|| ArchiveError::file_format("Couldn't find out 7-Zip header"))?;

        let h = ctx.peek(coff_end)?;
        if h.len() < coff_end {
            return Err(ArchiveError::file_format("Couldn't find out 7-Zip header"));
        }
        if h[pe_off_usize] != b'P' || h[pe_off_usize + 1] != b'E' {
            return Ok(sfx_offset);
        }
        let sec_cnt =
            usize::from(le16dec(&h[pe_off_usize + PE_COFF_HDR_SEC_CNT_OFFSET..]).unwrap_or(0));
        let opt_hdr_sz =
            usize::from(le16dec(&h[pe_off_usize + PE_COFF_HDR_OPT_SZ_OFFSET..]).unwrap_or(0));
        if opt_hdr_sz == 0 {
            return Ok(sfx_offset);
        }
        let sec_table_start = coff_end
            .checked_add(opt_hdr_sz)
            .ok_or_else(|| ArchiveError::file_format("Couldn't find out 7-Zip header"))?;
        let sec_table_bytes = sec_cnt
            .checked_mul(PE_SEC_HDR_LEN)
            .ok_or_else(|| ArchiveError::file_format("Couldn't find out 7-Zip header"))?;
        let sec_table_end = sec_table_start
            .checked_add(sec_table_bytes)
            .ok_or_else(|| ArchiveError::file_format("Couldn't find out 7-Zip header"))?;
        if (sec_table_end as u64) > SFX_MAX_SEEK {
            return Err(ArchiveError::file_format("Couldn't find out 7-Zip header"));
        }

        let h = ctx.peek(sec_table_end)?;
        if h.len() < sec_table_end {
            return Err(ArchiveError::file_format("Couldn't find out 7-Zip header"));
        }

        let mut max_offset = sec_table_start as u64;
        let mut cursor = sec_table_start;
        for _ in 0..sec_cnt {
            let raw_sz = u64::from(le32dec(&h[cursor + PE_SEC_HDR_RAW_SZ_OFFSET..]).unwrap_or(0));
            let raw_addr =
                u64::from(le32dec(&h[cursor + PE_SEC_HDR_RAW_ADDR_OFFSET..]).unwrap_or(0));
            if let Some(sec_end) = raw_sz.checked_add(raw_addr) {
                if sec_end > max_offset {
                    max_offset = sec_end;
                }
            }
            cursor += PE_SEC_HDR_LEN;
        }
        sfx_offset = max_offset;
        Ok(sfx_offset)
    }

    fn get_elf_sfx_offset(ctx: &mut ReadContext<'_>, compat: bool) -> ArchiveResult<u64> {
        let mut sfx_offset = SFX_MIN_ADDR;

        let parse_res: ArchiveResult<Option<u64>> = (|| {
            let h = ctx.peek(ELF_HDR_MIN_LEN)?;
            if h.len() < ELF_HDR_MIN_LEN {
                return Err(ArchiveError::file_format("Couldn't find out 7-Zip header"));
            }
            if &h[..4] != b"\x7FELF" {
                return Ok(None);
            }
            let format_64 = h[ELF_HDR_EI_CLASS_OFFSET] == 2;
            let big_endian = h[ELF_HDR_EI_DATA_OFFSET] == 2;

            let dec16 = |s: &[u8]| if big_endian { be16dec(s) } else { le16dec(s) }.unwrap_or(0);
            let dec32 = |s: &[u8]| if big_endian { be32dec(s) } else { le32dec(s) }.unwrap_or(0);
            let dec64 = |s: &[u8]| if big_endian { be64dec(s) } else { le64dec(s) }.unwrap_or(0);

            let (e_shoff, e_shentsize, e_shnum, e_shstrndx) = if format_64 {
                let shoff = dec64(&h[0x28..]);
                let shent = usize::from(dec16(&h[0x3A..]));
                let shnum = usize::from(dec16(&h[0x3C..]));
                let shstr = usize::from(dec16(&h[0x3E..]));
                if shnum <= shstr || shent < 0x28 {
                    return Ok(None);
                }
                (shoff, shent, shnum, shstr)
            } else {
                let shoff = u64::from(dec32(&h[0x20..]));
                let shent = usize::from(dec16(&h[0x2E..]));
                let shnum = usize::from(dec16(&h[0x30..]));
                let shstr = usize::from(dec16(&h[0x32..]));
                if shnum <= shstr || shent < 0x18 {
                    return Ok(None);
                }
                (shoff, shent, shnum, shstr)
            };

            if e_shoff > i64::MAX as u64 {
                return Err(ArchiveError::file_format("Couldn't find out 7-Zip header"));
            }

            Self::seek_compat(ctx, e_shoff, compat)?;
            let sec_bytes = e_shnum
                .checked_mul(e_shentsize)
                .ok_or_else(|| ArchiveError::file_format("Couldn't find out 7-Zip header"))?;
            let extra = if format_64 { 0x28 } else { 0x18 };
            let request = sec_bytes
                .checked_add(extra)
                .ok_or_else(|| ArchiveError::file_format("Couldn't find out 7-Zip header"))?;
            if (request as u64) > SFX_MAX_SEEK {
                return Err(ArchiveError::file_format("Couldn't find out 7-Zip header"));
            }
            let h = ctx.peek(request)?;
            if h.len() < request {
                return Err(ArchiveError::file_format("Couldn't find out 7-Zip header"));
            }

            let strtab_hdr = e_shstrndx * e_shentsize;
            let (strtab_offset, strtab_size) = if format_64 {
                (
                    dec64(&h[strtab_hdr + 0x18..]),
                    dec64(&h[strtab_hdr + 0x20..]),
                )
            } else {
                (
                    u64::from(dec32(&h[strtab_hdr + 0x10..])),
                    u64::from(dec32(&h[strtab_hdr + 0x14..])),
                )
            };
            if strtab_offset > i64::MAX as u64 || !(6..=SFX_MAX_SEEK).contains(&strtab_size) {
                return Err(ArchiveError::file_format("Couldn't find out 7-Zip header"));
            }

            Self::seek_compat(ctx, strtab_offset, compat)?;
            let strtab_len = usize::try_from(strtab_size)
                .map_err(|_| ArchiveError::file_format("Couldn't find out 7-Zip header"))?;
            let h = ctx.peek(strtab_len)?;
            if h.len() < strtab_len {
                return Err(ArchiveError::file_format("Couldn't find out 7-Zip header"));
            }
            let data_sym_offset = h[..strtab_len].windows(6).position(|w| w == b".data\0");
            let Some(data_sym_offset) = data_sym_offset else {
                return Ok(None);
            };

            Self::seek_compat(ctx, e_shoff, compat)?;
            let h = ctx.peek(sec_bytes)?;
            if h.len() < sec_bytes {
                return Err(ArchiveError::file_format("Couldn't find out 7-Zip header"));
            }
            let mut cursor = 0usize;
            for _ in 0..e_shnum {
                let name_offset = usize::try_from(dec32(&h[cursor..])).unwrap_or(usize::MAX);
                if name_offset == data_sym_offset {
                    let sel_offset = if format_64 {
                        dec64(&h[cursor + 0x18..])
                    } else {
                        u64::from(dec32(&h[cursor + 0x10..]))
                    };
                    if sel_offset <= i64::MAX as u64 {
                        return Ok(Some(sel_offset));
                    }
                    break;
                }
                cursor += e_shentsize;
            }
            Ok(None)
        })();

        let found = parse_res?;
        if let Some(off) = found {
            sfx_offset = off;
        }
        Self::seek_compat(ctx, 0, compat)?;
        Ok(sfx_offset)
    }

    fn get_data_offset(ctx: &mut ReadContext<'_>, compat: bool) -> ArchiveResult<u64> {
        let h = ctx.peek(6)?;
        if h.len() < 6 {
            return Err(ArchiveError::file_format("Truncated 7-Zip file body"));
        }
        if h[..6] == SEVENZIP_SIGNATURE {
            return Ok(0);
        }

        let sfx_offset = if h[0] == b'M' && h[1] == b'Z' {
            Self::get_pe_sfx_offset(ctx)?
        } else if &h[..4] == b"\x7FELF" {
            Self::get_elf_sfx_offset(ctx, compat)?
        } else {
            return Err(ArchiveError::file_format("Couldn't find out 7-Zip header"));
        };

        if sfx_offset > SFX_MAX_SEEK {
            return Err(ArchiveError::file_format("Couldn't find out 7-Zip header"));
        }

        let max_readahead = sfx_offset
            .checked_add(SFX_MAX_OFFSET)
            .ok_or_else(|| ArchiveError::file_format("Couldn't find out 7-Zip header"))?;

        let mut offset = sfx_offset;
        let mut window: u64 = 4096;

        while offset.saturating_add(window) <= max_readahead {
            let req = usize::try_from(offset + window)
                .map_err(|_| ArchiveError::file_format("Couldn't find out 7-Zip header"))?;
            let h = ctx.peek(req)?;
            let avail = h.len() as u64;
            if avail < offset + window {
                if avail >= offset + 32 {
                    window = avail - offset;
                    // Fall through to scan the final partial window once.
                } else {
                    break;
                }
            }
            let scan_limit = avail.min(max_readahead);
            while offset + 32 <= scan_limit {
                let off_usize = usize::try_from(offset).unwrap_or(usize::MAX);
                let step = Self::check_7zip_header_in_sfx(&h[off_usize..]);
                if step == 0 {
                    return Ok(offset);
                }
                offset += step as u64;
            }
            if avail < req as u64 {
                break;
            }
        }

        Err(ArchiveError::file_format("Couldn't find out 7-Zip header"))
    }

    // -----------------------------------------------------------------------
    // Header Byte Reading & 7-Zip Primitives
    // -----------------------------------------------------------------------

    fn header_read_exact(
        &mut self,
        ctx: &mut ReadContext<'_>,
        dst: &mut [u8],
    ) -> ArchiveResult<()> {
        let len = dst.len() as u64;
        if self.header_bytes_remaining < len {
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_MISC,
                "Damaged 7-Zip archive",
            ));
        }
        if dst.is_empty() {
            return Ok(());
        }

        if !self.header_is_encoded {
            let mut filled = 0usize;
            while filled < dst.len() {
                let n = ctx.read_into(&mut dst[filled..])?;
                if n == 0 {
                    return Err(ArchiveError::file_format("Truncated 7-Zip file body"));
                }
                filled += n;
                self.stream_offset = self.stream_offset.saturating_add(n as u64);
            }
            self.header_bytes_remaining -= len;
        } else {
            let mut filled = 0usize;
            while filled < dst.len() {
                let n = self.read_stream_into(ctx, &mut dst[filled..])?;
                if n == 0 {
                    return Err(ArchiveError::file_format("Truncated 7-Zip file body"));
                }
                filled += n;
            }
            self.header_bytes_remaining -= len;
        }

        self.header_crc32 = crc32_update(self.header_crc32, dst);
        Ok(())
    }

    fn header_read_u8(&mut self, ctx: &mut ReadContext<'_>) -> ArchiveResult<u8> {
        let mut b = [0u8; 1];
        self.header_read_exact(ctx, &mut b)?;
        Ok(b[0])
    }

    fn header_read_le32(&mut self, ctx: &mut ReadContext<'_>) -> ArchiveResult<u32> {
        let mut b = [0u8; 4];
        self.header_read_exact(ctx, &mut b)?;
        Ok(u32::from_le_bytes(b))
    }

    fn header_read_le64(&mut self, ctx: &mut ReadContext<'_>) -> ArchiveResult<u64> {
        let mut b = [0u8; 8];
        self.header_read_exact(ctx, &mut b)?;
        Ok(u64::from_le_bytes(b))
    }

    fn header_skip(&mut self, ctx: &mut ReadContext<'_>, mut count: u64) -> ArchiveResult<()> {
        if self.header_bytes_remaining < count {
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_MISC,
                "Damaged 7-Zip archive",
            ));
        }
        let mut scratch = [0u8; 4096];
        while count > 0 {
            let chunk = usize::try_from(count.min(scratch.len() as u64)).unwrap_or(scratch.len());
            self.header_read_exact(ctx, &mut scratch[..chunk])?;
            count -= chunk as u64;
        }
        Ok(())
    }

    fn parse_7zip_u64(&mut self, ctx: &mut ReadContext<'_>) -> ArchiveResult<u64> {
        let avail = self.header_read_u8(ctx)?;
        let mut mask: u8 = 0x80;
        let mut v: u64 = 0;
        for i in 0..8u32 {
            if (avail & mask) != 0 {
                let b = self.header_read_u8(ctx)?;
                v |= u64::from(b) << (8 * i);
                mask >>= 1;
            } else {
                v += u64::from(avail & (mask - 1)) << (8 * i);
                break;
            }
        }
        if v > i64::MAX as u64 {
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_MISC,
                "Malformed 7-Zip archive",
            ));
        }
        Ok(v)
    }

    fn parse_7zip_usize(&mut self, ctx: &mut ReadContext<'_>) -> ArchiveResult<usize> {
        let v = self.parse_7zip_u64(ctx)?;
        if v > UMAX_ENTRY as u64 {
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_MISC,
                "Malformed 7-Zip archive",
            ));
        }
        usize::try_from(v)
            .map_err(|_| ArchiveError::fatal(ARCHIVE_ERRNO_MISC, "Malformed 7-Zip archive"))
    }

    fn read_bools(&mut self, ctx: &mut ReadContext<'_>, num: usize) -> ArchiveResult<Vec<bool>> {
        let byte_count = num.div_ceil(8) as u64;
        if self.header_bytes_remaining < byte_count {
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_MISC,
                "Malformed 7-Zip archive",
            ));
        }
        let mut out = Vec::new();
        out.try_reserve_exact(num)
            .map_err(|_| ArchiveError::fatal(ARCHIVE_ERRNO_MISC, "Couldn't allocate memory"))?;
        let mut mask = 0u8;
        let mut avail = 0u8;
        for _ in 0..num {
            if mask == 0 {
                avail = self.header_read_u8(ctx)?;
                mask = 0x80;
            }
            out.push((avail & mask) != 0);
            mask >>= 1;
        }
        Ok(out)
    }

    fn read_digests(&mut self, ctx: &mut ReadContext<'_>, num: usize) -> ArchiveResult<Digests> {
        if num == 0 {
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_MISC,
                "Malformed 7-Zip archive",
            ));
        }
        let all_defined = self.header_read_u8(ctx)?;
        let defined = if all_defined == 0 {
            self.read_bools(ctx, num)?
        } else {
            let need_bytes = (num as u64).checked_mul(4).ok_or_else(|| {
                ArchiveError::fatal(ARCHIVE_ERRNO_MISC, "Malformed 7-Zip archive")
            })?;
            if self.header_bytes_remaining < need_bytes {
                return Err(ArchiveError::fatal(
                    ARCHIVE_ERRNO_MISC,
                    "Malformed 7-Zip archive",
                ));
            }
            let mut v = Vec::new();
            v.try_reserve_exact(num)
                .map_err(|_| ArchiveError::fatal(ARCHIVE_ERRNO_MISC, "Couldn't allocate memory"))?;
            v.resize(num, true);
            v
        };

        let mut digests = Vec::new();
        digests
            .try_reserve_exact(num)
            .map_err(|_| ArchiveError::fatal(ARCHIVE_ERRNO_MISC, "Couldn't allocate memory"))?;
        for &is_def in &defined {
            if is_def {
                digests.push(self.header_read_le32(ctx)?);
            } else {
                digests.push(0);
            }
        }
        Ok(Digests { defined, digests })
    }

    // -----------------------------------------------------------------------
    // StreamsInfo / PackInfo / CodersInfo / Folder / SubStreamsInfo
    // -----------------------------------------------------------------------

    fn read_pack_info(&mut self, ctx: &mut ReadContext<'_>) -> ArchiveResult<PackInfo> {
        let pos = self.parse_7zip_u64(ctx)?;
        let num_pack_streams = self.parse_7zip_usize(ctx)?;
        if num_pack_streams == 0 {
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_MISC,
                "Malformed 7-Zip archive",
            ));
        }

        let tag = self.header_read_u8(ctx)?;
        if tag == K_END {
            return Ok(PackInfo {
                pos,
                num_pack_streams,
                sizes: Vec::new(),
                positions: Vec::new(),
            });
        }
        if tag != K_SIZE {
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_MISC,
                "Malformed 7-Zip archive",
            ));
        }
        if (num_pack_streams as u64) > self.header_bytes_remaining {
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_MISC,
                "Malformed 7-Zip archive",
            ));
        }

        let mut sizes = Vec::new();
        sizes
            .try_reserve_exact(num_pack_streams)
            .map_err(|_| ArchiveError::fatal(ARCHIVE_ERRNO_MISC, "Couldn't allocate memory"))?;
        for _ in 0..num_pack_streams {
            sizes.push(self.parse_7zip_u64(ctx)?);
        }

        let mut positions = Vec::new();
        positions
            .try_reserve_exact(num_pack_streams)
            .map_err(|_| ArchiveError::fatal(ARCHIVE_ERRNO_MISC, "Couldn't allocate memory"))?;
        positions.resize(num_pack_streams, 0);

        let tag = self.header_read_u8(ctx)?;
        if tag == K_CRC {
            let _digest = self.read_digests(ctx, num_pack_streams)?;
            if self.header_read_u8(ctx)? != K_END {
                return Err(ArchiveError::fatal(
                    ARCHIVE_ERRNO_MISC,
                    "Malformed 7-Zip archive",
                ));
            }
        } else if tag != K_END {
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_MISC,
                "Malformed 7-Zip archive",
            ));
        }

        Ok(PackInfo {
            pos,
            num_pack_streams,
            sizes,
            positions,
        })
    }

    fn read_folder(&mut self, ctx: &mut ReadContext<'_>) -> ArchiveResult<Folder> {
        let num_coders = self.parse_7zip_usize(ctx)?;
        if num_coders == 0 || num_coders > 4 {
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_MISC,
                "Malformed 7-Zip archive",
            ));
        }

        let mut coders = Vec::with_capacity(num_coders);
        let mut num_in_total = 0usize;
        let mut num_out_total = 0usize;

        for _ in 0..num_coders {
            let flags = self.header_read_u8(ctx)?;
            if (flags & 0x80) != 0 {
                return Err(ArchiveError::fatal(
                    ARCHIVE_ERRNO_MISC,
                    "Malformed 7-Zip archive",
                ));
            }
            let codec_size = usize::from(flags & 0x0F);
            let is_simple = (flags & 0x10) == 0;
            let has_attr = (flags & 0x20) != 0;

            let mut id_bytes = [0u8; 15];
            self.header_read_exact(ctx, &mut id_bytes[..codec_size])?;
            let codec = decode_codec_id(&id_bytes[..codec_size]).ok_or_else(|| {
                ArchiveError::fatal(ARCHIVE_ERRNO_MISC, "Malformed 7-Zip archive")
            })?;

            let (num_in_streams, num_out_streams) = if is_simple {
                (1, 1)
            } else {
                (self.parse_7zip_usize(ctx)?, self.parse_7zip_usize(ctx)?)
            };

            let properties = if has_attr {
                let prop_size = self.parse_7zip_usize(ctx)?;
                if (prop_size as u64) > self.header_bytes_remaining {
                    return Err(ArchiveError::fatal(
                        ARCHIVE_ERRNO_MISC,
                        "Malformed 7-Zip archive",
                    ));
                }
                let mut props = Vec::new();
                props.try_reserve_exact(prop_size).map_err(|_| {
                    ArchiveError::fatal(ARCHIVE_ERRNO_MISC, "Couldn't allocate memory")
                })?;
                props.resize(prop_size, 0);
                self.header_read_exact(ctx, &mut props)?;
                props
            } else {
                Vec::new()
            };

            num_in_total = num_in_total.checked_add(num_in_streams).ok_or_else(|| {
                ArchiveError::fatal(ARCHIVE_ERRNO_MISC, "Malformed 7-Zip archive")
            })?;
            num_out_total = num_out_total.checked_add(num_out_streams).ok_or_else(|| {
                ArchiveError::fatal(ARCHIVE_ERRNO_MISC, "Malformed 7-Zip archive")
            })?;

            coders.push(Coder { codec, properties });
        }

        if num_out_total == 0 || num_in_total < num_out_total - 1 {
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_MISC,
                "Malformed 7-Zip archive",
            ));
        }

        let num_bind_pairs = num_out_total - 1;
        if (num_bind_pairs as u64) > self.header_bytes_remaining {
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_MISC,
                "Malformed 7-Zip archive",
            ));
        }

        let mut bind_pairs = Vec::new();
        bind_pairs
            .try_reserve_exact(num_bind_pairs)
            .map_err(|_| ArchiveError::fatal(ARCHIVE_ERRNO_MISC, "Couldn't allocate memory"))?;
        for _ in 0..num_bind_pairs {
            let in_index = self.parse_7zip_usize(ctx)?;
            let out_index = self.parse_7zip_usize(ctx)?;
            bind_pairs.push(BindPair {
                in_index,
                out_index,
            });
        }

        let num_packed_streams = num_in_total - num_bind_pairs;
        if num_packed_streams == 1 {
            let found_unbound =
                (0..num_in_total).any(|idx| !bind_pairs.iter().any(|bp| bp.in_index == idx));
            if !found_unbound {
                return Err(ArchiveError::fatal(
                    ARCHIVE_ERRNO_MISC,
                    "Malformed 7-Zip archive",
                ));
            }
        } else {
            for _ in 0..num_packed_streams {
                let _packed_stream = self.parse_7zip_usize(ctx)?;
            }
        }

        Ok(Folder {
            coders,
            bind_pairs,
            num_packed_streams,
            num_in_streams: num_in_total,
            num_out_streams: num_out_total,
            unpack_sizes: Vec::new(),
            digest_defined: false,
            digest: 0,
            num_unpack_streams: 1,
            pack_index: 0,
            skipped_bytes: 0,
        })
    }

    fn read_coders_info(&mut self, ctx: &mut ReadContext<'_>) -> ArchiveResult<CodersInfo> {
        if self.header_read_u8(ctx)? != K_FOLDER {
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_MISC,
                "Malformed 7-Zip archive",
            ));
        }
        let num_folders = self.parse_7zip_usize(ctx)?;
        if (num_folders as u64) > self.header_bytes_remaining {
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_MISC,
                "Malformed 7-Zip archive",
            ));
        }

        let external = self.header_read_u8(ctx)?;
        let mut folders = Vec::new();
        match external {
            0 => {
                folders.try_reserve_exact(num_folders).map_err(|_| {
                    ArchiveError::fatal(ARCHIVE_ERRNO_MISC, "Couldn't allocate memory")
                })?;
                for _ in 0..num_folders {
                    folders.push(self.read_folder(ctx)?);
                }
            }
            1 => {
                let _data_stream_index = self.parse_7zip_usize(ctx)?;
                if num_folders > 0 {
                    return Err(ArchiveError::fatal(
                        ARCHIVE_ERRNO_MISC,
                        "Malformed 7-Zip archive",
                    ));
                }
            }
            _ => {
                return Err(ArchiveError::fatal(
                    ARCHIVE_ERRNO_MISC,
                    "Malformed 7-Zip archive",
                ));
            }
        }

        if self.header_read_u8(ctx)? != K_CODERS_UNPACK_SIZE {
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_MISC,
                "Malformed 7-Zip archive",
            ));
        }
        for folder in &mut folders {
            let mut sizes = Vec::new();
            sizes
                .try_reserve_exact(folder.num_out_streams)
                .map_err(|_| ArchiveError::fatal(ARCHIVE_ERRNO_MISC, "Couldn't allocate memory"))?;
            for _ in 0..folder.num_out_streams {
                sizes.push(self.parse_7zip_u64(ctx)?);
            }
            folder.unpack_sizes = sizes;
        }

        let tag = self.header_read_u8(ctx)?;
        if tag == K_END {
            return Ok(CodersInfo { folders });
        }
        if tag != K_CRC {
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_MISC,
                "Malformed 7-Zip archive",
            ));
        }
        let digest = self.read_digests(ctx, num_folders)?;
        for (i, folder) in folders.iter_mut().enumerate() {
            folder.digest_defined = digest.defined[i];
            folder.digest = digest.digests[i];
        }
        if self.header_read_u8(ctx)? != K_END {
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_MISC,
                "Malformed 7-Zip archive",
            ));
        }

        Ok(CodersInfo { folders })
    }

    fn read_sub_streams_info(
        &mut self,
        ctx: &mut ReadContext<'_>,
        folders: &mut [Folder],
    ) -> ArchiveResult<SubStreamsInfo> {
        let num_folders = folders.len();
        for f in folders.iter_mut() {
            f.num_unpack_streams = 1;
        }

        let mut tag = self.header_read_u8(ctx)?;
        let unpack_streams = if tag == K_NUM_UNPACK_STREAM {
            let mut total = 0usize;
            for f in folders.iter_mut() {
                f.num_unpack_streams = self.parse_7zip_usize(ctx)?;
                total = total.checked_add(f.num_unpack_streams).ok_or_else(|| {
                    ArchiveError::fatal(ARCHIVE_ERRNO_MISC, "Malformed 7-Zip archive")
                })?;
            }
            tag = self.header_read_u8(ctx)?;
            total
        } else {
            num_folders
        };

        if unpack_streams > UMAX_ENTRY {
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_MISC,
                "Malformed 7-Zip archive",
            ));
        }
        if unpack_streams > num_folders
            && ((unpack_streams - num_folders) as u64) > self.header_bytes_remaining
        {
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_MISC,
                "Malformed 7-Zip archive",
            ));
        }
        if tag != K_SIZE && folders.iter().any(|f| f.num_unpack_streams > 1) {
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_MISC,
                "Malformed 7-Zip archive",
            ));
        }

        let mut unpack_sizes = Vec::new();
        let mut digests_defined = Vec::new();
        let mut digests = Vec::new();
        if unpack_streams > 0 {
            unpack_sizes
                .try_reserve_exact(unpack_streams)
                .map_err(|_| ArchiveError::fatal(ARCHIVE_ERRNO_MISC, "Couldn't allocate memory"))?;
            digests_defined
                .try_reserve_exact(unpack_streams)
                .map_err(|_| ArchiveError::fatal(ARCHIVE_ERRNO_MISC, "Couldn't allocate memory"))?;
            digests
                .try_reserve_exact(unpack_streams)
                .map_err(|_| ArchiveError::fatal(ARCHIVE_ERRNO_MISC, "Couldn't allocate memory"))?;
            digests_defined.resize(unpack_streams, false);
            digests.resize(unpack_streams, 0);
        }

        for f in folders.iter() {
            if f.num_unpack_streams == 0 {
                continue;
            }
            let mut sum = 0u64;
            if tag == K_SIZE {
                for _ in 1..f.num_unpack_streams {
                    let s = self.parse_7zip_u64(ctx)?;
                    sum = sum.checked_add(s).ok_or_else(|| {
                        ArchiveError::fatal(ARCHIVE_ERRNO_MISC, "Malformed 7-Zip archive")
                    })?;
                    unpack_sizes.push(s);
                }
            }
            let folder_size = f.uncompressed_size();
            if folder_size < sum {
                return Err(ArchiveError::fatal(
                    ARCHIVE_ERRNO_MISC,
                    "Malformed 7-Zip archive",
                ));
            }
            unpack_sizes.push(folder_size - sum);
        }

        if tag == K_SIZE {
            tag = self.header_read_u8(ctx)?;
        }

        let mut num_digests = 0usize;
        for f in folders.iter() {
            if f.num_unpack_streams != 1 || !f.digest_defined {
                num_digests = num_digests
                    .checked_add(f.num_unpack_streams)
                    .ok_or_else(|| {
                        ArchiveError::fatal(ARCHIVE_ERRNO_MISC, "Couldn't allocate memory")
                    })?;
            }
        }

        if tag == K_CRC {
            let tmp = self.read_digests(ctx, num_digests)?;
            let mut out_idx = 0usize;
            let mut di = 0usize;
            for f in folders.iter() {
                if f.num_unpack_streams == 1 && f.digest_defined {
                    digests_defined[out_idx] = true;
                    digests[out_idx] = f.digest;
                    out_idx += 1;
                } else {
                    for _ in 0..f.num_unpack_streams {
                        digests_defined[out_idx] = tmp.defined[di];
                        digests[out_idx] = tmp.digests[di];
                        out_idx += 1;
                        di += 1;
                    }
                }
            }
            tag = self.header_read_u8(ctx)?;
        } else {
            // Propagate folder-level digests for single-stream folders when kCRC is omitted.
            let mut out_idx = 0usize;
            for f in folders.iter() {
                if f.num_unpack_streams == 1 && f.digest_defined {
                    digests_defined[out_idx] = true;
                    digests[out_idx] = f.digest;
                }
                out_idx += f.num_unpack_streams;
            }
        }

        if tag != K_END {
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_MISC,
                "Malformed 7-Zip archive",
            ));
        }

        Ok(SubStreamsInfo {
            unpack_streams,
            unpack_sizes,
            digests_defined,
            digests,
        })
    }

    fn read_streams_info(&mut self, ctx: &mut ReadContext<'_>) -> ArchiveResult<StreamsInfo> {
        let mut si = StreamsInfo::default();
        let mut tag = self.header_read_u8(ctx)?;

        if tag == K_PACK_INFO {
            si.pi = self.read_pack_info(ctx)?;
            if si.pi.positions.is_empty() || si.pi.sizes.is_empty() {
                return Err(ArchiveError::fatal(
                    ARCHIVE_ERRNO_MISC,
                    "Malformed 7-Zip archive",
                ));
            }
            let mut pack_pos = si.pi.pos;
            for i in 0..si.pi.num_pack_streams {
                si.pi.positions[i] = pack_pos;
                pack_pos = pack_pos.checked_add(si.pi.sizes[i]).ok_or_else(|| {
                    ArchiveError::fatal(ARCHIVE_ERRNO_MISC, "Malformed 7-Zip archive")
                })?;
                if pack_pos > self.header_offset {
                    return Err(ArchiveError::fatal(
                        ARCHIVE_ERRNO_MISC,
                        "Malformed 7-Zip archive",
                    ));
                }
            }
            tag = self.header_read_u8(ctx)?;
        }

        if tag == K_UNPACK_INFO {
            si.ci = self.read_coders_info(ctx)?;
            let mut pack_index = 0usize;
            for f in &mut si.ci.folders {
                f.pack_index = pack_index;
                pack_index = pack_index
                    .checked_add(f.num_packed_streams)
                    .ok_or_else(|| {
                        ArchiveError::fatal(ARCHIVE_ERRNO_MISC, "Malformed 7-Zip archive")
                    })?;
                if pack_index > si.pi.num_pack_streams {
                    return Err(ArchiveError::fatal(
                        ARCHIVE_ERRNO_MISC,
                        "Malformed 7-Zip archive",
                    ));
                }
            }
            tag = self.header_read_u8(ctx)?;
        }

        if tag == K_SUB_STREAMS_INFO {
            si.ss = self.read_sub_streams_info(ctx, &mut si.ci.folders)?;
            tag = self.header_read_u8(ctx)?;
        } else if !si.ci.folders.is_empty() {
            // 7-Zip allows omitting SubStreamsInfo when each folder has 1 stream.
            let num_folders = si.ci.folders.len();
            let mut unpack_sizes = Vec::with_capacity(num_folders);
            let mut digests_defined = Vec::with_capacity(num_folders);
            let mut digests = Vec::with_capacity(num_folders);
            for f in &mut si.ci.folders {
                f.num_unpack_streams = 1;
                unpack_sizes.push(f.uncompressed_size());
                digests_defined.push(f.digest_defined);
                digests.push(if f.digest_defined { f.digest } else { 0 });
            }
            si.ss = SubStreamsInfo {
                unpack_streams: num_folders,
                unpack_sizes,
                digests_defined,
                digests,
            };
        }

        if tag != K_END {
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_MISC,
                "Malformed 7-Zip archive",
            ));
        }

        Ok(si)
    }

    // -----------------------------------------------------------------------
    // Header & FilesInfo Parsing
    // -----------------------------------------------------------------------

    fn files_info_numfiles_is_sane(&self, num_files: usize) -> bool {
        if num_files <= self.si.ss.unpack_streams {
            return true;
        }
        let empty_stream_map_bytes = (num_files as u64).div_ceil(8);
        empty_stream_map_bytes <= self.header_bytes_remaining
    }

    fn read_times(
        &mut self,
        ctx: &mut ReadContext<'_>,
        prop_type: u8,
        entries: &mut [SevenZipEntry],
    ) -> ArchiveResult<()> {
        let num_files = entries.len();
        let all_defined = self.header_read_u8(ctx)? != 0;
        let time_bools = if all_defined {
            None
        } else {
            Some(self.read_bools(ctx, num_files)?)
        };

        let external = self.header_read_u8(ctx)?;
        if external != 0 {
            let _data_index = self.parse_7zip_usize(ctx)?;
        }

        for (i, entry) in entries.iter_mut().enumerate() {
            if !all_defined && !time_bools.as_ref().is_some_and(|b| b[i]) {
                continue;
            }
            let ntfs = self.header_read_le64(ctx)?;
            let (secs, nsecs) = ntfs_to_unix(ntfs);
            match prop_type {
                K_CTIME => {
                    entry.ctime = secs;
                    entry.ctime_ns = nsecs;
                    entry.flg |= CTIME_IS_SET;
                }
                K_ATIME => {
                    entry.atime = secs;
                    entry.atime_ns = nsecs;
                    entry.flg |= ATIME_IS_SET;
                }
                K_MTIME => {
                    entry.mtime = secs;
                    entry.mtime_ns = nsecs;
                    entry.flg |= MTIME_IS_SET;
                }
                _ => {}
            }
        }
        Ok(())
    }

    /// Parse the 7-Zip `Header` section. Returns `Ok(true)` if the header's
    /// terminating `kEnd` was already consumed (empty `FilesInfo` omitted), or
    /// `Ok(false)` if the caller should still verify the trailing `kEnd`.
    fn read_header_section(
        &mut self,
        ctx: &mut ReadContext<'_>,
        check_header_id: bool,
    ) -> ArchiveResult<bool> {
        if check_header_id && self.header_read_u8(ctx)? != K_HEADER {
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_MISC,
                "Damaged 7-Zip archive",
            ));
        }

        let mut tag = self.header_read_u8(ctx)?;
        if tag == K_ARCHIVE_PROPERTIES {
            loop {
                let prop_id = self.header_read_u8(ctx)?;
                if prop_id == K_END {
                    break;
                }
                let size = self.parse_7zip_u64(ctx)?;
                self.header_skip(ctx, size)?;
            }
            tag = self.header_read_u8(ctx)?;
        }

        if tag == K_MAIN_STREAMS_INFO {
            self.si = self.read_streams_info(ctx)?;
            tag = self.header_read_u8(ctx)?;
        }

        if tag == K_END {
            return Ok(true);
        }

        if tag != K_FILES_INFO {
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_MISC,
                "Damaged 7-Zip archive",
            ));
        }

        let num_files = self.parse_7zip_usize(ctx)?;
        if !self.files_info_numfiles_is_sane(num_files) {
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_MISC,
                "Damaged 7-Zip archive",
            ));
        }

        let mut entries = Vec::new();
        entries
            .try_reserve_exact(num_files)
            .map_err(|_| ArchiveError::fatal(ARCHIVE_ERRNO_MISC, "Couldn't allocate memory"))?;
        entries.resize_with(num_files, SevenZipEntry::default);

        let mut scratch = HeaderParseScratch::default();
        let mut empty_streams = 0usize;
        let mut names_seen = false;
        let mut attr_seen = false;

        loop {
            let prop_type = self.header_read_u8(ctx)?;
            if prop_type == K_END {
                break;
            }
            let size = self.parse_7zip_u64(ctx)?;
            if size > self.header_bytes_remaining || size > (usize::MAX / 4) as u64 {
                return Err(ArchiveError::fatal(
                    ARCHIVE_ERRNO_MISC,
                    "Damaged 7-Zip archive",
                ));
            }

            match prop_type {
                K_EMPTY_STREAM => {
                    if scratch.empty_stream_bools.is_some() {
                        return Err(ArchiveError::fatal(
                            ARCHIVE_ERRNO_MISC,
                            "Damaged 7-Zip archive",
                        ));
                    }
                    let bools = self.read_bools(ctx, num_files)?;
                    empty_streams = bools.iter().filter(|&&b| b).count();
                    scratch.empty_stream_bools = Some(bools);
                }
                K_EMPTY_FILE => {
                    if empty_streams == 0 {
                        self.header_skip(ctx, size)?;
                        continue;
                    }
                    if scratch.empty_file_bools.is_some() {
                        return Err(ArchiveError::fatal(
                            ARCHIVE_ERRNO_MISC,
                            "Damaged 7-Zip archive",
                        ));
                    }
                    scratch.empty_file_bools = Some(self.read_bools(ctx, empty_streams)?);
                }
                K_ANTI => {
                    if empty_streams == 0 {
                        self.header_skip(ctx, size)?;
                        continue;
                    }
                    if scratch.anti_bools.is_some() {
                        return Err(ArchiveError::fatal(
                            ARCHIVE_ERRNO_MISC,
                            "Damaged 7-Zip archive",
                        ));
                    }
                    scratch.anti_bools = Some(self.read_bools(ctx, empty_streams)?);
                }
                K_CTIME | K_ATIME | K_MTIME => {
                    self.read_times(ctx, prop_type, &mut entries)?;
                }
                K_NAME => {
                    if names_seen || size < 1 {
                        return Err(ArchiveError::fatal(
                            ARCHIVE_ERRNO_MISC,
                            "Damaged 7-Zip archive",
                        ));
                    }
                    names_seen = true;
                    let _external = self.header_read_u8(ctx)?;
                    let ll = usize::try_from(size - 1).map_err(|_| {
                        ArchiveError::fatal(ARCHIVE_ERRNO_MISC, "Damaged 7-Zip archive")
                    })?;
                    let min_bytes = num_files.checked_mul(4).ok_or_else(|| {
                        ArchiveError::fatal(ARCHIVE_ERRNO_MISC, "Damaged 7-Zip archive")
                    })?;
                    if (ll & 1) != 0 || ll < min_bytes || ll > MAX_NAMES_BYTES {
                        return Err(ArchiveError::fatal(
                            ARCHIVE_ERRNO_MISC,
                            "Damaged 7-Zip archive",
                        ));
                    }

                    let mut name_buf = Vec::new();
                    name_buf.try_reserve_exact(ll).map_err(|_| {
                        ArchiveError::fatal(ARCHIVE_ERRNO_MISC, "Couldn't allocate memory")
                    })?;
                    name_buf.resize(ll, 0);
                    let mut offset = 0usize;
                    while offset < ll {
                        let chunk = (ll - offset).min(UBUFF_SIZE);
                        self.header_read_exact(ctx, &mut name_buf[offset..offset + chunk])?;
                        offset += chunk;
                    }

                    let mut pos = 0usize;
                    for entry in &mut entries {
                        let start = pos;
                        while pos + 2 <= ll && (name_buf[pos] != 0 || name_buf[pos + 1] != 0) {
                            pos += 2;
                        }
                        if pos + 2 > ll {
                            return Err(ArchiveError::fatal(
                                ARCHIVE_ERRNO_MISC,
                                "Damaged 7-Zip archive",
                            ));
                        }
                        entry.utf16name = Some(name_buf[start..pos].to_vec());
                        pos += 2;
                    }
                }
                K_ATTRIBUTES => {
                    if attr_seen {
                        return Err(ArchiveError::fatal(
                            ARCHIVE_ERRNO_MISC,
                            "Damaged 7-Zip archive",
                        ));
                    }
                    attr_seen = true;
                    let all_defined = self.header_read_u8(ctx)? != 0;
                    let attr_bools = if all_defined {
                        None
                    } else {
                        Some(self.read_bools(ctx, num_files)?)
                    };
                    let external = self.header_read_u8(ctx)?;
                    if external != 0 {
                        let _data_index = self.parse_7zip_usize(ctx)?;
                    }
                    for (i, entry) in entries.iter_mut().enumerate() {
                        if all_defined || attr_bools.as_ref().is_some_and(|b| b[i]) {
                            entry.attr = self.header_read_le32(ctx)?;
                        }
                    }
                }
                K_DUMMY => {
                    if size > 0 {
                        self.header_skip(ctx, size)?;
                    }
                }
                _ => {
                    if size > 0 {
                        self.header_skip(ctx, size)?;
                    }
                }
            }
        }

        // Populate entry modes, folder assignments, and substream indices.
        let mut eindex = 0usize;
        let mut sindex = 0usize;
        let mut folder_idx = 0usize;
        let mut index_in_folder = 0usize;

        for (i, entry) in entries.iter_mut().enumerate() {
            let is_empty_stream = scratch.empty_stream_bools.as_ref().is_some_and(|b| b[i]);
            if !is_empty_stream {
                entry.flg |= HAS_STREAM;
            }

            // High 16 bits of attr store POSIX mode when FILE_ATTRIBUTE_UNIX_EXTENSION is set.
            entry.mode = entry.attr >> 16;
            if (entry.attr & FILE_ATTRIBUTE_UNIX_EXTENSION) == 0 {
                if (entry.attr & FILE_ATTRIBUTE_DIRECTORY) != 0 {
                    entry.mode = if (entry.attr & FILE_ATTRIBUTE_READONLY) != 0 {
                        AE_IFDIR | 0o555
                    } else {
                        AE_IFDIR | 0o755
                    };
                } else if (entry.attr & FILE_ATTRIBUTE_READONLY) != 0 {
                    entry.mode = AE_IFREG | 0o444;
                } else {
                    entry.mode = AE_IFREG | 0o644;
                }
            }

            if (entry.flg & HAS_STREAM) != 0 {
                if sindex >= self.si.ss.unpack_streams {
                    return Err(ArchiveError::fatal(
                        ARCHIVE_ERRNO_MISC,
                        "Damaged 7-Zip archive",
                    ));
                }
                if entry.mode == 0 {
                    entry.mode = AE_IFREG | 0o666;
                }
                if self.si.ss.digests_defined[sindex] {
                    entry.flg |= CRC32_IS_SET;
                }
                entry.ss_index = Some(sindex);
                sindex += 1;
            } else {
                let is_dir = if let Some(ref ef) = scratch.empty_file_bools {
                    let v = !ef[eindex];
                    eindex += 1;
                    v
                } else {
                    true
                };
                if entry.mode == 0 {
                    entry.mode = if is_dir {
                        AE_IFDIR | 0o777
                    } else {
                        AE_IFREG | 0o666
                    };
                } else if is_dir && (entry.mode & AE_IFMT) != AE_IFDIR {
                    entry.mode = (entry.mode & !AE_IFMT) | AE_IFDIR;
                }
                if (entry.mode & AE_IFMT) == AE_IFDIR {
                    if let Some(ref mut name) = entry.utf16name {
                        let len = name.len();
                        if len >= 2 && (name[len - 2] != b'/' || name[len - 1] != 0) {
                            name.push(b'/');
                            name.push(0);
                        }
                    }
                }
                entry.ss_index = None;
            }

            if (entry.attr & FILE_ATTRIBUTE_READONLY) != 0 {
                entry.mode &= !0o222;
            }

            if (entry.flg & HAS_STREAM) == 0 && index_in_folder == 0 {
                entry.folder_index = None;
                continue;
            }
            if index_in_folder == 0 {
                loop {
                    if folder_idx >= self.si.ci.folders.len() {
                        return Err(ArchiveError::fatal(
                            ARCHIVE_ERRNO_MISC,
                            "Damaged 7-Zip archive",
                        ));
                    }
                    if self.si.ci.folders[folder_idx].num_unpack_streams > 0 {
                        break;
                    }
                    folder_idx += 1;
                }
            }
            entry.folder_index = Some(folder_idx);
            if (entry.flg & HAS_STREAM) == 0 {
                continue;
            }
            index_in_folder += 1;
            if index_in_folder >= self.si.ci.folders[folder_idx].num_unpack_streams {
                folder_idx += 1;
                index_in_folder = 0;
            }
        }

        self.entries = entries;
        Ok(false)
    }

    fn decode_encoded_header_info(
        &mut self,
        ctx: &mut ReadContext<'_>,
    ) -> ArchiveResult<StreamsInfo> {
        let si = self.read_streams_info(ctx)?;
        if si.pi.num_pack_streams == 0 || si.ci.folders.is_empty() {
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_MISC,
                "Malformed 7-Zip archive",
            ));
        }
        let pi_end =
            si.pi.pos.checked_add(si.pi.sizes[0]).ok_or_else(|| {
                ArchiveError::fatal(ARCHIVE_ERRNO_MISC, "Malformed 7-Zip archive")
            })?;
        if self.header_offset < pi_end {
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_MISC,
                "Malformed Header offset",
            ));
        }
        Ok(si)
    }

    fn slurp_central_directory(
        &mut self,
        ctx: &mut ReadContext<'_>,
        entry: &mut ArchiveEntry,
    ) -> ArchiveResult<ArchiveStatus> {
        let data_offset = Self::get_data_offset(ctx, true)?;
        if data_offset > 0 {
            ctx.consume(data_offset)
                .map_err(|_| ArchiveError::fatal(ARCHIVE_ERRNO_MISC, "Seek error"))?;
        }

        let p = ctx.peek(32)?;
        if p.len() < 32 {
            return Err(ArchiveError::file_format("Truncated 7-Zip file header"));
        }
        let bytes_avail = p.len() as u64;

        let mut hdr = [0u8; 32];
        hdr.copy_from_slice(&p[..32]);

        self.seek_base = data_offset
            .checked_add(32)
            .ok_or_else(|| ArchiveError::fatal(ARCHIVE_ERRNO_MISC, "Malformed 7-Zip archive"))?;

        if hdr[..6] != SEVENZIP_SIGNATURE {
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_MISC,
                "Not 7-Zip archive file",
            ));
        }

        let header_crc = le32dec(&hdr[8..12]).unwrap_or(0);
        if crc32(&hdr[12..32]) != header_crc {
            return Err(ArchiveError::fatal(ARCHIVE_ERRNO_MISC, "Header CRC error"));
        }

        let next_header_offset = le64dec(&hdr[12..20]).unwrap_or(0);
        if next_header_offset > i64::MAX as u64 {
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_MISC,
                "Malformed 7-Zip archive",
            ));
        }
        let next_header_size = le64dec(&hdr[20..28]).unwrap_or(0);
        if next_header_size > i64::MAX as u64 {
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_MISC,
                "Malformed 7-Zip archive",
            ));
        }
        let mut next_header_crc = le32dec(&hdr[28..32]).unwrap_or(0);

        if next_header_size == 0 {
            self.central_dir_loaded = true;
            return Ok(ArchiveStatus::Eof);
        }

        ctx.consume(32)?;
        if next_header_offset != 0 {
            if bytes_avail.saturating_sub(32) >= next_header_offset {
                ctx.consume(next_header_offset)?;
            } else {
                let target = self
                    .seek_base
                    .checked_add(next_header_offset)
                    .ok_or_else(|| ArchiveError::fatal(ARCHIVE_ERRNO_MISC, "Seek error"))?;
                Self::seek_compat(ctx, target, true)?;
            }
        }

        self.stream_offset = next_header_offset;
        self.header_offset = next_header_offset;
        self.header_bytes_remaining = next_header_size;
        self.header_crc32 = 0;
        self.header_is_encoded = false;
        self.header_is_being_read = true;
        self.has_encrypted_entries = EncryptionStatus::Unencrypted;
        let mut check_header_crc = true;

        let first_id = self.header_read_u8(ctx)?;
        match first_id {
            K_ENCODED_HEADER => {
                let enc_si = self.decode_encoded_header_info(ctx)?;
                if self.header_crc32 != next_header_crc {
                    return Err(ArchiveError::fatal(
                        ARCHIVE_ERRNO_MISC,
                        "Damaged 7-Zip archive",
                    ));
                }

                if enc_si.ci.folders[0].digest_defined {
                    next_header_crc = enc_si.ci.folders[0].digest;
                } else {
                    check_header_crc = false;
                }

                self.si = enc_si;
                let folder = self.si.ci.folders[0].clone();
                self.setup_decode_folder(ctx, Some(entry), &folder, true)?;
                self.header_bytes_remaining = self.folder_outbytes_remaining;
                self.seek_pack(ctx)?;
                self.si = StreamsInfo::default();
                self.header_is_encoded = true;
                self.header_crc32 = 0;

                let consumed_end = self.read_header_section(ctx, true)?;
                if !consumed_end && self.header_read_u8(ctx)? != K_END {
                    return Err(ArchiveError::fatal(
                        ARCHIVE_ERRNO_MISC,
                        "Malformed 7-Zip archive",
                    ));
                }
                if check_header_crc && self.header_crc32 != next_header_crc {
                    return Err(ArchiveError::fatal(
                        ARCHIVE_ERRNO_MISC,
                        "Malformed 7-Zip archive",
                    ));
                }
            }
            K_HEADER => {
                let consumed_end = self.read_header_section(ctx, false)?;
                if !consumed_end && self.header_read_u8(ctx)? != K_END {
                    return Err(ArchiveError::fatal(
                        ARCHIVE_ERRNO_MISC,
                        "Malformed 7-Zip archive",
                    ));
                }
                if check_header_crc && self.header_crc32 != next_header_crc {
                    return Err(ArchiveError::fatal(
                        ARCHIVE_ERRNO_MISC,
                        "Malformed 7-Zip archive",
                    ));
                }
            }
            other => {
                return Err(ArchiveError::fatal(
                    ARCHIVE_ERRNO_MISC,
                    format!("Unexpected Property ID = {other:X}"),
                ));
            }
        }

        // Clean up state used to decode the header.
        self.pack_stream_remaining = 0;
        self.pack_stream_index = 0;
        self.pack_stream_inbytes_remaining = 0;
        self.folder_outbytes_remaining = 0;
        self.uncompressed_pos = 0;
        self.uncompressed_len = 0;
        self.header_is_being_read = false;
        self.decoder = None;
        self.central_dir_loaded = true;

        Ok(ArchiveStatus::Ok)
    }

    // -----------------------------------------------------------------------
    // Decompression Initialization & Streaming Execution
    // -----------------------------------------------------------------------

    fn init_primary_codec(coder: &Coder, raw_out_size: u64) -> ArchiveResult<PrimaryCodec> {
        match coder.codec {
            CODEC_COPY => Ok(PrimaryCodec::Copy),
            CODEC_DEFLATE => Ok(PrimaryCodec::Deflate {
                inflate: InflateState::new_raw(),
                in_buf: vec![0u8; INPUT_BUF_SIZE],
                in_pos: 0,
                in_len: 0,
                eof: false,
            }),
            CODEC_BZ2 => Ok(PrimaryCodec::Reader(ReaderDriver::Pending(
                ReaderCodecSpec::Bzip2,
            ))),
            CODEC_ZSTD => Ok(PrimaryCodec::Reader(ReaderDriver::Pending(
                ReaderCodecSpec::Zstd,
            ))),
            CODEC_LZMA => {
                let props = Lzma1Props::decode(&coder.properties)
                    .map_err(|err| err.with_status(ArchiveStatus::Failed))?;
                if props.dict_size > MAX_LZMA_DICT_SIZE {
                    return Err(ArchiveError::failed(
                        ARCHIVE_ERRNO_MISC,
                        "LZMA dictionary size exceeds limit",
                    ));
                }
                let mem_kb = props
                    .decoder_memory_usage_kb()
                    .map_err(|err| err.with_status(ArchiveStatus::Failed))?;
                if mem_kb > MAX_LZMA_MEMLIMIT_KB {
                    return Err(ArchiveError::failed(
                        ARCHIVE_ERRNO_MISC,
                        "Lzma library error: Out of memory",
                    ));
                }
                Ok(PrimaryCodec::Reader(ReaderDriver::Pending(
                    ReaderCodecSpec::Lzma1 {
                        props,
                        uncompressed_size: raw_out_size,
                    },
                )))
            }
            CODEC_LZMA2 => {
                if coder.properties.len() != 1 {
                    return Err(ArchiveError::failed(
                        ARCHIVE_ERRNO_MISC,
                        "Lzma library error: Invalid options",
                    ));
                }
                let dict_size = decode_lzma2_dict_size(coder.properties[0])
                    .map_err(|err| err.with_status(ArchiveStatus::Failed))?;
                if dict_size > MAX_LZMA_DICT_SIZE {
                    return Err(ArchiveError::failed(
                        ARCHIVE_ERRNO_MISC,
                        "LZMA dictionary size exceeds limit",
                    ));
                }
                Ok(PrimaryCodec::Reader(ReaderDriver::Pending(
                    ReaderCodecSpec::Lzma2 { dict_size },
                )))
            }
            CODEC_PPMD => {
                if coder.properties.len() < 5 {
                    return Err(ArchiveError::failed(
                        ARCHIVE_ERRNO_MISC,
                        "Malformed PPMd parameter",
                    ));
                }
                let order = u32::from(coder.properties[0]);
                let msize = le32dec(&coder.properties[1..5]).unwrap_or(0);
                if !(PPMD7_MIN_ORDER..=PPMD7_MAX_ORDER).contains(&order)
                    || !(PPMD7_MIN_MEM_SIZE..=PPMD7_MAX_MEM_SIZE).contains(&msize)
                {
                    return Err(ArchiveError::failed(
                        ARCHIVE_ERRNO_MISC,
                        "Malformed PPMd parameter",
                    ));
                }
                if msize > MAX_DECODER_SIZE {
                    return Err(ArchiveError::fatal(
                        ARCHIVE_ERRNO_MISC,
                        "PPMd dictionary exceeds decoder memory limit",
                    ));
                }
                let model =
                    Ppmd7::new_with_limit(order, msize, MAX_DECODER_SIZE).map_err(|_| {
                        ArchiveError::fatal(ARCHIVE_ERRNO_MISC, "Couldn't allocate memory for PPMd")
                    })?;
                Ok(PrimaryCodec::Ppmd7 {
                    model: Box::new(model),
                    rc: Ppmd7zRangeDec::new(),
                    initialized: false,
                    failed: false,
                    in_buf: vec![0u8; INPUT_BUF_SIZE],
                    in_pos: 0,
                    in_len: 0,
                })
            }
            c if is_supported_filter(c) => Err(ArchiveError::failed(
                ARCHIVE_ERRNO_MISC,
                format!("Unexpected codec ID: {c:X}"),
            )),
            c if is_crypto_codec(c) => Err(ArchiveError::failed(
                ARCHIVE_ERRNO_MISC,
                format!("Crypto codec not supported yet (ID: 0x{c:X})"),
            )),
            c => Err(ArchiveError::failed(
                ARCHIVE_ERRNO_MISC,
                format!("Unknown codec ID: {c:X}"),
            )),
        }
    }

    fn init_secondary_filter(
        coder1: &Coder,
        coder2: Option<&Coder>,
        bcj2_streams: Option<[Vec<u8>; 3]>,
    ) -> ArchiveResult<SecondaryFilter> {
        let Some(c2) = coder2 else {
            return Ok(SecondaryFilter::None);
        };
        if !is_supported_filter(c2.codec) {
            return Err(ArchiveError::failed(
                ARCHIVE_ERRNO_MISC,
                format!("Unsupported filter {:x} for {:x}", c2.codec, coder1.codec),
            ));
        }
        if c2.codec == CODEC_DELTA {
            return Ok(SecondaryFilter::Delta(Box::new(
                DeltaDecoder::from_properties(&c2.properties)?,
            )));
        }
        if c2.codec == CODEC_X86_BCJ2 {
            let [call_s, jump_s, range_s] = bcj2_streams.ok_or_else(|| {
                ArchiveError::fatal(ARCHIVE_ERRNO_MISC, "Unsupported form of BCJ2 streams")
            })?;
            return Ok(SecondaryFilter::Bcj2 {
                decoder: Box::new(Bcj2Decoder::new(call_s, jump_s, range_s)),
                main_buf: vec![0u8; BCJ2_TMP_BUF_SIZE],
                main_pos: 0,
                main_len: 0,
            });
        }
        Ok(SecondaryFilter::Bcj(BcjDecoder::new(
            c2.codec,
            &c2.properties,
        )?))
    }

    fn setup_decode_folder(
        &mut self,
        ctx: &mut ReadContext<'_>,
        entry: Option<&mut ArchiveEntry>,
        folder: &Folder,
        is_header: bool,
    ) -> ArchiveResult<()> {
        let cname = if is_header {
            "archive header"
        } else {
            "file content"
        };
        let err_status = if is_header {
            ArchiveStatus::Fatal
        } else {
            ArchiveStatus::Failed
        };

        let mut found_bcj2 = 0usize;
        for coder in &folder.coders {
            if is_crypto_codec(coder.codec) {
                self.has_encrypted_entries = EncryptionStatus::Encrypted;
                if let Some(e) = entry {
                    e.set_is_data_encrypted(true);
                    if is_header {
                        e.set_is_metadata_encrypted(true);
                    }
                }
                return Err(ArchiveError::new(
                    err_status,
                    ARCHIVE_ERRNO_MISC,
                    format!("The {cname} is encrypted, but currently not supported"),
                ));
            }
            if coder.codec == CODEC_X86_BCJ2 {
                found_bcj2 += 1;
            }
        }
        if self.has_encrypted_entries == EncryptionStatus::DontKnow {
            self.has_encrypted_entries = EncryptionStatus::Unencrypted;
        }

        if folder.coders.is_empty()
            || (folder.coders.len() > 2 && found_bcj2 == 0)
            || found_bcj2 > 1
        {
            return Err(ArchiveError::new(
                err_status,
                ARCHIVE_ERRNO_MISC,
                format!("The {cname} is encoded with many filters, but currently not supported"),
            ));
        }

        if folder.coders.len() == 2 && found_bcj2 == 0 {
            if let (Some(n0), Some(n1)) = (
                compressor_name(folder.coders[0].codec),
                compressor_name(folder.coders[1].codec),
            ) {
                return Err(ArchiveError::new(
                    err_status,
                    ARCHIVE_ERRNO_MISC,
                    format!(
                        "The {cname} is compressed twice with chained compressors ({n0} and {n1}), which is not supported"
                    ),
                ));
            }
        }

        self.pack_stream_remaining = folder.num_packed_streams;
        self.pack_stream_index = folder.pack_index;
        self.folder_outbytes_remaining = folder.uncompressed_size();
        self.uncompressed_pos = 0;
        self.uncompressed_len = 0;

        if found_bcj2 == 1 {
            return self.setup_bcj2_folder(ctx, folder);
        }

        // Support standard `[compressor, filter]` order as well as reversed
        // `[filter, compressor]` when explicitly wired via bindPairs.
        let (coder1, coder2, raw_out_size) = if folder.coders.len() == 2 {
            let reversed = compressor_name(folder.coders[0].codec).is_none()
                && is_supported_filter(folder.coders[0].codec)
                && compressor_name(folder.coders[1].codec).is_some()
                && folder.bind_pairs.len() == 1
                && folder.bind_pairs[0].in_index == 0
                && folder.bind_pairs[0].out_index == 1;
            if reversed {
                (
                    &folder.coders[1],
                    Some(&folder.coders[0]),
                    folder.unpack_sizes.get(1).copied().unwrap_or(0),
                )
            } else {
                (
                    &folder.coders[0],
                    Some(&folder.coders[1]),
                    folder.unpack_sizes.first().copied().unwrap_or(0),
                )
            }
        } else {
            (
                &folder.coders[0],
                None,
                folder.unpack_sizes.first().copied().unwrap_or(0),
            )
        };

        let primary = Self::init_primary_codec(coder1, raw_out_size)
            .map_err(|err| err.with_status(ArchiveStatus::Fatal))?;
        let filter = Self::init_secondary_filter(coder1, coder2, None)
            .map_err(|err| err.with_status(ArchiveStatus::Fatal))?;

        self.decoder = Some(ActiveDecoder {
            primary,
            filter,
            raw_out_remaining: raw_out_size,
        });
        Ok(())
    }

    fn setup_bcj2_folder(
        &mut self,
        ctx: &mut ReadContext<'_>,
        folder: &Folder,
    ) -> ArchiveResult<()> {
        let fc = &folder.coders;
        let coder_copy = Coder {
            codec: CODEC_COPY,
            properties: Vec::new(),
        };

        let (coder1, coder2, scoders, sunpacks, idx, main_remaining) = if fc.len() == 4
            && fc[3].codec == CODEC_X86_BCJ2
            && folder.num_in_streams == 7
            && folder.num_out_streams == 4
            && self.pack_stream_remaining == 4
        {
            if !folder.bind_pairs.is_empty() && folder.bind_pairs[0].in_index == 5 {
                // Source type 1 (7zr)
                (
                    &fc[2],
                    &fc[3],
                    [&coder_copy, &fc[1], &fc[0]],
                    [
                        None,
                        Some(folder.unpack_sizes[1]),
                        Some(folder.unpack_sizes[0]),
                    ],
                    [1usize, 2, 0],
                    folder.unpack_sizes[2],
                )
            } else {
                let c1 = if fc[0].codec == CODEC_COPY && fc[1].codec == CODEC_COPY {
                    &fc[2]
                } else if fc[0].codec == CODEC_COPY && fc[2].codec == CODEC_COPY {
                    &fc[1]
                } else if fc[1].codec == CODEC_COPY && fc[2].codec == CODEC_COPY {
                    &fc[0]
                } else {
                    return Err(ArchiveError::fatal(
                        ARCHIVE_ERRNO_MISC,
                        "Unsupported form of BCJ2 streams",
                    ));
                };
                (
                    c1,
                    &fc[3],
                    [&coder_copy, &coder_copy, &coder_copy],
                    [None, None, None],
                    [0usize, 1, 2],
                    folder.unpack_sizes[2],
                )
            }
        } else if fc.len() == 2
            && fc[1].codec == CODEC_X86_BCJ2
            && self.pack_stream_remaining == 4
            && folder.num_in_streams == 5
            && folder.num_out_streams == 2
        {
            // Source type 0 (7z)
            (
                &fc[0],
                &fc[1],
                [&coder_copy, &coder_copy, &coder_copy],
                [None, None, None],
                [0usize, 1, 2],
                folder.unpack_sizes[0],
            )
        } else {
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_MISC,
                "Unsupported form of BCJ2 streams",
            ));
        };

        // Skip main pack stream for now (we decode the 3 sub-streams first).
        self.seek_pack(ctx)?;
        if self.pack_stream_inbytes_remaining > 0 {
            let skip = self.pack_stream_inbytes_remaining;
            ctx.consume(skip)?;
            self.stream_offset = self.stream_offset.saturating_add(skip);
            self.pack_stream_inbytes_remaining = 0;
        }

        // Decode the three BCJ2 sub-streams into bounded Vecs.
        let mut raw_subs: [Vec<u8>; 3] = [Vec::new(), Vec::new(), Vec::new()];
        for i in 0..3 {
            self.seek_pack(ctx)?;
            let target_size = sunpacks[i].unwrap_or(self.pack_stream_inbytes_remaining);
            if target_size > MAX_BCJ2_SUBSTREAM_BYTES as u64 {
                return Err(ArchiveError::fatal(
                    ARCHIVE_ERRNO_MISC,
                    "7-Zip sub-stream size exceeds platform maximum",
                ));
            }
            let target_usize = usize::try_from(target_size).unwrap_or(0);

            self.folder_outbytes_remaining = target_size;
            self.uncompressed_pos = 0;
            self.uncompressed_len = 0;
            let sub_primary = Self::init_primary_codec(scoders[i], target_size)
                .map_err(|err| err.with_status(ArchiveStatus::Fatal))?;
            self.decoder = Some(ActiveDecoder {
                primary: sub_primary,
                filter: SecondaryFilter::None,
                raw_out_remaining: target_size,
            });

            let mut out = Vec::new();
            out.try_reserve(target_usize.min(UBUFF_SIZE)).map_err(|_| {
                ArchiveError::fatal(ARCHIVE_ERRNO_MISC, "No memory for 7-Zip decompression")
            })?;

            while out.len() < target_usize {
                if self.uncompressed_pos >= self.uncompressed_len {
                    if self.folder_outbytes_remaining == 0 {
                        return Err(ArchiveError::fatal(
                            ARCHIVE_ERRNO_MISC,
                            "Damaged 7-Zip archive",
                        ));
                    }
                    self.extract_pack_stream(ctx)?;
                    if self.uncompressed_len == 0 {
                        return Err(ArchiveError::fatal(
                            ARCHIVE_ERRNO_MISC,
                            "Damaged 7-Zip archive",
                        ));
                    }
                }
                let avail = self.uncompressed_len - self.uncompressed_pos;
                let need = target_usize - out.len();
                let take = avail.min(need);
                if out.len().saturating_add(take) > MAX_BCJ2_SUBSTREAM_BYTES {
                    return Err(ArchiveError::fatal(
                        ARCHIVE_ERRNO_MISC,
                        "7-Zip sub-stream size exceeds platform maximum",
                    ));
                }
                out.extend_from_slice(
                    &self.uncompressed_buffer[self.uncompressed_pos..self.uncompressed_pos + take],
                );
                self.uncompressed_pos += take;
            }
            raw_subs[i] = out;
        }

        // Reorder decoded sub-streams into `[call, jump, range]`.
        let mut ordered = [Vec::new(), Vec::new(), Vec::new()];
        for i in 0..3 {
            ordered[i] = std::mem::take(&mut raw_subs[idx[i]]);
        }

        // Reset stream reader to decode the BCJ2 main stream.
        self.pack_stream_remaining = 1;
        self.pack_stream_index = folder.pack_index;
        self.folder_outbytes_remaining = folder.uncompressed_size();
        self.uncompressed_pos = 0;
        self.uncompressed_len = 0;

        let primary = Self::init_primary_codec(coder1, main_remaining)
            .map_err(|err| err.with_status(ArchiveStatus::Fatal))?;
        let filter = Self::init_secondary_filter(coder1, Some(coder2), Some(ordered))
            .map_err(|err| err.with_status(ArchiveStatus::Fatal))?;
        self.decoder = Some(ActiveDecoder {
            primary,
            filter,
            raw_out_remaining: main_remaining,
        });
        Ok(())
    }

    fn seek_pack(&mut self, ctx: &mut ReadContext<'_>) -> ArchiveResult<()> {
        if self.pack_stream_remaining == 0 {
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_MISC,
                "Damaged 7-Zip archive",
            ));
        }
        let idx = self.pack_stream_index;
        if idx >= self.si.pi.sizes.len() || idx >= self.si.pi.positions.len() {
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_MISC,
                "Damaged 7-Zip archive",
            ));
        }
        self.pack_stream_inbytes_remaining = self.si.pi.sizes[idx];
        let pack_offset = self.si.pi.positions[idx];
        if self.stream_offset != pack_offset {
            let target = self
                .seek_base
                .checked_add(pack_offset)
                .ok_or_else(|| ArchiveError::fatal(ARCHIVE_ERRNO_MISC, "Seek error"))?;
            Self::seek_compat(ctx, target, true)?;
            self.stream_offset = pack_offset;
        }
        self.pack_stream_index += 1;
        self.pack_stream_remaining -= 1;
        Ok(())
    }

    fn extract_pack_stream(&mut self, ctx: &mut ReadContext<'_>) -> ArchiveResult<()> {
        if self.uncompressed_buffer.len() < UBUFF_SIZE {
            self.uncompressed_buffer.resize(UBUFF_SIZE, 0);
        }
        self.uncompressed_pos = 0;
        self.uncompressed_len = 0;

        if self.folder_outbytes_remaining == 0 {
            return Ok(());
        }

        let Some(active) = self.decoder.as_mut() else {
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_MISC,
                "Damaged 7-Zip archive",
            ));
        };

        let out_cap = usize::try_from(
            self.folder_outbytes_remaining
                .min(self.uncompressed_buffer.len() as u64),
        )
        .unwrap_or(self.uncompressed_buffer.len());

        let produced = match &mut active.filter {
            SecondaryFilter::None => {
                let (n, _eof) = active.primary.decode(
                    ctx,
                    &mut self.pack_stream_inbytes_remaining,
                    &mut self.stream_offset,
                    &mut self.uncompressed_buffer[..out_cap],
                    active.raw_out_remaining,
                )?;
                active.raw_out_remaining = active.raw_out_remaining.saturating_sub(n as u64);
                n
            }
            SecondaryFilter::Delta(delta) => {
                let (n, _eof) = active.primary.decode(
                    ctx,
                    &mut self.pack_stream_inbytes_remaining,
                    &mut self.stream_offset,
                    &mut self.uncompressed_buffer[..out_cap],
                    active.raw_out_remaining,
                )?;
                active.raw_out_remaining = active.raw_out_remaining.saturating_sub(n as u64);
                delta.decode(&mut self.uncompressed_buffer[..n]);
                n
            }
            SecondaryFilter::Bcj(bcj) => {
                let lookahead = bcj.lookahead();
                let total_out = loop {
                    let odd = bcj.drain_odd_into(&mut self.uncompressed_buffer[..]);
                    if active.raw_out_remaining == 0 {
                        break odd;
                    }
                    let room = self.uncompressed_buffer.len() - odd;
                    let (raw_n, primary_eof) = active.primary.decode(
                        ctx,
                        &mut self.pack_stream_inbytes_remaining,
                        &mut self.stream_offset,
                        &mut self.uncompressed_buffer[odd..odd + room],
                        active.raw_out_remaining,
                    )?;
                    active.raw_out_remaining =
                        active.raw_out_remaining.saturating_sub(raw_n as u64);
                    let total_in = odd + raw_n;
                    let is_eof = active.raw_out_remaining == 0 || primary_eof;
                    if raw_n == 0 && !is_eof {
                        return Err(ArchiveError::fatal(
                            ARCHIVE_ERRNO_MISC,
                            "Damaged 7-Zip archive",
                        ));
                    }
                    let converted =
                        bcj.filter_chunk(&mut self.uncompressed_buffer[..total_in], is_eof);
                    if converted > 0 || is_eof {
                        break converted;
                    }
                    // Still accumulating lookahead bytes (fewer than `lookahead` bytes decoded so far).
                    debug_assert!(bcj.odd_len() <= lookahead);
                };
                total_out.min(out_cap)
            }
            SecondaryFilter::Bcj2 {
                decoder,
                main_buf,
                main_pos,
                main_len,
            } => {
                let mut out_written = 0usize;
                while out_written < out_cap {
                    if *main_pos == *main_len && active.raw_out_remaining > 0 {
                        let want =
                            usize::try_from(active.raw_out_remaining.min(main_buf.len() as u64))
                                .unwrap_or(main_buf.len());
                        let (n, _eof) = active.primary.decode(
                            ctx,
                            &mut self.pack_stream_inbytes_remaining,
                            &mut self.stream_offset,
                            &mut main_buf[..want],
                            active.raw_out_remaining,
                        )?;
                        active.raw_out_remaining =
                            active.raw_out_remaining.saturating_sub(n as u64);
                        *main_pos = 0;
                        *main_len = n;
                        if n == 0 && !decoder.has_pending_output() {
                            break;
                        }
                    }

                    let (consumed, written) = decoder.decode(
                        &main_buf[*main_pos..*main_len],
                        &mut self.uncompressed_buffer[out_written..out_cap],
                    )?;
                    *main_pos += consumed;
                    out_written += written;
                    if consumed == 0 && written == 0 {
                        break;
                    }
                    if out_written > 0 && *main_pos == *main_len {
                        break;
                    }
                }
                out_written
            }
        };

        if produced == 0 {
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_MISC,
                "Damaged 7-Zip archive",
            ));
        }

        let delivered = produced.min(out_cap);
        self.folder_outbytes_remaining = self
            .folder_outbytes_remaining
            .saturating_sub(delivered as u64);
        self.uncompressed_pos = 0;
        self.uncompressed_len = delivered;
        Ok(())
    }

    fn read_stream_into(
        &mut self,
        ctx: &mut ReadContext<'_>,
        dst: &mut [u8],
    ) -> ArchiveResult<usize> {
        if dst.is_empty() {
            return Ok(0);
        }

        if self.uncompressed_pos < self.uncompressed_len {
            let avail = self.uncompressed_len - self.uncompressed_pos;
            let n = dst.len().min(avail);
            dst[..n].copy_from_slice(
                &self.uncompressed_buffer[self.uncompressed_pos..self.uncompressed_pos + n],
            );
            self.uncompressed_pos += n;
            return Ok(n);
        }

        if self.folder_outbytes_remaining > 0 {
            self.extract_pack_stream(ctx)?;
            let avail = self.uncompressed_len - self.uncompressed_pos;
            let n = dst.len().min(avail);
            dst[..n].copy_from_slice(
                &self.uncompressed_buffer[self.uncompressed_pos..self.uncompressed_pos + n],
            );
            self.uncompressed_pos += n;
            return Ok(n);
        }

        // Current folder exhausted.
        if self.pack_stream_remaining == 0 {
            if self.header_is_being_read {
                return Err(ArchiveError::fatal(
                    ARCHIVE_ERRNO_MISC,
                    "Malformed 7-Zip archive",
                ));
            }

            let entry_folder = self
                .current_entry_index
                .and_then(|idx| self.entries.get(idx))
                .and_then(|e| e.folder_index);

            let mut skip_bytes = 0u64;
            if let Some(ef) = entry_folder {
                if self.folder_index != ef
                    || self
                        .si
                        .ci
                        .folders
                        .get(ef)
                        .is_some_and(|f| f.skipped_bytes > 0)
                {
                    self.folder_index = ef;
                    skip_bytes = self.si.ci.folders[self.folder_index].skipped_bytes;
                    self.si.ci.folders[self.folder_index].skipped_bytes = 0;
                }
            }

            if self.folder_index >= self.si.ci.folders.len() {
                return Ok(0);
            }

            let folder = self.si.ci.folders[self.folder_index].clone();
            self.setup_decode_folder(ctx, None, &folder, false)?;
            self.folder_index += 1;

            self.seek_pack(ctx)?;

            // Skip any bytes deferred during list-mode skip_stream.
            while skip_bytes > 0 {
                if self.uncompressed_pos >= self.uncompressed_len {
                    if self.folder_outbytes_remaining == 0 {
                        return Err(ArchiveError::file_format("Truncated 7-Zip file body"));
                    }
                    self.extract_pack_stream(ctx)?;
                }
                let avail = (self.uncompressed_len - self.uncompressed_pos) as u64;
                let take = usize::try_from(skip_bytes.min(avail)).unwrap_or(0);
                self.uncompressed_pos += take;
                skip_bytes -= take as u64;
            }
        } else {
            self.seek_pack(ctx)?;
        }

        if self.uncompressed_pos >= self.uncompressed_len {
            if self.folder_outbytes_remaining == 0 {
                return Ok(0);
            }
            self.extract_pack_stream(ctx)?;
        }

        let avail = self.uncompressed_len - self.uncompressed_pos;
        let n = dst.len().min(avail);
        dst[..n].copy_from_slice(
            &self.uncompressed_buffer[self.uncompressed_pos..self.uncompressed_pos + n],
        );
        self.uncompressed_pos += n;
        Ok(n)
    }

    fn skip_stream(&mut self, ctx: &mut ReadContext<'_>, skip_bytes: u64) -> ArchiveResult<()> {
        if skip_bytes == 0 {
            return Ok(());
        }

        // Optimization for list mode: defer decompression until an entry is actually read.
        if self.folder_index == 0 {
            if let Some(fidx) = self
                .current_entry_index
                .and_then(|idx| self.entries.get(idx))
                .and_then(|e| e.folder_index)
            {
                if let Some(folder) = self.si.ci.folders.get_mut(fidx) {
                    folder.skipped_bytes = folder
                        .skipped_bytes
                        .checked_add(skip_bytes)
                        .ok_or_else(|| ArchiveError::file_format("Too many bytes to skip"))?;
                    return Ok(());
                }
            }
        }

        let mut remaining = skip_bytes;
        let mut scratch = [0u8; UBUFF_SIZE];
        while remaining > 0 {
            let want =
                usize::try_from(remaining.min(scratch.len() as u64)).unwrap_or(scratch.len());
            let n = self.read_stream_into(ctx, &mut scratch[..want])?;
            if n == 0 {
                return Err(ArchiveError::file_format("Truncated 7-Zip file body"));
            }
            remaining -= n as u64;
        }
        Ok(())
    }

    fn read_entry_chunk(
        &mut self,
        ctx: &mut ReadContext<'_>,
        buf: &mut Vec<u8>,
    ) -> ArchiveResult<ReadDataStatus> {
        if self.has_encrypted_entries == EncryptionStatus::DontKnow {
            self.has_encrypted_entries = EncryptionStatus::Unencrypted;
        }

        if self.end_of_entry {
            return Ok(ReadDataStatus::Eof {
                offset: self.entry_offset,
            });
        }

        let want = usize::try_from(
            self.entry_bytes_remaining
                .min(UBUFF_SIZE.min(MAX_READ) as u64),
        )
        .unwrap_or(UBUFF_SIZE);
        buf.resize(want, 0);

        let bytes = self.read_stream_into(ctx, &mut buf[..want])?;
        if bytes == 0 {
            buf.clear();
            return Err(ArchiveError::file_format("Truncated 7-Zip file body"));
        }
        buf.truncate(bytes);

        self.entry_bytes_remaining -= bytes as u64;
        if self.entry_bytes_remaining == 0 {
            self.end_of_entry = true;
        }

        let mut crc_mismatch: Option<(u32, u32)> = None;
        if let Some(entry_idx) = self.current_entry_index {
            if let Some(zentry) = self.entries.get(entry_idx) {
                if (zentry.flg & CRC32_IS_SET) != 0 {
                    self.entry_crc32 = crc32_update(self.entry_crc32, &buf[..bytes]);
                    if self.end_of_entry {
                        if let Some(ss_idx) = zentry.ss_index {
                            let expected = self.si.ss.digests[ss_idx];
                            if expected != self.entry_crc32 {
                                crc_mismatch = Some((self.entry_crc32, expected));
                            }
                        }
                    }
                }
            }
        }

        let offset = self.entry_offset;
        self.entry_offset = self
            .entry_offset
            .checked_add(bytes as i64)
            .ok_or_else(|| ArchiveError::file_format("7-Zip entry offset overflow"))?;

        if let Some((actual, expected)) = crc_mismatch {
            ctx.set_error(
                ARCHIVE_ERRNO_MISC,
                format!("7-Zip bad CRC: 0x{actual:x} should be 0x{expected:x}"),
            );
            Ok(ReadDataStatus::Warn { offset, len: bytes })
        } else {
            Ok(ReadDataStatus::Data { offset, len: bytes })
        }
    }
}

impl ReadFormat for SevenZipReader {
    #[inline]
    fn name(&self) -> &str {
        "7zip"
    }

    #[inline]
    fn supports_options(&self) -> bool {
        false
    }

    fn bid(&mut self, ctx: &mut ReadContext<'_>, best_bid: i32) -> ArchiveResult<i32> {
        if best_bid > 48 {
            return Ok(-1);
        }
        match Self::get_data_offset(ctx, false) {
            Ok(_) => Ok(48),
            Err(_) => Ok(0),
        }
    }

    fn read_header(
        &mut self,
        ctx: &mut ReadContext<'_>,
        entry: &mut ArchiveEntry,
    ) -> ArchiveResult<ArchiveStatus> {
        if self.has_encrypted_entries == EncryptionStatus::DontKnow {
            self.has_encrypted_entries = EncryptionStatus::Unencrypted;
        }

        ctx.set_format(FormatCode::SEVEN_ZIP, "7-Zip");

        if !self.central_dir_loaded {
            let status = self.slurp_central_directory(ctx, entry)?;
            if status == ArchiveStatus::Eof {
                return Ok(ArchiveStatus::Eof);
            }
            self.next_entry_index = 0;
        }

        if self.next_entry_index >= self.entries.len() {
            self.current_entry_index = None;
            return Ok(ArchiveStatus::Eof);
        }

        let idx = self.next_entry_index;
        self.next_entry_index += 1;
        self.current_entry_index = Some(idx);

        self.entry_offset = 0;
        self.end_of_entry = false;
        self.entry_crc32 = 0;

        if self.sconv_utf16le.is_none() {
            self.sconv_utf16le = Some(
                StringConv::from_charset("UTF-16LE", true)
                    .map_err(|err| err.with_status(ArchiveStatus::Fatal))?,
            );
        }

        let mut ret = ArchiveStatus::Ok;

        // Check whether this entry's folder uses a crypto codec.
        if let Some(fidx) = self.entries[idx].folder_index {
            if let Some(folder) = self.si.ci.folders.get(fidx) {
                if folder.coders.iter().any(|c| is_crypto_codec(c.codec)) {
                    entry.set_is_data_encrypted(true);
                    self.has_encrypted_entries = EncryptionStatus::Encrypted;
                }
            }
        }

        // Convert UTF-16LE pathname (or default to "data" when kName was absent).
        match self.entries[idx].utf16name.as_deref() {
            None => {
                entry.set_pathname("data");
            }
            Some(utf16_bytes) => {
                let sconv = self.sconv_utf16le.as_ref();
                match entry.copy_pathname_l(utf16_bytes, sconv) {
                    Ok(true) => {}
                    Ok(false) => {
                        let cs_name = sconv.map_or("UTF-16LE", StringConv::charset_name);
                        ctx.set_error(
                            ARCHIVE_ERRNO_FILE_FORMAT,
                            format!(
                                "Pathname cannot be converted from {cs_name} to current locale"
                            ),
                        );
                        ret = ArchiveStatus::Warn;
                    }
                    Err(err) => return Err(err.with_status(ArchiveStatus::Fatal)),
                }
            }
        }

        let zentry = &self.entries[idx];
        entry.set_mode(zentry.mode);
        if (zentry.flg & MTIME_IS_SET) != 0 {
            entry.set_mtime(zentry.mtime, i64::from(zentry.mtime_ns));
        }
        if (zentry.flg & CTIME_IS_SET) != 0 {
            entry.set_ctime(zentry.ctime, i64::from(zentry.ctime_ns));
        }
        if (zentry.flg & ATIME_IS_SET) != 0 {
            entry.set_atime(zentry.atime, i64::from(zentry.atime_ns));
        }

        if let Some(ss_idx) = zentry.ss_index {
            let size = self.si.ss.unpack_sizes[ss_idx];
            self.entry_bytes_remaining = size;
            entry.set_size(size as i64);
        } else {
            self.entry_bytes_remaining = 0;
            entry.set_size(0);
        }

        // Translate Windows attributes to fflags text.
        let supported_attrs =
            FILE_ATTRIBUTE_READONLY | FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM;
        if (zentry.attr & supported_attrs) != 0 {
            let mut flags = String::new();
            if (zentry.attr & FILE_ATTRIBUTE_READONLY) != 0 {
                flags.push_str(",rdonly");
            }
            if (zentry.attr & FILE_ATTRIBUTE_HIDDEN) != 0 {
                flags.push_str(",hidden");
            }
            if (zentry.attr & FILE_ATTRIBUTE_SYSTEM) != 0 {
                flags.push_str(",system");
            }
            if let Some(trimmed) = flags.strip_prefix(',') {
                entry.copy_fflags_text(trimmed);
            }
        }

        if self.entry_bytes_remaining == 0 {
            self.end_of_entry = true;
        }

        // Symlink targets are stored as the UTF-8 payload of the entry.
        if (self.entries[idx].mode & AE_IFMT) == AE_IFLNK {
            if self.entry_bytes_remaining > MAX_SYMLINK_SIZE {
                return Err(ArchiveError::fatal(
                    ARCHIVE_ERRNO_MISC,
                    "Rejecting malformed 7zip archive: symlink contents exceed 1 megabyte",
                ));
            }
            let mut symname = Vec::new();
            let mut chunk = Vec::new();
            while self.entry_bytes_remaining > 0 {
                match self.read_entry_chunk(ctx, &mut chunk)? {
                    ReadDataStatus::Data { len, .. } => {
                        symname.extend_from_slice(&chunk[..len]);
                    }
                    ReadDataStatus::StreamSlice { len, .. } => {
                        symname.extend_from_slice(&ctx.last_slice()[..len]);
                    }
                    ReadDataStatus::Warn { len, .. } => {
                        symname.extend_from_slice(&chunk[..len]);
                        ret = ArchiveStatus::Warn;
                    }
                    ReadDataStatus::Eof { .. } => break,
                }
            }
            if symname.is_empty() {
                let new_mode = (self.entries[idx].mode & !AE_IFMT) | AE_IFREG;
                self.entries[idx].mode = new_mode;
                entry.set_mode(new_mode);
            } else {
                if self.sconv_utf8.is_none() {
                    self.sconv_utf8 = Some(
                        StringConv::from_charset("UTF-8", true)
                            .map_err(|err| err.with_status(ArchiveStatus::Fatal))?,
                    );
                }
                let _ = entry.copy_symlink_l(Some(&symname), self.sconv_utf8.as_ref());
            }
            entry.set_size(0);
            self.entry_offset = 0;
        }

        Ok(ret)
    }

    fn read_data(
        &mut self,
        ctx: &mut ReadContext<'_>,
        buf: &mut Vec<u8>,
    ) -> ArchiveResult<ReadDataStatus> {
        self.read_entry_chunk(ctx, buf)
    }

    fn read_data_skip(&mut self, ctx: &mut ReadContext<'_>) -> ArchiveResult<ArchiveStatus> {
        if self.end_of_entry {
            return Ok(ArchiveStatus::Ok);
        }
        let rem = self.entry_bytes_remaining;
        self.skip_stream(ctx, rem)?;
        self.entry_bytes_remaining = 0;
        self.end_of_entry = true;
        Ok(ArchiveStatus::Ok)
    }

    #[inline]
    fn capabilities(&self) -> ReadFormatCaps {
        ReadFormatCaps::ENCRYPT_DATA | ReadFormatCaps::ENCRYPT_METADATA
    }

    #[inline]
    fn has_encrypted_entries(&self) -> EncryptionStatus {
        self.has_encrypted_entries
    }

    fn cleanup(&mut self) -> ArchiveResult<()> {
        self.decoder = None;
        self.uncompressed_buffer.clear();
        self.entries.clear();
        self.si = StreamsInfo::default();
        Ok(())
    }
}

/// Stateless factory for [`SevenZipReader`].
#[derive(Debug, Default, Clone, Copy)]
pub struct SevenZipReadFactory;

impl ReadFormatFactory for SevenZipReadFactory {
    #[inline]
    fn name(&self) -> &'static str {
        "7zip"
    }

    #[inline]
    fn format_code(&self) -> FormatCode {
        FormatCode::SEVEN_ZIP
    }

    #[inline]
    fn create(&self) -> Box<dyn ReadFormat> {
        Box::new(SevenZipReader::new())
    }

    #[inline]
    fn handler_key(&self) -> Option<(std::any::TypeId, &'static str)> {
        Some((std::any::TypeId::of::<SevenZipReader>(), "7zip"))
    }

    fn stateless_bid(
        &self,
        ctx: &mut ReadContext<'_>,
        best_bid: i32,
    ) -> ArchiveResult<Option<i32>> {
        if best_bid > 48 {
            return Ok(Some(-1));
        }
        match SevenZipReader::get_data_offset(ctx, false) {
            Ok(_) => Ok(Some(48)),
            Err(_) => Ok(Some(0)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bcj::{DeltaEncoder, CODEC_ARM, CODEC_CRYPTO_AES_256_SHA_256, CODEC_X86};
    use libarchive_core::time::unix_to_ntfs;
    use libarchive_engine::ArchiveReader;
    use libarchive_filters::{
        bzip2_compress, compress_raw_lzma1, compress_raw_lzma2, compress_zstd, deflate_raw,
    };
    use libarchive_ppmd::{Ppmd7, Ppmd7zRangeEnc};

    // -----------------------------------------------------------------------
    // Minimal 7-Zip Test Archive Builder
    // -----------------------------------------------------------------------

    fn enc_u64(out: &mut Vec<u8>, val: u64) {
        if val < 0x80 {
            out.push(val as u8);
            return;
        }
        let mut mask = 0x80u8;
        let mut prefix = 0u8;
        let mut bytes = Vec::new();
        let mut v = val;
        for i in 0..8 {
            if v < (u64::from(mask) << (8 * i)) {
                prefix |= (v >> (8 * i)) as u8;
                out.push(prefix);
                out.extend_from_slice(&bytes);
                return;
            }
            prefix |= mask;
            bytes.push((v >> (8 * i)) as u8);
            v &= !(0xFFu64 << (8 * i));
            mask >>= 1;
        }
        out.push(0xFF);
        out.extend_from_slice(&val.to_le_bytes());
    }

    fn enc_utf16le_z(s: &str) -> Vec<u8> {
        let mut out = Vec::new();
        for u in s.encode_utf16() {
            out.extend_from_slice(&u.to_le_bytes());
        }
        out.extend_from_slice(&[0, 0]);
        out
    }

    fn enc_bools(bools: &[bool]) -> Vec<u8> {
        let mut out = vec![0u8; bools.len().div_ceil(8)];
        for (i, &b) in bools.iter().enumerate() {
            if b {
                out[i / 8] |= 0x80 >> (i % 8);
            }
        }
        out
    }

    struct TestCoder {
        id: Vec<u8>,
        num_in: usize,
        num_out: usize,
        props: Vec<u8>,
    }

    impl TestCoder {
        fn simple(id: &[u8], props: &[u8]) -> Self {
            Self {
                id: id.to_vec(),
                num_in: 1,
                num_out: 1,
                props: props.to_vec(),
            }
        }
    }

    struct TestFolder {
        coders: Vec<TestCoder>,
        bind_pairs: Vec<(usize, usize)>,
        packed_indices: Vec<usize>,
        unpack_sizes: Vec<u64>,
        folder_crc: Option<u32>,
        substream_sizes: Vec<u64>,
        substream_crcs: Vec<Option<u32>>,
    }

    struct TestEntry {
        name: Option<String>,
        is_empty_stream: bool,
        is_empty_file: bool,
        attr: Option<u32>,
        mtime: Option<(i64, u32)>,
        atime: Option<(i64, u32)>,
        ctime: Option<(i64, u32)>,
    }

    fn write_folder_meta(out: &mut Vec<u8>, f: &TestFolder) {
        enc_u64(out, f.coders.len() as u64);
        for c in &f.coders {
            let mut flags = (c.id.len() as u8) & 0x0F;
            let simple = c.num_in == 1 && c.num_out == 1;
            if !simple {
                flags |= 0x10;
            }
            if !c.props.is_empty() {
                flags |= 0x20;
            }
            out.push(flags);
            out.extend_from_slice(&c.id);
            if !simple {
                enc_u64(out, c.num_in as u64);
                enc_u64(out, c.num_out as u64);
            }
            if !c.props.is_empty() {
                enc_u64(out, c.props.len() as u64);
                out.extend_from_slice(&c.props);
            }
        }
        for &(in_i, out_i) in &f.bind_pairs {
            enc_u64(out, in_i as u64);
            enc_u64(out, out_i as u64);
        }
        for &p in &f.packed_indices {
            enc_u64(out, p as u64);
        }
    }

    fn build_streams_info(
        pack_pos: u64,
        pack_sizes: &[u64],
        folders: &[TestFolder],
        omit_substreams: bool,
    ) -> Vec<u8> {
        let mut out = Vec::new();
        if !pack_sizes.is_empty() {
            out.push(K_PACK_INFO);
            enc_u64(&mut out, pack_pos);
            enc_u64(&mut out, pack_sizes.len() as u64);
            out.push(K_SIZE);
            for &sz in pack_sizes {
                enc_u64(&mut out, sz);
            }
            out.push(K_END);
        }
        if !folders.is_empty() {
            out.push(K_UNPACK_INFO);
            out.push(K_FOLDER);
            enc_u64(&mut out, folders.len() as u64);
            out.push(0); // external = 0
            for f in folders {
                write_folder_meta(&mut out, f);
            }
            out.push(K_CODERS_UNPACK_SIZE);
            for f in folders {
                for &sz in &f.unpack_sizes {
                    enc_u64(&mut out, sz);
                }
            }
            if folders.iter().any(|f| f.folder_crc.is_some()) {
                out.push(K_CRC);
                let defs: Vec<bool> = folders.iter().map(|f| f.folder_crc.is_some()).collect();
                if defs.iter().all(|&d| d) {
                    out.push(1);
                } else {
                    out.push(0);
                    out.extend_from_slice(&enc_bools(&defs));
                }
                for f in folders {
                    if let Some(c) = f.folder_crc {
                        out.extend_from_slice(&c.to_le_bytes());
                    }
                }
            }
            out.push(K_END);
        }
        if !omit_substreams && !folders.is_empty() {
            out.push(K_SUB_STREAMS_INFO);
            if folders.iter().any(|f| f.substream_sizes.len() != 1) {
                out.push(K_NUM_UNPACK_STREAM);
                for f in folders {
                    enc_u64(&mut out, f.substream_sizes.len() as u64);
                }
            }
            if folders.iter().any(|f| f.substream_sizes.len() > 1) {
                out.push(K_SIZE);
                for f in folders {
                    if f.substream_sizes.len() > 1 {
                        for &sz in &f.substream_sizes[..f.substream_sizes.len() - 1] {
                            enc_u64(&mut out, sz);
                        }
                    }
                }
            }
            let mut need_crcs = Vec::new();
            for f in folders {
                if f.substream_sizes.len() != 1 || f.folder_crc.is_none() {
                    need_crcs.extend_from_slice(&f.substream_crcs);
                }
            }
            if !need_crcs.is_empty() && need_crcs.iter().any(|c| c.is_some()) {
                out.push(K_CRC);
                let defs: Vec<bool> = need_crcs.iter().map(|c| c.is_some()).collect();
                if defs.iter().all(|&d| d) {
                    out.push(1);
                } else {
                    out.push(0);
                    out.extend_from_slice(&enc_bools(&defs));
                }
                for c in need_crcs.into_iter().flatten() {
                    out.extend_from_slice(&c.to_le_bytes());
                }
            }
            out.push(K_END);
        }
        out.push(K_END);
        out
    }

    fn build_header(
        pack_sizes: &[u64],
        folders: &[TestFolder],
        entries: &[TestEntry],
        omit_substreams: bool,
    ) -> Vec<u8> {
        let mut hdr = Vec::new();
        hdr.push(K_HEADER);

        if !folders.is_empty() {
            hdr.push(K_MAIN_STREAMS_INFO);
            hdr.extend_from_slice(&build_streams_info(0, pack_sizes, folders, omit_substreams));
        }

        if !entries.is_empty() {
            hdr.push(K_FILES_INFO);
            enc_u64(&mut hdr, entries.len() as u64);

            let empty_streams: Vec<bool> = entries.iter().map(|e| e.is_empty_stream).collect();
            if empty_streams.iter().any(|&b| b) {
                let bytes = enc_bools(&empty_streams);
                hdr.push(K_EMPTY_STREAM);
                enc_u64(&mut hdr, bytes.len() as u64);
                hdr.extend_from_slice(&bytes);

                let empty_files: Vec<bool> = entries
                    .iter()
                    .filter(|e| e.is_empty_stream)
                    .map(|e| e.is_empty_file)
                    .collect();
                if empty_files.iter().any(|&b| b) {
                    let ef_bytes = enc_bools(&empty_files);
                    hdr.push(K_EMPTY_FILE);
                    enc_u64(&mut hdr, ef_bytes.len() as u64);
                    hdr.extend_from_slice(&ef_bytes);
                }
            }

            if entries.iter().any(|e| e.name.is_some()) {
                let mut names = vec![0u8]; // external = 0
                for e in entries {
                    let n = e.name.as_deref().unwrap_or("x");
                    names.extend_from_slice(&enc_utf16le_z(n));
                }
                hdr.push(K_NAME);
                enc_u64(&mut hdr, names.len() as u64);
                hdr.extend_from_slice(&names);
            }

            for (tag, getter) in [
                (
                    K_MTIME,
                    (|e: &TestEntry| e.mtime) as fn(&TestEntry) -> Option<(i64, u32)>,
                ),
                (
                    K_ATIME,
                    (|e: &TestEntry| e.atime) as fn(&TestEntry) -> Option<(i64, u32)>,
                ),
                (
                    K_CTIME,
                    (|e: &TestEntry| e.ctime) as fn(&TestEntry) -> Option<(i64, u32)>,
                ),
            ] {
                if entries.iter().any(|e| getter(e).is_some()) {
                    let mut prop = Vec::new();
                    let defs: Vec<bool> = entries.iter().map(|e| getter(e).is_some()).collect();
                    if defs.iter().all(|&d| d) {
                        prop.push(1);
                    } else {
                        prop.push(0);
                        prop.extend_from_slice(&enc_bools(&defs));
                    }
                    prop.push(0); // external = 0
                    for e in entries {
                        if let Some((sec, ns)) = getter(e) {
                            let ntfs = unix_to_ntfs(sec, ns);
                            prop.extend_from_slice(&ntfs.to_le_bytes());
                        }
                    }
                    hdr.push(tag);
                    enc_u64(&mut hdr, prop.len() as u64);
                    hdr.extend_from_slice(&prop);
                }
            }

            if entries.iter().any(|e| e.attr.is_some()) {
                let mut prop = Vec::new();
                let defs: Vec<bool> = entries.iter().map(|e| e.attr.is_some()).collect();
                if defs.iter().all(|&d| d) {
                    prop.push(1);
                } else {
                    prop.push(0);
                    prop.extend_from_slice(&enc_bools(&defs));
                }
                prop.push(0); // external = 0
                for e in entries {
                    if let Some(a) = e.attr {
                        prop.extend_from_slice(&a.to_le_bytes());
                    }
                }
                hdr.push(K_ATTRIBUTES);
                enc_u64(&mut hdr, prop.len() as u64);
                hdr.extend_from_slice(&prop);
            }

            hdr.push(K_END); // end FilesInfo
        }

        hdr.push(K_END); // end Header
        hdr
    }

    fn build_7z_archive(packed_data: &[u8], header_bytes: &[u8]) -> Vec<u8> {
        let mut archive = Vec::with_capacity(32 + packed_data.len() + header_bytes.len());
        archive.extend_from_slice(&SEVENZIP_SIGNATURE);
        archive.extend_from_slice(&[0x00, 0x04]); // version 0.4

        let mut start_info = [0u8; 20];
        start_info[0..8].copy_from_slice(&(packed_data.len() as u64).to_le_bytes());
        start_info[8..16].copy_from_slice(&(header_bytes.len() as u64).to_le_bytes());
        start_info[16..20].copy_from_slice(&crc32(header_bytes).to_le_bytes());

        archive.extend_from_slice(&crc32(&start_info).to_le_bytes());
        archive.extend_from_slice(&start_info);
        archive.extend_from_slice(packed_data);
        archive.extend_from_slice(header_bytes);
        archive
    }

    fn open_7z(data: &[u8]) -> ArchiveReader<'_> {
        let mut r = ArchiveReader::new();
        r.register_format(Box::new(SevenZipReader::new())).unwrap();
        r.open_memory(data).unwrap();
        r
    }

    fn read_all_entries(data: &[u8]) -> Vec<(ArchiveEntry, Vec<u8>)> {
        let mut r = open_7z(data);
        let mut out = Vec::new();
        while let Some((entry, status)) = r.next_header().unwrap() {
            assert_eq!(status, ArchiveStatus::Ok);
            assert_eq!(r.format(), FormatCode::SEVEN_ZIP);
            assert_eq!(r.format_name(), Some("7-Zip"));
            let mut body = Vec::new();
            let mut buf = [0u8; 4096];
            loop {
                let n = r.read_data(&mut buf).unwrap();
                if n == 0 {
                    break;
                }
                body.extend_from_slice(&buf[..n]);
            }
            out.push((entry, body));
        }
        out
    }

    fn ppmd7_compress(data: &[u8], order: u32, mem_size: u32) -> (Vec<u8>, Vec<u8>) {
        let mut model = Ppmd7::new(order, mem_size).unwrap();
        let mut rc = Ppmd7zRangeEnc::new();
        let mut out = Vec::new();
        for &b in data {
            model.encode_symbol(&mut rc, &mut out, b).unwrap();
        }
        rc.flush_data(&mut out);
        let mut props = Vec::with_capacity(5);
        props.push(order as u8);
        props.extend_from_slice(&mem_size.to_le_bytes());
        (out, props)
    }

    fn single_file_archive(
        name: Option<&str>,
        raw: &[u8],
        packed: &[u8],
        coders: Vec<TestCoder>,
        bind_pairs: Vec<(usize, usize)>,
        unpack_sizes: Vec<u64>,
        omit_substreams: bool,
    ) -> Vec<u8> {
        let crc = crc32(raw);
        let folder = TestFolder {
            coders,
            bind_pairs,
            packed_indices: Vec::new(),
            unpack_sizes,
            folder_crc: Some(crc),
            substream_sizes: vec![raw.len() as u64],
            substream_crcs: vec![Some(crc)],
        };
        let entry = TestEntry {
            name: name.map(ToOwned::to_owned),
            is_empty_stream: false,
            is_empty_file: false,
            attr: Some((AE_IFREG | 0o644) << 16 | FILE_ATTRIBUTE_UNIX_EXTENSION),
            mtime: Some((1_700_000_000, 123_456_700)),
            atime: None,
            ctime: None,
        };
        let hdr = build_header(&[packed.len() as u64], &[folder], &[entry], omit_substreams);
        build_7z_archive(packed, &hdr)
    }

    #[test]
    fn read_all_seven_primary_codecs() {
        let payload: Vec<u8> = (0..12_345usize)
            .map(|i| b"The quick brown fox jumps over the lazy dog 0123456789\n"[i % 55])
            .collect();

        // 1. Copy
        let ar = single_file_archive(
            Some("copy.txt"),
            &payload,
            &payload,
            vec![TestCoder::simple(&[0x00], &[])],
            vec![],
            vec![payload.len() as u64],
            false,
        );
        let entries = read_all_entries(&ar);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].0.pathname(), Some("copy.txt"));
        assert_eq!(entries[0].1, payload);

        // 2. Deflate
        let def = deflate_raw(&payload, 6).unwrap();
        let ar = single_file_archive(
            Some("deflate.txt"),
            &payload,
            &def,
            vec![TestCoder::simple(&[0x04, 0x01, 0x08], &[])],
            vec![],
            vec![payload.len() as u64],
            false,
        );
        assert_eq!(read_all_entries(&ar)[0].1, payload);

        // 3. BZip2
        let bz = bzip2_compress(&payload, 6).unwrap();
        let ar = single_file_archive(
            Some("bzip2.txt"),
            &payload,
            &bz,
            vec![TestCoder::simple(&[0x04, 0x02, 0x02], &[])],
            vec![],
            vec![payload.len() as u64],
            false,
        );
        assert_eq!(read_all_entries(&ar)[0].1, payload);

        // 4. LZMA1 (without EOPM, matching 7-Zip)
        let (lzma1, lzma1_props) = compress_raw_lzma1(&payload, 3, false).unwrap();
        let ar = single_file_archive(
            Some("lzma1.txt"),
            &payload,
            &lzma1,
            vec![TestCoder::simple(&[0x03, 0x01, 0x01], &lzma1_props)],
            vec![],
            vec![payload.len() as u64],
            false,
        );
        assert_eq!(read_all_entries(&ar)[0].1, payload);

        // 5. LZMA2
        let (lzma2, dict_prop) = compress_raw_lzma2(&payload, 3).unwrap();
        let ar = single_file_archive(
            Some("lzma2.txt"),
            &payload,
            &lzma2,
            vec![TestCoder::simple(&[0x21], &[dict_prop])],
            vec![],
            vec![payload.len() as u64],
            false,
        );
        assert_eq!(read_all_entries(&ar)[0].1, payload);

        // 6. PPMd7
        let (ppmd, ppmd_props) = ppmd7_compress(&payload, 6, 1 << 20);
        let ar = single_file_archive(
            Some("ppmd7.txt"),
            &payload,
            &ppmd,
            vec![TestCoder::simple(&[0x03, 0x04, 0x01], &ppmd_props)],
            vec![],
            vec![payload.len() as u64],
            false,
        );
        assert_eq!(read_all_entries(&ar)[0].1, payload);

        // 7. Zstd
        let zs = compress_zstd(&payload, 3, true).unwrap();
        let ar = single_file_archive(
            Some("zstd.txt"),
            &payload,
            &zs,
            vec![TestCoder::simple(&[0x04, 0xF7, 0x11, 0x01], &[])],
            vec![],
            vec![payload.len() as u64],
            false,
        );
        assert_eq!(read_all_entries(&ar)[0].1, payload);
    }

    #[test]
    fn streaming_worker_handles_pack_streams_over_inline_limit() {
        // Pseudo-random incompressible data > INLINE_PACK_LIMIT (256 KiB) to exercise
        // `StreamingDecoderWorker` for LZMA2, BZip2, and Zstd.
        let mut x = 0x1234_5678_9ABC_DEF0u64;
        let payload: Vec<u8> = (0..(300 * 1024))
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                (x & 0xFF) as u8
            })
            .collect();

        let (lzma2, prop) = compress_raw_lzma2(&payload, 1).unwrap();
        assert!(lzma2.len() as u64 > INLINE_PACK_LIMIT);
        let ar = single_file_archive(
            Some("big_lzma2.bin"),
            &payload,
            &lzma2,
            vec![TestCoder::simple(&[0x21], &[prop])],
            vec![],
            vec![payload.len() as u64],
            false,
        );
        assert_eq!(read_all_entries(&ar)[0].1, payload);

        let zs = compress_zstd(&payload, 1, true).unwrap();
        assert!(zs.len() as u64 > INLINE_PACK_LIMIT);
        let ar = single_file_archive(
            Some("big_zstd.bin"),
            &payload,
            &zs,
            vec![TestCoder::simple(&[0x04, 0xF7, 0x11, 0x01], &[])],
            vec![],
            vec![payload.len() as u64],
            false,
        );
        assert_eq!(read_all_entries(&ar)[0].1, payload);
    }

    #[test]
    fn secondary_filters_delta_bcj_and_ppmd_bcj() {
        // 1. LZMA2 + Delta(4)
        let orig: Vec<u8> = (0..5000usize).map(|i| ((i * 7 + 3) & 0xFF) as u8).collect();
        let mut filtered = orig.clone();
        DeltaEncoder::new(4).unwrap().encode(&mut filtered);
        let (packed, prop) = compress_raw_lzma2(&filtered, 3).unwrap();
        let ar = single_file_archive(
            Some("delta.bin"),
            &orig,
            &packed,
            vec![
                TestCoder::simple(&[0x21], &[prop]),
                TestCoder::simple(&[0x03], &[3]), // dist = 3 + 1 = 4
            ],
            vec![(1, 0)],
            vec![orig.len() as u64, orig.len() as u64],
            false,
        );
        assert_eq!(read_all_entries(&ar)[0].1, orig);

        // 2. PPMd7 + x86 BCJ (exercises odd_bcj flush at end of PPMd stream!)
        let mut x86_encoded = vec![0x90u8; 4099]; // deliberately not multiple of 5
        x86_encoded[0] = 0xE8;
        x86_encoded[1..5].copy_from_slice(&0x0000_0205u32.to_le_bytes());
        x86_encoded[4090] = 0xE8;
        x86_encoded[4091..4095].copy_from_slice(&0x0000_2000u32.to_le_bytes());

        let mut expected = x86_encoded.clone();
        let mut ref_dec = BcjDecoder::new(CODEC_X86, &[]).unwrap();
        let _ = ref_dec.filter_chunk(&mut expected, true);

        let (ppmd_packed, ppmd_props) = ppmd7_compress(&x86_encoded, 6, 1 << 20);
        let ar = single_file_archive(
            Some("ppmd_x86.bin"),
            &expected,
            &ppmd_packed,
            vec![
                TestCoder::simple(&[0x03, 0x04, 0x01], &ppmd_props),
                TestCoder::simple(&[0x03, 0x03, 0x01, 0x03], &[]),
            ],
            vec![(1, 0)],
            vec![expected.len() as u64, expected.len() as u64],
            false,
        );
        assert_eq!(read_all_entries(&ar)[0].1, expected);

        // 3. LZMA1 + ARM BCJ
        let mut arm_encoded = vec![0u8; 1024];
        arm_encoded[3] = 0xEB;
        arm_encoded[0..3].copy_from_slice(&[0x04, 0x00, 0x00]);
        let mut expected_arm = arm_encoded.clone();
        BcjDecoder::new(CODEC_ARM, &[])
            .unwrap()
            .filter_chunk(&mut expected_arm, true);

        let (lz1_packed, lz1_props) = compress_raw_lzma1(&arm_encoded, 3, false).unwrap();
        let ar = single_file_archive(
            Some("arm.bin"),
            &expected_arm,
            &lz1_packed,
            vec![
                TestCoder::simple(&[0x03, 0x01, 0x01], &lz1_props),
                TestCoder::simple(&[0x03, 0x03, 0x05, 0x01], &[]),
            ],
            vec![(1, 0)],
            vec![expected_arm.len() as u64, expected_arm.len() as u64],
            false,
        );
        assert_eq!(read_all_entries(&ar)[0].1, expected_arm);
    }

    #[test]
    fn bcj2_type0_archive_extraction() {
        // Simple x86 stream with 1 CALL instruction at offset 4.
        let mut raw = vec![0x90u8; 64];
        raw[4] = 0xE8;
        raw[5..9].copy_from_slice(&0x0000_0020u32.to_le_bytes());

        // Main stream has opcode 0xE8 without its 4-byte operand.
        let mut main = Vec::new();
        main.extend_from_slice(&raw[..5]);
        main.extend_from_slice(&raw[9..]);
        let abs_target = 0x0000_0020u32.wrapping_add(9);
        let call = abs_target.to_be_bytes().to_vec();
        let jump = Vec::new();
        // Range coder stream that outputs a single bit=1 (code >= bound=0x7FFFF800).
        let range = vec![0xFFu8, 0xFF, 0xFF, 0xFF, 0xFF, 0x00];

        let main_def = deflate_raw(&main, 6).unwrap();
        let mut packed = Vec::new();
        packed.extend_from_slice(&main_def);
        packed.extend_from_slice(&call);
        packed.extend_from_slice(&jump);
        packed.extend_from_slice(&range);

        let crc = crc32(&raw);
        let folder = TestFolder {
            coders: vec![
                TestCoder::simple(&[0x04, 0x01, 0x08], &[]),
                TestCoder {
                    id: vec![0x03, 0x03, 0x01, 0x1B],
                    num_in: 4,
                    num_out: 1,
                    props: vec![],
                },
            ],
            bind_pairs: vec![(1, 0)],
            packed_indices: vec![0, 2, 3, 4],
            unpack_sizes: vec![main.len() as u64, raw.len() as u64],
            folder_crc: Some(crc),
            substream_sizes: vec![raw.len() as u64],
            substream_crcs: vec![Some(crc)],
        };
        let entry = TestEntry {
            name: Some("bcj2.exe".to_owned()),
            is_empty_stream: false,
            is_empty_file: false,
            attr: Some((AE_IFREG | 0o755) << 16 | FILE_ATTRIBUTE_UNIX_EXTENSION),
            mtime: None,
            atime: None,
            ctime: None,
        };
        let pack_sizes = [
            main_def.len() as u64,
            call.len() as u64,
            jump.len() as u64,
            range.len() as u64,
        ];
        let hdr = build_header(&pack_sizes, &[folder], &[entry], false);
        let ar = build_7z_archive(&packed, &hdr);

        let entries = read_all_entries(&ar);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].0.pathname(), Some("bcj2.exe"));
        assert_eq!(entries[0].1, raw);
    }

    #[test]
    fn encoded_header_solid_folder_metadata_symlinks_and_list_skip() {
        let f1 = b"Hello from solid file 1!";
        let f2 = b"Second file inside the same solid LZMA2 folder with plenty of text.";
        let sym_target = b"target/link.txt";

        let mut solid_raw = Vec::new();
        solid_raw.extend_from_slice(f1);
        solid_raw.extend_from_slice(sym_target);
        solid_raw.extend_from_slice(f2);

        let (solid_packed, lz2_prop) = compress_raw_lzma2(&solid_raw, 3).unwrap();

        let folder = TestFolder {
            coders: vec![TestCoder::simple(&[0x21], &[lz2_prop])],
            bind_pairs: vec![],
            packed_indices: vec![],
            unpack_sizes: vec![solid_raw.len() as u64],
            folder_crc: None,
            substream_sizes: vec![f1.len() as u64, sym_target.len() as u64, f2.len() as u64],
            substream_crcs: vec![Some(crc32(f1)), Some(crc32(sym_target)), Some(crc32(f2))],
        };

        let entries_spec = vec![
            TestEntry {
                name: Some("dir_a".to_owned()),
                is_empty_stream: true,
                is_empty_file: false,
                attr: Some(FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_HIDDEN),
                mtime: Some((1_700_000_001, 500_000_000)),
                atime: None,
                ctime: None,
            },
            TestEntry {
                name: Some("dir_a/日本語.txt".to_owned()),
                is_empty_stream: false,
                is_empty_file: false,
                attr: Some(
                    (AE_IFREG | 0o640) << 16
                        | FILE_ATTRIBUTE_UNIX_EXTENSION
                        | FILE_ATTRIBUTE_READONLY
                        | FILE_ATTRIBUTE_SYSTEM,
                ),
                mtime: Some((1_700_000_002, 250_000_000)),
                atime: Some((1_700_000_003, 0)),
                ctime: Some((1_700_000_004, 100)),
            },
            TestEntry {
                name: Some("dir_a/empty.txt".to_owned()),
                is_empty_stream: true,
                is_empty_file: true,
                attr: Some(0),
                mtime: None,
                atime: None,
                ctime: None,
            },
            TestEntry {
                name: Some("dir_a/mylink".to_owned()),
                is_empty_stream: false,
                is_empty_file: false,
                attr: Some((AE_IFLNK | 0o777) << 16 | FILE_ATTRIBUTE_UNIX_EXTENSION),
                mtime: None,
                atime: None,
                ctime: None,
            },
            TestEntry {
                name: Some("dir_a/file2.txt".to_owned()),
                is_empty_stream: false,
                is_empty_file: false,
                attr: Some((AE_IFREG | 0o644) << 16 | FILE_ATTRIBUTE_UNIX_EXTENSION),
                mtime: None,
                atime: None,
                ctime: None,
            },
        ];

        let raw_hdr = build_header(
            &[solid_packed.len() as u64],
            &[folder],
            &entries_spec,
            false,
        );

        // Compress the header itself as a kEncodedHeader using LZMA2!
        let (enc_hdr_packed, hdr_lz2_prop) = compress_raw_lzma2(&raw_hdr, 3).unwrap();
        let mut combined_data = solid_packed.clone();
        let enc_hdr_pos = combined_data.len() as u64;
        combined_data.extend_from_slice(&enc_hdr_packed);

        let mut enc_hdr_info = vec![K_ENCODED_HEADER];
        let hdr_folder = TestFolder {
            coders: vec![TestCoder::simple(&[0x21], &[hdr_lz2_prop])],
            bind_pairs: vec![],
            packed_indices: vec![],
            unpack_sizes: vec![raw_hdr.len() as u64],
            folder_crc: Some(crc32(&raw_hdr)),
            substream_sizes: vec![raw_hdr.len() as u64],
            substream_crcs: vec![Some(crc32(&raw_hdr))],
        };
        enc_hdr_info.extend_from_slice(&build_streams_info(
            enc_hdr_pos,
            &[enc_hdr_packed.len() as u64],
            &[hdr_folder],
            true,
        ));

        let archive = build_7z_archive(&combined_data, &enc_hdr_info);

        // 1. Full sequential extraction.
        let extracted = read_all_entries(&archive);
        assert_eq!(extracted.len(), 5);

        assert_eq!(extracted[0].0.pathname(), Some("dir_a/"));
        assert_eq!(extracted[0].0.filetype(), AE_IFDIR);
        assert_eq!(extracted[0].0.mtime(), 1_700_000_001);
        assert_eq!(extracted[0].0.mtime_nsec(), 500_000_000);
        assert_eq!(
            extracted[0].0.fflags_text_lossy().as_deref(),
            Some("hidden")
        );

        assert_eq!(extracted[1].0.pathname(), Some("dir_a/日本語.txt"));
        assert_eq!(extracted[1].0.mode(), AE_IFREG | 0o440); // READONLY strips write bits
        assert_eq!(extracted[1].0.atime(), 1_700_000_003);
        assert_eq!(extracted[1].0.ctime(), 1_700_000_004);
        assert_eq!(extracted[1].0.ctime_nsec(), 100);
        assert_eq!(extracted[1].1, f1);

        assert_eq!(extracted[2].0.pathname(), Some("dir_a/empty.txt"));
        assert_eq!(extracted[2].0.filetype(), AE_IFREG);
        assert_eq!(extracted[2].0.size(), 0);
        assert!(extracted[2].1.is_empty());

        assert_eq!(extracted[3].0.pathname(), Some("dir_a/mylink"));
        assert_eq!(extracted[3].0.filetype(), AE_IFLNK);
        assert_eq!(extracted[3].0.symlink(), Some("target/link.txt"));
        assert_eq!(extracted[3].0.size(), 0);

        assert_eq!(extracted[4].0.pathname(), Some("dir_a/file2.txt"));
        assert_eq!(extracted[4].1, f2);

        // 2. List-mode skipping: skip dir_a, skip file 1, skip empty, read symlink (triggers skip of f1), read file 2.
        let mut r = open_7z(&archive);
        let (e0, _) = r.next_header().unwrap().unwrap();
        assert_eq!(e0.pathname(), Some("dir_a/"));
        let (e1, _) = r.next_header().unwrap().unwrap();
        assert_eq!(e1.pathname(), Some("dir_a/日本語.txt"));
        // Do NOT read e1 data — advance straight to e2, e3, e4!
        let (e2, _) = r.next_header().unwrap().unwrap();
        assert_eq!(e2.pathname(), Some("dir_a/empty.txt"));
        let (e3, _) = r.next_header().unwrap().unwrap();
        assert_eq!(e3.symlink(), Some("target/link.txt"));
        let (e4, _) = r.next_header().unwrap().unwrap();
        assert_eq!(e4.pathname(), Some("dir_a/file2.txt"));
        let mut body = vec![0u8; 256];
        let n = r.read_data(&mut body).unwrap();
        assert_eq!(&body[..n], f2);
        assert!(r.next_header().unwrap().is_none());
    }

    #[test]
    fn crc_mismatch_warns_and_bad_header_crc_is_fatal() {
        let payload = b"Check CRC32 detection!";
        let mut ar = single_file_archive(
            Some("crc.txt"),
            payload,
            payload,
            vec![TestCoder::simple(&[0x00], &[])],
            vec![],
            vec![payload.len() as u64],
            false,
        );

        // Corrupt 1 byte inside packed payload (at offset 32).
        let mut bad_body = ar.clone();
        bad_body[32] ^= 0xFF;
        let mut r = open_7z(&bad_body);
        let (entry, _) = r.next_header().unwrap().unwrap();
        assert_eq!(entry.pathname(), Some("crc.txt"));
        let block = r.read_data_block_raw().unwrap();
        match block {
            libarchive_engine::DataBlock::Data { status, .. } => {
                assert_eq!(status, ArchiveStatus::Warn);
            }
            other => panic!("expected Warn block, got {other:?}"),
        }
        assert!(r.error_string().unwrap_or("").contains("bad CRC"));

        // Corrupt start header CRC.
        ar[8] ^= 0x01;
        let mut r = open_7z(&ar);
        let err = r.next_header().unwrap_err();
        assert!(err.is_fatal());
    }

    #[test]
    fn empty_archive_missing_name_and_omitted_substreams() {
        // 1. next_header_size == 0 -> immediate EOF
        let empty = build_7z_archive(&[], &[]);
        let mut r = open_7z(&empty);
        assert!(r.next_header().unwrap().is_none());

        // 2. [kHeader, kEnd] -> immediate EOF
        let no_files = build_7z_archive(&[], &[K_HEADER, K_END]);
        let mut r = open_7z(&no_files);
        assert!(r.next_header().unwrap().is_none());

        // 3. Missing kName defaults to "data", and omitted SubStreamsInfo still decodes!
        let payload = b"anonymous stream";
        let ar = single_file_archive(
            None,
            payload,
            payload,
            vec![TestCoder::simple(&[0x00], &[])],
            vec![],
            vec![payload.len() as u64],
            true,
        );
        let entries = read_all_entries(&ar);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].0.pathname(), Some("data"));
        assert_eq!(entries[0].1, payload);
    }

    #[test]
    fn pe_sfx_archive_bidding_and_extraction() {
        let payload = b"Payload inside PE SFX 7z!";
        let raw_7z = single_file_archive(
            Some("sfx.txt"),
            payload,
            payload,
            vec![TestCoder::simple(&[0x00], &[])],
            vec![],
            vec![payload.len() as u64],
            false,
        );

        // Build minimal PE stub with 1 section ending at offset 0x200.
        let pe_stub_len = 0x200usize;
        let mut sfx = vec![0u8; pe_stub_len];
        sfx[0] = b'M';
        sfx[1] = b'Z';
        sfx[PE_DOS_HDR_ELFANEW_OFFSET..PE_DOS_HDR_ELFANEW_OFFSET + 4]
            .copy_from_slice(&0x80u32.to_le_bytes());
        sfx[0x80] = b'P';
        sfx[0x81] = b'E';
        // 1 section, optional header size = 0x20
        sfx[0x80 + PE_COFF_HDR_SEC_CNT_OFFSET..0x80 + PE_COFF_HDR_SEC_CNT_OFFSET + 2]
            .copy_from_slice(&1u16.to_le_bytes());
        sfx[0x80 + PE_COFF_HDR_OPT_SZ_OFFSET..0x80 + PE_COFF_HDR_OPT_SZ_OFFSET + 2]
            .copy_from_slice(&0x20u16.to_le_bytes());
        let sec_off = 0x80 + PE_COFF_HDR_LEN + 0x20;
        sfx[sec_off + PE_SEC_HDR_RAW_SZ_OFFSET..sec_off + PE_SEC_HDR_RAW_SZ_OFFSET + 4]
            .copy_from_slice(&0x100u32.to_le_bytes());
        sfx[sec_off + PE_SEC_HDR_RAW_ADDR_OFFSET..sec_off + PE_SEC_HDR_RAW_ADDR_OFFSET + 4]
            .copy_from_slice(&0x100u32.to_le_bytes());
        sfx.extend_from_slice(&raw_7z);

        let entries = read_all_entries(&sfx);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].0.pathname(), Some("sfx.txt"));
        assert_eq!(entries[0].1, payload);
    }

    #[test]
    fn encryption_detection_and_security_bounds() {
        // 1. Encrypted data folder reports encryption status & rejects reading data cleanly.
        let folder = TestFolder {
            coders: vec![TestCoder::simple(&[0x06, 0xF1, 0x07, 0x01], &[0x40])],
            bind_pairs: vec![],
            packed_indices: vec![],
            unpack_sizes: vec![16],
            folder_crc: None,
            substream_sizes: vec![16],
            substream_crcs: vec![None],
        };
        let entry = TestEntry {
            name: Some("secret.txt".to_owned()),
            is_empty_stream: false,
            is_empty_file: false,
            attr: Some((AE_IFREG | 0o600) << 16 | FILE_ATTRIBUTE_UNIX_EXTENSION),
            mtime: None,
            atime: None,
            ctime: None,
        };
        let hdr = build_header(&[16], &[folder], &[entry], false);
        let ar = build_7z_archive(&[0u8; 16], &hdr);
        let mut r = open_7z(&ar);
        let (e, _) = r.next_header().unwrap().unwrap();
        assert!(e.is_data_encrypted());
        assert_eq!(r.has_encrypted_entries(), EncryptionStatus::Encrypted);
        let mut buf = [0u8; 16];
        assert!(r.read_data(&mut buf).is_err());

        // 2. Oversized LZMA1 dictionary (> 1 GiB) rejected cleanly.
        let mut bad_lzma_props = [0u8; 5];
        bad_lzma_props[0] = 0x5D;
        bad_lzma_props[1..5].copy_from_slice(&(u32::MAX).to_le_bytes());
        let ar = single_file_archive(
            Some("bomb.bin"),
            b"abc",
            b"abc",
            vec![TestCoder::simple(&[0x03, 0x01, 0x01], &bad_lzma_props)],
            vec![],
            vec![3],
            false,
        );
        let mut r = open_7z(&ar);
        let _ = r.next_header().unwrap().unwrap();
        let mut buf = [0u8; 16];
        assert!(r.read_data(&mut buf).is_err());

        // 3. Oversized PPMd7 dictionary (> 576 MiB) rejected cleanly.
        let mut bad_ppmd_props = [0u8; 5];
        bad_ppmd_props[0] = 6;
        bad_ppmd_props[1..5].copy_from_slice(&(600u32 * 1024 * 1024).to_le_bytes());
        let ar = single_file_archive(
            Some("ppmd_bomb.bin"),
            b"abc",
            b"abc",
            vec![TestCoder::simple(&[0x03, 0x04, 0x01], &bad_ppmd_props)],
            vec![],
            vec![3],
            false,
        );
        let mut r = open_7z(&ar);
        let _ = r.next_header().unwrap().unwrap();
        let mut buf = [0u8; 16];
        assert!(r.read_data(&mut buf).is_err());

        // 4. Chained compressors rejected cleanly.
        let ar = single_file_archive(
            Some("chained.bin"),
            b"abc",
            b"abc",
            vec![
                TestCoder::simple(&[0x21], &[0]),
                TestCoder::simple(&[0x21], &[0]),
            ],
            vec![(1, 0)],
            vec![3, 3],
            false,
        );
        let mut r = open_7z(&ar);
        let _ = r.next_header().unwrap().unwrap();
        let mut buf = [0u8; 16];
        let err = r.read_data(&mut buf).unwrap_err();
        assert!(err.message().contains("chained compressors"));

        // 5. Truncation resilience: truncating a valid archive at every offset never panics.
        let payload = b"Truncation resilience check for 7-Zip reader!";
        let def = deflate_raw(payload, 6).unwrap();
        let valid = single_file_archive(
            Some("trunc.txt"),
            payload,
            &def,
            vec![TestCoder::simple(&[0x04, 0x01, 0x08], &[])],
            vec![],
            vec![payload.len() as u64],
            false,
        );
        for cut in 0..valid.len() {
            let mut r = ArchiveReader::new();
            r.register_format(Box::new(SevenZipReader::new())).unwrap();
            if r.open_memory(&valid[..cut]).is_ok() {
                while let Ok(Some(_)) = r.next_header() {
                    let mut b = [0u8; 64];
                    while let Ok(n) = r.read_data(&mut b) {
                        if n == 0 {
                            break;
                        }
                    }
                }
            }
        }
        assert!(is_crypto_codec(CODEC_CRYPTO_AES_256_SHA_256));
    }

    #[test]
    fn elf64_sfx_and_bcj2_type1_and_multifolder_skip() {
        // 1. ELF64 SFX archive with `.shstrtab` and `.data` section pointing to 7z payload.
        let payload = b"Payload inside ELF64 SFX!";
        let raw_7z = single_file_archive(
            Some("elf_sfx.txt"),
            payload,
            payload,
            vec![TestCoder::simple(&[0x00], &[])],
            vec![],
            vec![payload.len() as u64],
            false,
        );
        // Layout:
        // 0x00..0x40: ELF64 LE header (e_shoff = 0x40, e_shentsize = 0x40, e_shnum = 3, e_shstrndx = 1)
        // 0x40..0x100: 3 section headers (null, .shstrtab at 0x100 len 0x20, .data at 0x120)
        // 0x100..0x120: strtab containing "\0.shstrtab\0.data\0" (".data\0" at offset 11)
        // 0x120..: raw_7z
        let mut elf = vec![0u8; 0x120];
        elf[0..4].copy_from_slice(b"\x7FELF");
        elf[ELF_HDR_EI_CLASS_OFFSET] = 2; // ELF64
        elf[ELF_HDR_EI_DATA_OFFSET] = 1; // Little-endian
        elf[0x28..0x30].copy_from_slice(&0x40u64.to_le_bytes()); // e_shoff
        elf[0x3A..0x3C].copy_from_slice(&0x40u16.to_le_bytes()); // e_shentsize
        elf[0x3C..0x3E].copy_from_slice(&3u16.to_le_bytes()); // e_shnum
        elf[0x3E..0x40].copy_from_slice(&1u16.to_le_bytes()); // e_shstrndx
                                                              // Section 1 (.shstrtab): offset 0x100, size 0x20
        elf[0x80 + 0x18..0x80 + 0x20].copy_from_slice(&0x100u64.to_le_bytes());
        elf[0x80 + 0x20..0x80 + 0x28].copy_from_slice(&0x20u64.to_le_bytes());
        // Section 2 (.data): sh_name = 11, sh_offset = 0x120
        elf[0xC0..0xC4].copy_from_slice(&11u32.to_le_bytes());
        elf[0xC0 + 0x18..0xC0 + 0x20].copy_from_slice(&0x120u64.to_le_bytes());
        // String table at 0x100
        let strtab = b"\0.shstrtab\0.data\0";
        elf[0x100..0x100 + strtab.len()].copy_from_slice(strtab);
        elf.extend_from_slice(&raw_7z);

        let entries = read_all_entries(&elf);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].0.pathname(), Some("elf_sfx.txt"));
        assert_eq!(entries[0].1, payload);

        // 2. BCJ2 Source Type 1 (7zr 4-coder form with compressed sub-streams & idx = [1, 2, 0]).
        let mut raw = vec![0x90u8; 48];
        raw[4] = 0xE8;
        raw[5..9].copy_from_slice(&0x0000_0010u32.to_le_bytes());
        let mut main = Vec::new();
        main.extend_from_slice(&raw[..5]);
        main.extend_from_slice(&raw[9..]);
        let call = (0x0000_0010u32.wrapping_add(9)).to_be_bytes().to_vec();
        let jump = Vec::new();
        let range = vec![0xFFu8, 0xFF, 0xFF, 0xFF, 0xFF, 0x00];

        let main_def = deflate_raw(&main, 6).unwrap();
        let call_def = deflate_raw(&call, 6).unwrap();
        let jump_def = deflate_raw(&jump, 6).unwrap();
        // Pack stream order for 7zr (bindPairs[0].inIndex == 5, idx = [1, 2, 0]):
        // pack 0: main (fc[2]), pack 1: range (COPY -> b[0]), pack 2: call (fc[1] -> b[1]), pack 3: jump (fc[0] -> b[2])
        let mut packed = Vec::new();
        packed.extend_from_slice(&main_def);
        packed.extend_from_slice(&range);
        packed.extend_from_slice(&call_def);
        packed.extend_from_slice(&jump_def);

        let crc = crc32(&raw);
        let folder = TestFolder {
            coders: vec![
                TestCoder::simple(&[0x04, 0x01, 0x08], &[]), // fc[0]: jump
                TestCoder::simple(&[0x04, 0x01, 0x08], &[]), // fc[1]: call
                TestCoder::simple(&[0x04, 0x01, 0x08], &[]), // fc[2]: main
                TestCoder {
                    id: vec![0x03, 0x03, 0x01, 0x1B],
                    num_in: 4,
                    num_out: 1,
                    props: vec![],
                },
            ],
            bind_pairs: vec![(5, 0), (4, 1), (3, 2)],
            packed_indices: vec![2, 6, 1, 0],
            unpack_sizes: vec![
                jump.len() as u64,
                call.len() as u64,
                main.len() as u64,
                raw.len() as u64,
            ],
            folder_crc: Some(crc),
            substream_sizes: vec![raw.len() as u64],
            substream_crcs: vec![Some(crc)],
        };
        let entry = TestEntry {
            name: Some("bcj2_7zr.exe".to_owned()),
            is_empty_stream: false,
            is_empty_file: false,
            attr: Some((AE_IFREG | 0o755) << 16 | FILE_ATTRIBUTE_UNIX_EXTENSION),
            mtime: None,
            atime: None,
            ctime: None,
        };
        let pack_sizes = [
            main_def.len() as u64,
            range.len() as u64,
            call_def.len() as u64,
            jump_def.len() as u64,
        ];
        let hdr = build_header(&pack_sizes, &[folder], &[entry], false);
        let ar = build_7z_archive(&packed, &hdr);
        assert_eq!(read_all_entries(&ar)[0].1, raw);

        // 3. Multi-folder archive with a 0-byte stream folder in the middle (Folder 0 -> Folder 1 empty -> Folder 2).
        let d0 = b"folder zero data";
        let d2 = b"folder two data after empty folder";
        let mut multi_packed = Vec::new();
        multi_packed.extend_from_slice(d0);
        multi_packed.extend_from_slice(d2);
        let folders = vec![
            TestFolder {
                coders: vec![TestCoder::simple(&[0x00], &[])],
                bind_pairs: vec![],
                packed_indices: vec![],
                unpack_sizes: vec![d0.len() as u64],
                folder_crc: Some(crc32(d0)),
                substream_sizes: vec![d0.len() as u64],
                substream_crcs: vec![Some(crc32(d0))],
            },
            TestFolder {
                coders: vec![TestCoder::simple(&[0x00], &[])],
                bind_pairs: vec![],
                packed_indices: vec![],
                unpack_sizes: vec![0],
                folder_crc: Some(crc32(b"")),
                substream_sizes: vec![0],
                substream_crcs: vec![Some(crc32(b""))],
            },
            TestFolder {
                coders: vec![TestCoder::simple(&[0x00], &[])],
                bind_pairs: vec![],
                packed_indices: vec![],
                unpack_sizes: vec![d2.len() as u64],
                folder_crc: Some(crc32(d2)),
                substream_sizes: vec![d2.len() as u64],
                substream_crcs: vec![Some(crc32(d2))],
            },
        ];
        let ents = vec![
            TestEntry {
                name: Some("f0.txt".to_owned()),
                is_empty_stream: false,
                is_empty_file: false,
                attr: Some((AE_IFREG | 0o644) << 16 | FILE_ATTRIBUTE_UNIX_EXTENSION),
                mtime: None,
                atime: None,
                ctime: None,
            },
            TestEntry {
                name: Some("f1_zero.txt".to_owned()),
                is_empty_stream: false,
                is_empty_file: false,
                attr: Some((AE_IFREG | 0o644) << 16 | FILE_ATTRIBUTE_UNIX_EXTENSION),
                mtime: None,
                atime: None,
                ctime: None,
            },
            TestEntry {
                name: Some("f2.txt".to_owned()),
                is_empty_stream: false,
                is_empty_file: false,
                attr: Some((AE_IFREG | 0o644) << 16 | FILE_ATTRIBUTE_UNIX_EXTENSION),
                mtime: None,
                atime: None,
                ctime: None,
            },
        ];
        let hdr = build_header(
            &[d0.len() as u64, 0, d2.len() as u64],
            &folders,
            &ents,
            false,
        );
        let multi_ar = build_7z_archive(&multi_packed, &hdr);
        let got = read_all_entries(&multi_ar);
        assert_eq!(got.len(), 3);
        assert_eq!(got[0].1, d0);
        assert!(got[1].1.is_empty());
        assert_eq!(got[2].1, d2);
    }
}
