//! XAR v1 streaming archive reader matching
//! `libarchive/archive_read_support_format_xar.c`.
//!
//! Features:
//! - Pure-Rust XML TOC parsing via `quick-xml` streaming directly from a
//!   zlib-decompressed TOC stream (with TOC checksum verification for
//!   SHA-1, MD5, SHA-256, SHA-512, or none).
//! - Pure-Rust heap decompression for `application/octet-stream` (none),
//!   `application/x-gzip` (RFC 1950 zlib), `application/x-bzip2` (bzip2),
//!   `application/x-lzma` (LZMA_Alone), and `application/x-xz` (XZ).
//! - Per-file and per-EA (`<ea>`) archived and extracted checksum verification.
//! - Nested directory path assembly, virtual-directory suppression, min-heap
//!   ordering by file `id`, hardlink linking (`link="original"` / `link="ID"`),
//!   base64-encoded pathnames, BSD `<flags>` and Linux `<ext2>` file flags, and
//!   unknown XML tag skipping.
//! - Strict allocation, nesting-depth, and decompressed-size bounds with
//!   checked arithmetic throughout and `#![forbid(unsafe_code)]`.

use std::cmp::Reverse;
use std::collections::HashMap;
use std::fmt;
use std::io::{self, BufReader, Cursor, Read};
use std::sync::mpsc::{self, Receiver, SyncSender};
use std::thread::{self, JoinHandle};

use libarchive_core::codes::FormatCode;
use libarchive_core::endian::{be16dec, be32dec, be64dec};
use libarchive_core::error::{
    ArchiveError, ArchiveResult, ArchiveStatus, ARCHIVE_ERRNO_FILE_FORMAT, ARCHIVE_ERRNO_MISC,
};
use libarchive_core::string::StringConv;
use libarchive_core::time::civil_to_unix_raw;
use libarchive_crypto::digest::{
    DigestAlgorithm, StreamingDigest, MAX_DIGEST_LEN, MD5_DIGEST_LEN, SHA1_DIGEST_LEN,
    SHA256_DIGEST_LEN, SHA512_DIGEST_LEN,
};
use libarchive_engine::read::{ReadContext, ReadDataStatus, ReadFormat, ReadFormatFactory};
use libarchive_engine::{ReadStream, SeekWhence};
use libarchive_entry::entry::{
    ArchiveEntry, AE_IFBLK, AE_IFCHR, AE_IFDIR, AE_IFIFO, AE_IFLNK, AE_IFMT, AE_IFREG, AE_IFSOCK,
};
use libarchive_filters::bzip2::Bzip2Decoder;
use libarchive_filters::chain::FilterNode;
use libarchive_filters::gzip::InflateState;
use libarchive_filters::none::IoReadSource;
use libarchive_filters::traits::{FilterLimits, ReadFilter, ReadSource};
use libarchive_filters::xz::{LzmaReadFilter, XzReadFilter};
use quick_xml::escape::resolve_predefined_entity;
use quick_xml::events::{BytesStart, Event};
use quick_xml::reader::Reader as XmlReader;
use quick_xml::XmlVersion;

// ---------------------------------------------------------------------------
// Format constants (matching archive_read_support_format_xar.c)
// ---------------------------------------------------------------------------

/// XAR header magic (`"xar!"`).
const HEADER_MAGIC: u32 = 0x7861_7221;
/// XAR v1 fixed binary header size in bytes.
const HEADER_SIZE: usize = 28;
/// XAR supported header version.
const HEADER_VERSION: u16 = 1;

const CKSUM_NONE: u32 = 0;
const CKSUM_SHA1: u32 = 1;
const CKSUM_MD5: u32 = 2;
const CKSUM_SHA256: u32 = 3;
const CKSUM_SHA512: u32 = 4;

const MAX_SUM_SIZE: usize = MAX_DIGEST_LEN;

/// Output chunk size for streaming decompression (64 KiB, matching `OUTBUFF_SIZE`).
const OUTBUFF_SIZE: usize = 64 * 1024;

/// Compressed size threshold below which bzip2/lzma/xz payloads are decoded
/// inline on the caller's thread without spawning a lock-step streaming worker.
const INLINE_DECODE_LIMIT: u64 = 256 * 1024;

// Security / resource bounds
const MAX_TOC_UNCOMPRESSED_SIZE: u64 = 256 * 1024 * 1024;
const MAX_XAR_FILES: usize = 4_000_000;
const MAX_XATTRS_PER_FILE: usize = 65_536;
const MAX_XATTR_SIZE: u64 = 16 * 1024 * 1024;
const MAX_XML_DEPTH: usize = 256;
const MAX_XML_TEXT_LEN: usize = 16 * 1024 * 1024;

// `XarFile::has` bitflags (matching HAS_* in C)
const HAS_DATA: u32 = 0x0000_0001;
const HAS_PATHNAME: u32 = 0x0000_0002;
const HAS_SYMLINK: u32 = 0x0000_0004;
const HAS_TIME: u32 = 0x0000_0008;
const HAS_UID: u32 = 0x0000_0010;
const HAS_GID: u32 = 0x0000_0020;
const HAS_MODE: u32 = 0x0000_0040;
const HAS_TYPE: u32 = 0x0000_0080;
const HAS_DEV: u32 = 0x0000_0100;
const HAS_DEVMAJOR: u32 = 0x0000_0200;
const HAS_DEVMINOR: u32 = 0x0000_0400;
const HAS_INO: u32 = 0x0000_0800;
const HAS_FFLAGS: u32 = 0x0000_1000;
const HAS_XATTR: u32 = 0x0000_2000;
const HAS_ACL: u32 = 0x0000_4000;
const HAS_CTIME: u32 = 0x0000_8000;
const HAS_MTIME: u32 = 0x0001_0000;
const HAS_ATIME: u32 = 0x0002_0000;

// ---------------------------------------------------------------------------
// Compression encoding & checksum helpers
// ---------------------------------------------------------------------------

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
enum XarEncoding {
    #[default]
    None,
    /// XAR uses `"application/x-gzip"` to denote RFC 1950 zlib streams.
    Zlib,
    Bzip2,
    Lzma,
    Xz,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
enum CksumAlg {
    #[default]
    None,
    Sha1,
    Md5,
    Sha256,
    Sha512,
}

impl CksumAlg {
    fn from_header_code(code: u32) -> Option<Self> {
        match code {
            CKSUM_NONE => Some(Self::None),
            CKSUM_SHA1 => Some(Self::Sha1),
            CKSUM_MD5 => Some(Self::Md5),
            CKSUM_SHA256 => Some(Self::Sha256),
            CKSUM_SHA512 => Some(Self::Sha512),
            _ => None,
        }
    }

    fn from_style(style: &str) -> Self {
        if style.eq_ignore_ascii_case("sha1") {
            Self::Sha1
        } else if style.eq_ignore_ascii_case("md5") {
            Self::Md5
        } else if style.eq_ignore_ascii_case("sha256") {
            Self::Sha256
        } else if style.eq_ignore_ascii_case("sha512") {
            Self::Sha512
        } else {
            Self::None
        }
    }

    const fn digest_len(self) -> usize {
        match self {
            Self::None => 0,
            Self::Sha1 => SHA1_DIGEST_LEN,
            Self::Md5 => MD5_DIGEST_LEN,
            Self::Sha256 => SHA256_DIGEST_LEN,
            Self::Sha512 => SHA512_DIGEST_LEN,
        }
    }

    fn to_digest_algorithm(self) -> Option<DigestAlgorithm> {
        match self {
            Self::None => None,
            Self::Sha1 => Some(DigestAlgorithm::Sha1),
            Self::Md5 => Some(DigestAlgorithm::Md5),
            Self::Sha256 => Some(DigestAlgorithm::Sha256),
            Self::Sha512 => Some(DigestAlgorithm::Sha512),
        }
    }
}

#[derive(Debug, Default, Clone)]
struct CksumVal {
    alg: CksumAlg,
    /// `None` if hex parsing failed (e.g. invalid hex character).
    val: Option<Vec<u8>>,
}

#[derive(Debug, Default)]
struct CksumWork {
    alg: CksumAlg,
    hasher: Option<StreamingDigest>,
}

impl CksumWork {
    fn new(alg: CksumAlg) -> Self {
        let hasher = alg.to_digest_algorithm().map(StreamingDigest::new);
        Self { alg, hasher }
    }

    #[inline]
    fn update(&mut self, data: &[u8]) {
        if let Some(h) = self.hasher.as_mut() {
            h.update(data);
        }
    }

    fn verify(mut self, expected: Option<&[u8]>) -> bool {
        if self.alg == CksumAlg::None {
            return true;
        }
        let Some(hasher) = self.hasher.take() else {
            return false;
        };
        let digest = hasher.finalize();
        let Some(exp) = expected else {
            return false;
        };
        exp.len() == self.alg.digest_len() && exp == digest.as_bytes()
    }
}

#[derive(Debug, Default)]
struct ChecksumPair {
    a_sum: CksumWork,
    e_sum: CksumWork,
}

impl ChecksumPair {
    fn new(a_alg: CksumAlg, e_alg: CksumAlg) -> Self {
        Self {
            a_sum: CksumWork::new(a_alg),
            e_sum: CksumWork::new(e_alg),
        }
    }

    #[inline]
    fn update_archived(&mut self, data: &[u8]) {
        self.a_sum.update(data);
    }

    #[inline]
    fn update_extracted(&mut self, data: &[u8]) {
        self.e_sum.update(data);
    }

    fn verify(self, a_expected: Option<&[u8]>, e_expected: Option<&[u8]>) -> ArchiveResult<()> {
        if !self.a_sum.verify(a_expected) || !self.e_sum.verify(e_expected) {
            return Err(ArchiveError::fatal(ARCHIVE_ERRNO_MISC, "Checksum error"));
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Lock-step O(1)-memory streaming worker for pull-based codecs (bzip2/lzma/xz)
// ---------------------------------------------------------------------------

enum WorkerInput {
    Data(Vec<u8>),
    Eof,
}

enum WorkerEvent {
    NeedInput,
    Output(Vec<u8>),
    Eof,
    Error(ArchiveError),
}

enum WorkerCmd {
    Next,
}

struct ChannelSource {
    evt_tx: SyncSender<WorkerEvent>,
    in_rx: Receiver<WorkerInput>,
    buf: Vec<u8>,
    pos: usize,
    eof: bool,
}

impl ChannelSource {
    fn new(evt_tx: SyncSender<WorkerEvent>, in_rx: Receiver<WorkerInput>) -> Self {
        Self {
            evt_tx,
            in_rx,
            buf: Vec::new(),
            pos: 0,
            eof: false,
        }
    }

    fn pull_chunk(&mut self, dst: &mut [u8]) -> Result<usize, io::Error> {
        if dst.is_empty() || self.eof {
            return Ok(0);
        }
        while self.pos >= self.buf.len() {
            if self.evt_tx.send(WorkerEvent::NeedInput).is_err() {
                return Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "XAR stream cancelled",
                ));
            }
            match self.in_rx.recv() {
                Ok(WorkerInput::Data(chunk)) => {
                    if chunk.is_empty() {
                        continue;
                    }
                    self.buf = chunk;
                    self.pos = 0;
                }
                Ok(WorkerInput::Eof) => {
                    self.eof = true;
                    return Ok(0);
                }
                Err(_) => {
                    return Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "XAR stream cancelled",
                    ));
                }
            }
        }
        let avail = self.buf.len() - self.pos;
        let n = avail.min(dst.len());
        dst[..n].copy_from_slice(&self.buf[self.pos..self.pos + n]);
        self.pos += n;
        Ok(n)
    }
}

impl Read for ChannelSource {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.pull_chunk(buf)
    }
}

impl ReadSource for ChannelSource {
    fn read(&mut self, buf: &mut [u8]) -> ArchiveResult<usize> {
        self.pull_chunk(buf)
            .map_err(|err| ArchiveError::from_io(ArchiveStatus::Fatal, &err))
    }
}

struct StreamingWorker {
    in_tx: Option<SyncSender<WorkerInput>>,
    cmd_tx: Option<SyncSender<WorkerCmd>>,
    evt_rx: Receiver<WorkerEvent>,
    waiting_for_next: bool,
    handle: Option<JoinHandle<()>>,
}

impl StreamingWorker {
    fn spawn(encoding: XarEncoding) -> ArchiveResult<Self> {
        let (in_tx, in_rx) = mpsc::sync_channel::<WorkerInput>(1);
        let (cmd_tx, cmd_rx) = mpsc::sync_channel::<WorkerCmd>(1);
        let (evt_tx, evt_rx) = mpsc::sync_channel::<WorkerEvent>(1);

        let builder = thread::Builder::new().name("xar-decode".to_string());
        let handle = builder
            .spawn(move || {
                run_streaming_worker(encoding, evt_tx, in_rx, cmd_rx);
            })
            .map_err(|err| {
                ArchiveError::fatal(
                    ARCHIVE_ERRNO_MISC,
                    format!("Failed to initialize decompressor worker: {err}"),
                )
            })?;

        Ok(Self {
            in_tx: Some(in_tx),
            cmd_tx: Some(cmd_tx),
            evt_rx,
            waiting_for_next: false,
            handle: Some(handle),
        })
    }

    fn shutdown(&mut self) {
        self.in_tx.take();
        self.cmd_tx.take();
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for StreamingWorker {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn run_streaming_worker(
    encoding: XarEncoding,
    evt_tx: SyncSender<WorkerEvent>,
    in_rx: Receiver<WorkerInput>,
    cmd_rx: Receiver<WorkerCmd>,
) {
    let source = ChannelSource::new(evt_tx.clone(), in_rx);
    let mut out = vec![0u8; OUTBUFF_SIZE];

    match encoding {
        XarEncoding::Bzip2 => {
            let mut dec = Bzip2Decoder::new_single_stream(source);
            loop {
                match dec.read(&mut out) {
                    Ok(0) => {
                        let _ = evt_tx.send(WorkerEvent::Eof);
                        return;
                    }
                    Ok(n) => {
                        if evt_tx.send(WorkerEvent::Output(out[..n].to_vec())).is_err() {
                            return;
                        }
                        if cmd_rx.recv().is_err() {
                            return;
                        }
                    }
                    Err(err) => {
                        let _ = evt_tx.send(WorkerEvent::Error(ArchiveError::fatal(
                            ARCHIVE_ERRNO_MISC,
                            format!("bzip decompression failed: {err}"),
                        )));
                        return;
                    }
                }
            }
        }
        XarEncoding::Xz => {
            let node = FilterNode::from_source(Box::new(source), FilterLimits::default());
            let mut dec = XzReadFilter::new(Box::new(node));
            loop {
                match dec.read(&mut out) {
                    Ok(0) => {
                        let _ = evt_tx.send(WorkerEvent::Eof);
                        return;
                    }
                    Ok(n) => {
                        if evt_tx.send(WorkerEvent::Output(out[..n].to_vec())).is_err() {
                            return;
                        }
                        if cmd_rx.recv().is_err() {
                            return;
                        }
                    }
                    Err(err) => {
                        let _ = evt_tx.send(WorkerEvent::Error(ArchiveError::fatal(
                            ARCHIVE_ERRNO_MISC,
                            format!("xz decompression failed: {err}"),
                        )));
                        return;
                    }
                }
            }
        }
        XarEncoding::Lzma => {
            let node = FilterNode::from_source(Box::new(source), FilterLimits::default());
            let mut dec = LzmaReadFilter::new(Box::new(node));
            loop {
                match dec.read(&mut out) {
                    Ok(0) => {
                        let _ = evt_tx.send(WorkerEvent::Eof);
                        return;
                    }
                    Ok(n) => {
                        if evt_tx.send(WorkerEvent::Output(out[..n].to_vec())).is_err() {
                            return;
                        }
                        if cmd_rx.recv().is_err() {
                            return;
                        }
                    }
                    Err(err) => {
                        let _ = evt_tx.send(WorkerEvent::Error(ArchiveError::fatal(
                            ARCHIVE_ERRNO_MISC,
                            format!("lzma decompression failed: {err}"),
                        )));
                        return;
                    }
                }
            }
        }
        XarEncoding::None | XarEncoding::Zlib => {
            let _ = evt_tx.send(WorkerEvent::Eof);
        }
    }
}

/// Active per-entry streaming decompressor.
enum ActiveDecoder {
    None,
    Zlib { state: InflateState, finished: bool },
    InlineBzip2(Bzip2Decoder<Cursor<Vec<u8>>>),
    InlineXz(Box<XzReadFilter<'static>>),
    InlineLzma(LzmaReadFilter<'static>),
    Streaming(StreamingWorker),
}

impl fmt::Debug for ActiveDecoder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::None => f.write_str("ActiveDecoder::None"),
            Self::Zlib { finished, .. } => f
                .debug_struct("ActiveDecoder::Zlib")
                .field("finished", finished)
                .finish(),
            Self::InlineBzip2(_) => f.write_str("ActiveDecoder::InlineBzip2"),
            Self::InlineXz(_) => f.write_str("ActiveDecoder::InlineXz"),
            Self::InlineLzma(_) => f.write_str("ActiveDecoder::InlineLzma"),
            Self::Streaming(_) => f.write_str("ActiveDecoder::Streaming"),
        }
    }
}

// ---------------------------------------------------------------------------
// TOC XML data structures & state machine
// ---------------------------------------------------------------------------

#[derive(Debug, Default)]
struct XarXattr {
    id: u64,
    name: Option<Vec<u8>>,
    length: u64,
    offset: u64,
    size: u64,
    encoding: XarEncoding,
    a_sum: CksumVal,
    e_sum: CksumVal,
    fstype: Vec<u8>,
}

#[derive(Debug)]
struct XarFile {
    parent: Option<usize>,
    subdirs: u32,
    has: u32,
    id: u64,
    length: u64,
    offset: u64,
    size: u64,
    encoding: XarEncoding,
    a_sum: CksumVal,
    e_sum: CksumVal,
    pathname: Vec<u8>,
    symlink: Vec<u8>,
    ctime: i64,
    mtime: i64,
    atime: i64,
    uname: Vec<u8>,
    uid: i64,
    gname: Vec<u8>,
    gid: i64,
    mode: u32,
    dev: u64,
    devmajor: u32,
    devminor: u32,
    ino64: i64,
    fflags_text: String,
    is_hardlink_org: bool,
    link: u32,
    nlink: u32,
    hardlink: Vec<u8>,
    xattr_list: Vec<XarXattr>,
}

impl XarFile {
    fn new(parent: Option<usize>, id: u64) -> Self {
        Self {
            parent,
            subdirs: 0,
            has: 0,
            id,
            length: 0,
            offset: 0,
            size: 0,
            encoding: XarEncoding::None,
            a_sum: CksumVal::default(),
            e_sum: CksumVal::default(),
            pathname: Vec::new(),
            symlink: Vec::new(),
            ctime: 0,
            mtime: 0,
            atime: 0,
            uname: Vec::new(),
            uid: 0,
            gname: Vec::new(),
            gid: 0,
            mode: 0o777 | AE_IFREG,
            dev: 0,
            devmajor: 0,
            devminor: 0,
            ino64: 0,
            fflags_text: String::new(),
            is_hardlink_org: false,
            link: 0,
            nlink: 1,
            hardlink: Vec::new(),
            xattr_list: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum XmlState {
    Init,
    Xar,
    Toc,
    TocCreationTime,
    TocChecksum,
    TocChecksumOffset,
    TocChecksumSize,
    TocFile,
    FileData,
    FileDataLength,
    FileDataOffset,
    FileDataSize,
    FileDataEncoding,
    FileDataAChecksum,
    FileDataEChecksum,
    FileDataContent,
    FileEa,
    FileEaLength,
    FileEaOffset,
    FileEaSize,
    FileEaEncoding,
    FileEaAChecksum,
    FileEaEChecksum,
    FileEaName,
    FileEaFstype,
    FileCtime,
    FileMtime,
    FileAtime,
    FileGroup,
    FileGid,
    FileUser,
    FileUid,
    FileMode,
    FileDevice,
    FileDeviceMajor,
    FileDeviceMinor,
    FileDeviceno,
    FileInode,
    FileLink,
    FileType,
    FileName,
    FileAcl,
    FileAclDefault,
    FileAclAccess,
    FileAclAppleExtended,
    FileFlags,
    FileFlagsLeaf,
    FileExt2,
    FileExt2Leaf,
    Unknown,
}

struct TocParser {
    state: XmlState,
    state_before_unknown: XmlState,
    unknown_tags: Vec<String>,
    depth: usize,
    base64_text: bool,
    text_buf: String,
    has_text: bool,

    toc_chksum_offset: u64,
    toc_chksum_size: u64,

    files: Vec<XarFile>,
    current_file: Option<usize>,
    current_xattr: Option<usize>,
    hdlink_orgs: Vec<usize>,
    hdlink_groups: HashMap<u64, Vec<usize>>,
}

impl TocParser {
    fn new() -> Self {
        Self {
            state: XmlState::Init,
            state_before_unknown: XmlState::Init,
            unknown_tags: Vec::new(),
            depth: 0,
            base64_text: false,
            text_buf: String::new(),
            has_text: false,
            toc_chksum_offset: 0,
            toc_chksum_size: 0,
            files: Vec::new(),
            current_file: None,
            current_xattr: None,
            hdlink_orgs: Vec::new(),
            hdlink_groups: HashMap::new(),
        }
    }

    fn push_unknown(&mut self, name: &str) {
        if self.unknown_tags.is_empty() {
            self.state_before_unknown = self.state;
            self.state = XmlState::Unknown;
        }
        self.unknown_tags.push(name.to_string());
    }

    fn pop_unknown(&mut self, name: &str) {
        if self.unknown_tags.last().map(String::as_str) == Some(name) {
            self.unknown_tags.pop();
            if self.unknown_tags.is_empty() {
                self.state = self.state_before_unknown;
            }
        }
    }

    fn on_start(&mut self, tag: &BytesStart<'_>) -> ArchiveResult<()> {
        self.depth = self.depth.saturating_add(1);
        if self.depth > MAX_XML_DEPTH {
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_FILE_FORMAT,
                "XAR TOC XML nesting depth limit exceeded",
            ));
        }

        let local = tag.local_name();
        let name = local.as_ref();
        self.base64_text = false;
        self.text_buf.clear();
        self.has_text = false;

        match self.state {
            XmlState::Init => {
                if name == "xar" {
                    self.state = XmlState::Xar;
                } else {
                    self.push_unknown(name);
                }
            }
            XmlState::Xar => {
                if name == "toc" {
                    self.state = XmlState::Toc;
                } else {
                    self.push_unknown(name);
                }
            }
            XmlState::Toc => match name {
                "creation-time" => self.state = XmlState::TocCreationTime,
                "checksum" => self.state = XmlState::TocChecksum,
                "file" => {
                    self.start_file(tag)?;
                    self.state = XmlState::TocFile;
                }
                _ => self.push_unknown(name),
            },
            XmlState::TocChecksum => match name {
                "offset" => self.state = XmlState::TocChecksumOffset,
                "size" => self.state = XmlState::TocChecksumSize,
                _ => self.push_unknown(name),
            },
            XmlState::TocFile => match name {
                "file" => {
                    self.start_file(tag)?;
                }
                "data" => self.state = XmlState::FileData,
                "ea" => {
                    self.start_xattr(tag)?;
                    self.state = XmlState::FileEa;
                }
                "ctime" => self.state = XmlState::FileCtime,
                "mtime" => self.state = XmlState::FileMtime,
                "atime" => self.state = XmlState::FileAtime,
                "group" => self.state = XmlState::FileGroup,
                "gid" => self.state = XmlState::FileGid,
                "user" => self.state = XmlState::FileUser,
                "uid" => self.state = XmlState::FileUid,
                "mode" => self.state = XmlState::FileMode,
                "device" => self.state = XmlState::FileDevice,
                "deviceno" => self.state = XmlState::FileDeviceno,
                "inode" => self.state = XmlState::FileInode,
                "link" => self.state = XmlState::FileLink,
                "type" => {
                    self.state = XmlState::FileType;
                    self.parse_type_attrs(tag)?;
                }
                "name" => {
                    self.state = XmlState::FileName;
                    for attr in tag.attributes() {
                        let attr = attr.map_err(|e| {
                            ArchiveError::fatal(
                                ARCHIVE_ERRNO_MISC,
                                format!("XML attribute error: {e}"),
                            )
                        })?;
                        if attr.key.as_ref() == "enctype" {
                            let val =
                                attr.normalized_value(XmlVersion::Implicit1_0)
                                    .map_err(|e| {
                                        ArchiveError::fatal(
                                            ARCHIVE_ERRNO_MISC,
                                            format!("XML attribute error: {e}"),
                                        )
                                    })?;
                            if val.as_ref() == "base64" {
                                self.base64_text = true;
                            }
                        }
                    }
                }
                "acl" => self.state = XmlState::FileAcl,
                "flags" => self.state = XmlState::FileFlags,
                "ext2" => self.state = XmlState::FileExt2,
                _ => self.push_unknown(name),
            },
            XmlState::FileData => match name {
                "length" => self.state = XmlState::FileDataLength,
                "offset" => self.state = XmlState::FileDataOffset,
                "size" => self.state = XmlState::FileDataSize,
                "encoding" => {
                    self.state = XmlState::FileDataEncoding;
                    let enc = parse_encoding_attr(tag)?;
                    if let Some(fi) = self.current_file {
                        self.files[fi].encoding = enc;
                    }
                }
                "archived-checksum" => {
                    self.state = XmlState::FileDataAChecksum;
                    let alg = parse_sum_algorithm_attr(tag)?;
                    if let Some(fi) = self.current_file {
                        self.files[fi].a_sum.alg = alg;
                    }
                }
                "extracted-checksum" => {
                    self.state = XmlState::FileDataEChecksum;
                    let alg = parse_sum_algorithm_attr(tag)?;
                    if let Some(fi) = self.current_file {
                        self.files[fi].e_sum.alg = alg;
                    }
                }
                "content" => self.state = XmlState::FileDataContent,
                _ => self.push_unknown(name),
            },
            XmlState::FileDevice => match name {
                "major" => self.state = XmlState::FileDeviceMajor,
                "minor" => self.state = XmlState::FileDeviceMinor,
                _ => self.push_unknown(name),
            },
            XmlState::FileDataContent => {
                self.push_unknown(name);
            }
            XmlState::FileEa => match name {
                "length" => self.state = XmlState::FileEaLength,
                "offset" => self.state = XmlState::FileEaOffset,
                "size" => self.state = XmlState::FileEaSize,
                "encoding" => {
                    self.state = XmlState::FileEaEncoding;
                    let enc = parse_encoding_attr(tag)?;
                    if let (Some(fi), Some(xi)) = (self.current_file, self.current_xattr) {
                        self.files[fi].xattr_list[xi].encoding = enc;
                    }
                }
                "archived-checksum" => {
                    self.state = XmlState::FileEaAChecksum;
                    let alg = parse_sum_algorithm_attr(tag)?;
                    if let (Some(fi), Some(xi)) = (self.current_file, self.current_xattr) {
                        self.files[fi].xattr_list[xi].a_sum.alg = alg;
                    }
                }
                "extracted-checksum" => {
                    self.state = XmlState::FileEaEChecksum;
                    let alg = parse_sum_algorithm_attr(tag)?;
                    if let (Some(fi), Some(xi)) = (self.current_file, self.current_xattr) {
                        self.files[fi].xattr_list[xi].e_sum.alg = alg;
                    }
                }
                "name" => {
                    self.state = XmlState::FileEaName;
                    for attr in tag.attributes() {
                        let attr = attr.map_err(|e| {
                            ArchiveError::fatal(
                                ARCHIVE_ERRNO_MISC,
                                format!("XML attribute error: {e}"),
                            )
                        })?;
                        if attr.key.as_ref() == "enctype" {
                            let val =
                                attr.normalized_value(XmlVersion::Implicit1_0)
                                    .map_err(|e| {
                                        ArchiveError::fatal(
                                            ARCHIVE_ERRNO_MISC,
                                            format!("XML attribute error: {e}"),
                                        )
                                    })?;
                            if val.as_ref() == "base64" {
                                self.base64_text = true;
                            }
                        }
                    }
                }
                "fstype" => self.state = XmlState::FileEaFstype,
                _ => self.push_unknown(name),
            },
            XmlState::FileAcl => match name {
                "appleextended" => self.state = XmlState::FileAclAppleExtended,
                "default" => self.state = XmlState::FileAclDefault,
                "access" => self.state = XmlState::FileAclAccess,
                _ => self.push_unknown(name),
            },
            XmlState::FileFlags => {
                if let Some(flag) = map_bsd_flag(name) {
                    self.state = XmlState::FileFlagsLeaf;
                    if let Some(fi) = self.current_file {
                        let file = &mut self.files[fi];
                        file.has |= HAS_FFLAGS;
                        if !file.fflags_text.is_empty() {
                            file.fflags_text.push(',');
                        }
                        file.fflags_text.push_str(flag);
                    }
                } else {
                    self.push_unknown(name);
                }
            }
            XmlState::FileExt2 => {
                if let Some(flag) = map_ext2_flag(name) {
                    self.state = XmlState::FileExt2Leaf;
                    if let Some(fi) = self.current_file {
                        let file = &mut self.files[fi];
                        file.has |= HAS_FFLAGS;
                        if !file.fflags_text.is_empty() {
                            file.fflags_text.push(',');
                        }
                        file.fflags_text.push_str(flag);
                    }
                } else {
                    self.push_unknown(name);
                }
            }
            _ => {
                self.push_unknown(name);
            }
        }

        Ok(())
    }

    fn on_text(&mut self, text: &str) -> ArchiveResult<()> {
        if self.state == XmlState::Unknown {
            return Ok(());
        }
        if self.text_buf.len().saturating_add(text.len()) > MAX_XML_TEXT_LEN {
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_FILE_FORMAT,
                "XAR TOC XML element text exceeds maximum length",
            ));
        }
        self.text_buf.push_str(text);
        self.has_text = true;
        Ok(())
    }

    fn on_end(&mut self, name: &str) -> ArchiveResult<()> {
        if self.depth > 0 {
            self.depth -= 1;
        }

        // Flush accumulated leaf text before transitioning out of the element.
        if self.has_text && self.state != XmlState::Unknown {
            let text = std::mem::take(&mut self.text_buf);
            self.has_text = false;
            self.apply_text(&text)?;
        } else {
            self.text_buf.clear();
            self.has_text = false;
        }

        match self.state {
            XmlState::Init => {}
            XmlState::Xar => {
                if name == "xar" {
                    self.state = XmlState::Init;
                }
            }
            XmlState::Toc => {
                if name == "toc" {
                    self.state = XmlState::Xar;
                }
            }
            XmlState::TocCreationTime => {
                if name == "creation-time" {
                    self.state = XmlState::Toc;
                }
            }
            XmlState::TocChecksum => {
                if name == "checksum" {
                    self.state = XmlState::Toc;
                }
            }
            XmlState::TocChecksumOffset => {
                if name == "offset" {
                    self.state = XmlState::TocChecksum;
                }
            }
            XmlState::TocChecksumSize => {
                if name == "size" {
                    self.state = XmlState::TocChecksum;
                }
            }
            XmlState::TocFile => {
                if name == "file" {
                    if let Some(fi) = self.current_file {
                        let parent = self.files[fi].parent;
                        if let Some(pi) = parent {
                            if (self.files[fi].mode & AE_IFMT) == AE_IFDIR {
                                self.files[pi].subdirs = self.files[pi].subdirs.saturating_add(1);
                            }
                        }
                        self.current_file = parent;
                        if self.current_file.is_none() {
                            self.state = XmlState::Toc;
                        }
                    }
                }
            }
            XmlState::FileData => {
                if name == "data" {
                    self.state = XmlState::TocFile;
                }
            }
            XmlState::FileDataLength => {
                if name == "length" {
                    self.state = XmlState::FileData;
                }
            }
            XmlState::FileDataOffset => {
                if name == "offset" {
                    self.state = XmlState::FileData;
                }
            }
            XmlState::FileDataSize => {
                if name == "size" {
                    self.state = XmlState::FileData;
                }
            }
            XmlState::FileDataEncoding => {
                if name == "encoding" {
                    self.state = XmlState::FileData;
                }
            }
            XmlState::FileDataAChecksum => {
                if name == "archived-checksum" {
                    self.state = XmlState::FileData;
                }
            }
            XmlState::FileDataEChecksum => {
                if name == "extracted-checksum" {
                    self.state = XmlState::FileData;
                }
            }
            XmlState::FileDataContent => {
                if name == "content" {
                    self.state = XmlState::FileData;
                }
            }
            XmlState::FileEa => {
                if name == "ea" {
                    self.state = XmlState::TocFile;
                    self.current_xattr = None;
                }
            }
            XmlState::FileEaLength => {
                if name == "length" {
                    self.state = XmlState::FileEa;
                }
            }
            XmlState::FileEaOffset => {
                if name == "offset" {
                    self.state = XmlState::FileEa;
                }
            }
            XmlState::FileEaSize => {
                if name == "size" {
                    self.state = XmlState::FileEa;
                }
            }
            XmlState::FileEaEncoding => {
                if name == "encoding" {
                    self.state = XmlState::FileEa;
                }
            }
            XmlState::FileEaAChecksum => {
                if name == "archived-checksum" {
                    self.state = XmlState::FileEa;
                }
            }
            XmlState::FileEaEChecksum => {
                if name == "extracted-checksum" {
                    self.state = XmlState::FileEa;
                }
            }
            XmlState::FileEaName => {
                if name == "name" {
                    self.state = XmlState::FileEa;
                }
            }
            XmlState::FileEaFstype => {
                if name == "fstype" {
                    self.state = XmlState::FileEa;
                }
            }
            XmlState::FileCtime => {
                if name == "ctime" {
                    self.state = XmlState::TocFile;
                }
            }
            XmlState::FileMtime => {
                if name == "mtime" {
                    self.state = XmlState::TocFile;
                }
            }
            XmlState::FileAtime => {
                if name == "atime" {
                    self.state = XmlState::TocFile;
                }
            }
            XmlState::FileGroup => {
                if name == "group" {
                    self.state = XmlState::TocFile;
                }
            }
            XmlState::FileGid => {
                if name == "gid" {
                    self.state = XmlState::TocFile;
                }
            }
            XmlState::FileUser => {
                if name == "user" {
                    self.state = XmlState::TocFile;
                }
            }
            XmlState::FileUid => {
                if name == "uid" {
                    self.state = XmlState::TocFile;
                }
            }
            XmlState::FileMode => {
                if name == "mode" {
                    self.state = XmlState::TocFile;
                }
            }
            XmlState::FileDevice => {
                if name == "device" {
                    self.state = XmlState::TocFile;
                }
            }
            XmlState::FileDeviceMajor => {
                if name == "major" {
                    self.state = XmlState::FileDevice;
                }
            }
            XmlState::FileDeviceMinor => {
                if name == "minor" {
                    self.state = XmlState::FileDevice;
                }
            }
            XmlState::FileDeviceno => {
                if name == "deviceno" {
                    self.state = XmlState::TocFile;
                }
            }
            XmlState::FileInode => {
                if name == "inode" {
                    self.state = XmlState::TocFile;
                }
            }
            XmlState::FileLink => {
                if name == "link" {
                    self.state = XmlState::TocFile;
                }
            }
            XmlState::FileType => {
                if name == "type" {
                    self.state = XmlState::TocFile;
                }
            }
            XmlState::FileName => {
                if name == "name" {
                    self.state = XmlState::TocFile;
                }
            }
            XmlState::FileAcl => {
                if name == "acl" {
                    self.state = XmlState::TocFile;
                }
            }
            XmlState::FileAclDefault => {
                if name == "default" {
                    self.state = XmlState::FileAcl;
                }
            }
            XmlState::FileAclAccess => {
                if name == "access" {
                    self.state = XmlState::FileAcl;
                }
            }
            XmlState::FileAclAppleExtended => {
                if name == "appleextended" {
                    self.state = XmlState::FileAcl;
                }
            }
            XmlState::FileFlags => {
                if name == "flags" {
                    self.state = XmlState::TocFile;
                }
            }
            XmlState::FileFlagsLeaf => {
                if map_bsd_flag(name).is_some() {
                    self.state = XmlState::FileFlags;
                }
            }
            XmlState::FileExt2 => {
                if name == "ext2" {
                    self.state = XmlState::TocFile;
                }
            }
            XmlState::FileExt2Leaf => {
                if map_ext2_flag(name).is_some() {
                    self.state = XmlState::FileExt2;
                }
            }
            XmlState::Unknown => {
                self.pop_unknown(name);
            }
        }

        Ok(())
    }

    fn apply_text(&mut self, s: &str) -> ArchiveResult<()> {
        match self.state {
            XmlState::TocChecksumOffset => {
                self.toc_chksum_offset = parse_atou64(s, 10)?;
                return Ok(());
            }
            XmlState::TocChecksumSize => {
                self.toc_chksum_size = parse_atou64(s, 10)?;
                return Ok(());
            }
            _ => {}
        }

        let Some(fi) = self.current_file else {
            return Ok(());
        };

        match self.state {
            XmlState::FileName => {
                if (self.files[fi].has & HAS_PATHNAME) != 0 {
                    return Ok(());
                }
                let parent_path = self.files[fi]
                    .parent
                    .map(|pi| self.files[pi].pathname.clone());
                let file = &mut self.files[fi];
                if let Some(pp) = parent_path {
                    file.pathname.extend_from_slice(&pp);
                    file.pathname.push(b'/');
                }
                file.has |= HAS_PATHNAME;
                if self.base64_text {
                    append_xar_base64(&mut file.pathname, s.as_bytes());
                } else {
                    file.pathname.extend_from_slice(s.as_bytes());
                }
            }
            XmlState::FileLink => {
                let file = &mut self.files[fi];
                file.has |= HAS_SYMLINK;
                file.symlink.clear();
                file.symlink.extend_from_slice(s.as_bytes());
            }
            XmlState::FileType => {
                let file = &mut self.files[fi];
                match s {
                    "file" | "hardlink" => file.mode = (file.mode & !AE_IFMT) | AE_IFREG,
                    "directory" => file.mode = (file.mode & !AE_IFMT) | AE_IFDIR,
                    "symlink" => file.mode = (file.mode & !AE_IFMT) | AE_IFLNK,
                    "character special" => file.mode = (file.mode & !AE_IFMT) | AE_IFCHR,
                    "block special" => file.mode = (file.mode & !AE_IFMT) | AE_IFBLK,
                    "socket" => file.mode = (file.mode & !AE_IFMT) | AE_IFSOCK,
                    "fifo" => file.mode = (file.mode & !AE_IFMT) | AE_IFIFO,
                    _ => {}
                }
                file.has |= HAS_TYPE;
            }
            XmlState::FileInode => {
                let val = parse_atou64(s, 10)?;
                let ino = i64::try_from(val)
                    .map_err(|_| ArchiveError::fatal(ARCHIVE_ERRNO_FILE_FORMAT, "Invalid inode"))?;
                let file = &mut self.files[fi];
                file.has |= HAS_INO;
                file.ino64 = ino;
            }
            XmlState::FileDeviceMajor => {
                let val = parse_atou64(s, 10)?;
                let major = u32::try_from(val).map_err(|_| {
                    ArchiveError::fatal(ARCHIVE_ERRNO_FILE_FORMAT, "Invalid device major")
                })?;
                let file = &mut self.files[fi];
                file.has |= HAS_DEVMAJOR;
                file.devmajor = major;
            }
            XmlState::FileDeviceMinor => {
                let val = parse_atou64(s, 10)?;
                let minor = u32::try_from(val).map_err(|_| {
                    ArchiveError::fatal(ARCHIVE_ERRNO_FILE_FORMAT, "Invalid device minor")
                })?;
                let file = &mut self.files[fi];
                file.has |= HAS_DEVMINOR;
                file.devminor = minor;
            }
            XmlState::FileDeviceno => {
                let val = parse_atou64(s, 10)?;
                let file = &mut self.files[fi];
                file.has |= HAS_DEV;
                file.dev = val;
            }
            XmlState::FileMode => {
                let val = parse_atou64(s, 8)?;
                let mode_bits = u32::try_from(val)
                    .map_err(|_| ArchiveError::fatal(ARCHIVE_ERRNO_FILE_FORMAT, "Invalid mode"))?;
                let file = &mut self.files[fi];
                file.has |= HAS_MODE;
                file.mode = (file.mode & AE_IFMT) | (mode_bits & !AE_IFMT);
            }
            XmlState::FileGroup => {
                let file = &mut self.files[fi];
                file.has |= HAS_GID;
                file.gname.clear();
                file.gname.extend_from_slice(s.as_bytes());
            }
            XmlState::FileGid => {
                let val = parse_atou64(s, 10)?;
                let gid = i64::try_from(val)
                    .map_err(|_| ArchiveError::fatal(ARCHIVE_ERRNO_FILE_FORMAT, "Invalid gid"))?;
                let file = &mut self.files[fi];
                file.has |= HAS_GID;
                file.gid = gid;
            }
            XmlState::FileUser => {
                let file = &mut self.files[fi];
                file.has |= HAS_UID;
                file.uname.clear();
                file.uname.extend_from_slice(s.as_bytes());
            }
            XmlState::FileUid => {
                let val = parse_atou64(s, 10)?;
                let uid = i64::try_from(val)
                    .map_err(|_| ArchiveError::fatal(ARCHIVE_ERRNO_FILE_FORMAT, "Invalid uid"))?;
                let file = &mut self.files[fi];
                file.has |= HAS_UID;
                file.uid = uid;
            }
            XmlState::FileCtime => {
                let file = &mut self.files[fi];
                file.has |= HAS_TIME | HAS_CTIME;
                file.ctime = parse_xar_time(s);
            }
            XmlState::FileMtime => {
                let file = &mut self.files[fi];
                file.has |= HAS_TIME | HAS_MTIME;
                file.mtime = parse_xar_time(s);
            }
            XmlState::FileAtime => {
                let file = &mut self.files[fi];
                file.has |= HAS_TIME | HAS_ATIME;
                file.atime = parse_xar_time(s);
            }
            XmlState::FileDataLength => {
                let val = parse_atou64(s, 10)?;
                let file = &mut self.files[fi];
                file.length = val;
                file.has |= HAS_DATA;
            }
            XmlState::FileDataOffset => {
                let val = parse_atou64(s, 10)?;
                let file = &mut self.files[fi];
                file.offset = val;
                file.has |= HAS_DATA;
            }
            XmlState::FileDataSize => {
                let val = parse_atou64(s, 10)?;
                if val > i64::MAX as u64 {
                    return Err(ArchiveError::fatal(
                        ARCHIVE_ERRNO_FILE_FORMAT,
                        "Invalid file size",
                    ));
                }
                let file = &mut self.files[fi];
                file.size = val;
                file.has |= HAS_DATA;
            }
            XmlState::FileDataAChecksum => {
                self.files[fi].a_sum.val = decode_hex_digest(s);
            }
            XmlState::FileDataEChecksum => {
                self.files[fi].e_sum.val = decode_hex_digest(s);
            }
            XmlState::FileEaLength => {
                let val = parse_atou64(s, 10)?;
                if let Some(xi) = self.current_xattr {
                    self.files[fi].xattr_list[xi].length = val;
                    self.files[fi].has |= HAS_XATTR;
                }
            }
            XmlState::FileEaOffset => {
                let val = parse_atou64(s, 10)?;
                if let Some(xi) = self.current_xattr {
                    self.files[fi].xattr_list[xi].offset = val;
                    self.files[fi].has |= HAS_XATTR;
                }
            }
            XmlState::FileEaSize => {
                let val = parse_atou64(s, 10)?;
                if let Some(xi) = self.current_xattr {
                    self.files[fi].xattr_list[xi].size = val;
                    self.files[fi].has |= HAS_XATTR;
                }
            }
            XmlState::FileEaAChecksum => {
                if let Some(xi) = self.current_xattr {
                    self.files[fi].xattr_list[xi].a_sum.val = decode_hex_digest(s);
                    self.files[fi].has |= HAS_XATTR;
                }
            }
            XmlState::FileEaEChecksum => {
                if let Some(xi) = self.current_xattr {
                    self.files[fi].xattr_list[xi].e_sum.val = decode_hex_digest(s);
                    self.files[fi].has |= HAS_XATTR;
                }
            }
            XmlState::FileEaName => {
                if let Some(xi) = self.current_xattr {
                    let mut name_bytes = Vec::new();
                    if self.base64_text {
                        append_xar_base64(&mut name_bytes, s.as_bytes());
                    } else {
                        name_bytes.extend_from_slice(s.as_bytes());
                    }
                    self.files[fi].xattr_list[xi].name = Some(name_bytes);
                    self.files[fi].has |= HAS_XATTR;
                }
            }
            XmlState::FileEaFstype => {
                if let Some(xi) = self.current_xattr {
                    let xattr = &mut self.files[fi].xattr_list[xi];
                    xattr.fstype.clear();
                    xattr.fstype.extend_from_slice(s.as_bytes());
                    self.files[fi].has |= HAS_XATTR;
                }
            }
            XmlState::FileAclDefault | XmlState::FileAclAccess | XmlState::FileAclAppleExtended => {
                self.files[fi].has |= HAS_ACL;
            }
            _ => {}
        }

        Ok(())
    }

    fn start_file(&mut self, tag: &BytesStart<'_>) -> ArchiveResult<()> {
        if self.files.len() >= MAX_XAR_FILES {
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_FILE_FORMAT,
                "Too many files in XAR TOC",
            ));
        }

        let mut id = 0u64;
        for attr in tag.attributes() {
            let attr = attr.map_err(|e| {
                ArchiveError::fatal(ARCHIVE_ERRNO_MISC, format!("XML attribute error: {e}"))
            })?;
            if attr.key.as_ref() == "id" {
                let val = attr
                    .normalized_value(XmlVersion::Implicit1_0)
                    .map_err(|e| {
                        ArchiveError::fatal(ARCHIVE_ERRNO_MISC, format!("XML attribute error: {e}"))
                    })?;
                id = parse_atou64(val.as_ref(), 10)?;
            }
        }

        let idx = self.files.len();
        self.files.push(XarFile::new(self.current_file, id));
        self.current_file = Some(idx);
        self.current_xattr = None;
        Ok(())
    }

    fn start_xattr(&mut self, tag: &BytesStart<'_>) -> ArchiveResult<()> {
        let Some(fi) = self.current_file else {
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_FILE_FORMAT,
                "XAR <ea> element outside <file>",
            ));
        };
        if self.files[fi].xattr_list.len() >= MAX_XATTRS_PER_FILE {
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_FILE_FORMAT,
                "Too many extended attributes in XAR file entry",
            ));
        }

        let mut id = 0u64;
        for attr in tag.attributes() {
            let attr = attr.map_err(|e| {
                ArchiveError::fatal(ARCHIVE_ERRNO_MISC, format!("XML attribute error: {e}"))
            })?;
            if attr.key.as_ref() == "id" {
                let val = attr
                    .normalized_value(XmlVersion::Implicit1_0)
                    .map_err(|e| {
                        ArchiveError::fatal(ARCHIVE_ERRNO_MISC, format!("XML attribute error: {e}"))
                    })?;
                id = parse_atou64(val.as_ref(), 10)?;
            }
        }

        let xattr = XarXattr {
            id,
            ..XarXattr::default()
        };
        let list = &mut self.files[fi].xattr_list;
        let insert_pos = list
            .iter()
            .position(|existing| id < existing.id)
            .unwrap_or(list.len());
        list.insert(insert_pos, xattr);
        self.current_xattr = Some(insert_pos);
        Ok(())
    }

    fn parse_type_attrs(&mut self, tag: &BytesStart<'_>) -> ArchiveResult<()> {
        let Some(fi) = self.current_file else {
            return Ok(());
        };
        for attr in tag.attributes() {
            let attr = attr.map_err(|e| {
                ArchiveError::fatal(ARCHIVE_ERRNO_MISC, format!("XML attribute error: {e}"))
            })?;
            if attr.key.as_ref() != "link" {
                continue;
            }
            if self.files[fi].is_hardlink_org || self.files[fi].link != 0 {
                return Err(ArchiveError::fatal(
                    ARCHIVE_ERRNO_MISC,
                    "File with multiple link attributes",
                ));
            }
            let val = attr
                .normalized_value(XmlVersion::Implicit1_0)
                .map_err(|e| {
                    ArchiveError::fatal(ARCHIVE_ERRNO_MISC, format!("XML attribute error: {e}"))
                })?;
            if val.as_ref() == "original" {
                self.files[fi].is_hardlink_org = true;
                self.hdlink_orgs.push(fi);
            } else {
                let target_id = parse_atou64(val.as_ref(), 10)?;
                let target_u32 = u32::try_from(target_id).map_err(|_| {
                    ArchiveError::fatal(ARCHIVE_ERRNO_FILE_FORMAT, "Invalid hardlink target id")
                })?;
                self.files[fi].link = target_u32;
                if target_u32 > 0 {
                    self.hdlink_groups
                        .entry(u64::from(target_u32))
                        .or_default()
                        .push(fi);
                }
            }
        }
        Ok(())
    }

    fn resolve_hardlinks_and_build_queue(mut self) -> (Vec<XarFile>, Vec<usize>) {
        for org_idx in self.hdlink_orgs {
            let org_id = self.files[org_idx].id;
            if let Some(group) = self.hdlink_groups.remove(&org_id) {
                let nlink = u32::try_from(group.len().saturating_add(1)).unwrap_or(u32::MAX);
                let org_pathname = self.files[org_idx].pathname.clone();
                self.files[org_idx].nlink = nlink;
                for linked_idx in group {
                    self.files[linked_idx].nlink = nlink;
                    self.files[linked_idx].hardlink = org_pathname.clone();
                }
            }
        }

        // Sort indices in descending `(id, seq)` order so `Vec::pop()` yields
        // entries in ascending `file.id` order (matching C min-heap order, with
        // deterministic XML-order tie-breaking).
        let mut order: Vec<usize> = (0..self.files.len()).collect();
        order.sort_by_key(|&idx| Reverse((self.files[idx].id, idx)));
        (self.files, order)
    }
}

// ---------------------------------------------------------------------------
// Streaming zlib TOC reader feeding `quick-xml`
// ---------------------------------------------------------------------------

struct TocStreamReader<'a, 'b> {
    ctx: &'a mut ReadContext<'b>,
    inflate: InflateState,
    inflate_finished: bool,
    a_sum: CksumWork,
    toc_remaining: u64,
    toc_total: u64,
    toc_uncompressed_size: u64,
    offset: u64,
    last_error: Option<ArchiveError>,
}

impl<'a, 'b> TocStreamReader<'a, 'b> {
    fn new(
        ctx: &'a mut ReadContext<'b>,
        toc_compressed_size: u64,
        toc_uncompressed_size: u64,
        toc_chksum_alg: CksumAlg,
        initial_offset: u64,
    ) -> Self {
        Self {
            ctx,
            inflate: InflateState::new_zlib(),
            inflate_finished: false,
            a_sum: CksumWork::new(toc_chksum_alg),
            toc_remaining: toc_compressed_size,
            toc_total: 0,
            toc_uncompressed_size,
            offset: initial_offset,
            last_error: None,
        }
    }

    fn record_err(&mut self, err: ArchiveError) -> io::Error {
        let io_err = io::Error::other(err.to_string());
        self.last_error = Some(err);
        io_err
    }
}

impl Read for TocStreamReader<'_, '_> {
    fn read(&mut self, dst: &mut [u8]) -> io::Result<usize> {
        if dst.is_empty() {
            return Ok(0);
        }

        loop {
            if self.inflate_finished {
                if self.toc_remaining > 0 {
                    return Err(self.record_err(ArchiveError::fatal(
                        ARCHIVE_ERRNO_FILE_FORMAT,
                        "XAR decompressor made no progress",
                    )));
                }
                return Ok(0);
            }

            if self.toc_remaining == 0 {
                let step = match self.inflate.decompress(&[], dst, true) {
                    Ok(s) => s,
                    Err(e) => {
                        return Err(self.record_err(ArchiveError::fatal(
                            ARCHIVE_ERRNO_MISC,
                            format!("TOC decompression failed: {e}"),
                        )));
                    }
                };
                if step.produced > 0 {
                    self.toc_total = match self.toc_total.checked_add(step.produced as u64) {
                        Some(v) => v,
                        None => {
                            return Err(self.record_err(ArchiveError::fatal(
                                ARCHIVE_ERRNO_MISC,
                                "TOC uncompressed size error",
                            )));
                        }
                    };
                    if self.toc_total > self.toc_uncompressed_size
                        || self.toc_total > MAX_TOC_UNCOMPRESSED_SIZE
                    {
                        return Err(self.record_err(ArchiveError::fatal(
                            ARCHIVE_ERRNO_MISC,
                            "TOC uncompressed size error",
                        )));
                    }
                }
                if step.finished {
                    self.inflate_finished = true;
                }
                if step.produced > 0 {
                    return Ok(step.produced);
                }
                if self.inflate_finished {
                    return Ok(0);
                }
                return Err(self.record_err(ArchiveError::fatal(
                    ARCHIVE_ERRNO_MISC,
                    "Truncated archive file",
                )));
            }

            let avail = match self.ctx.peek(1) {
                Ok(b) => b,
                Err(e) => return Err(self.record_err(e)),
            };
            if avail.is_empty() {
                return Err(self.record_err(ArchiveError::fatal(
                    ARCHIVE_ERRNO_MISC,
                    "Truncated archive file",
                )));
            }
            let take = avail
                .len()
                .min(self.toc_remaining.min(OUTBUFF_SIZE as u64) as usize);
            let input = &avail[..take];

            let step = match self.inflate.decompress(input, dst, false) {
                Ok(s) => s,
                Err(e) => {
                    return Err(self.record_err(ArchiveError::fatal(
                        ARCHIVE_ERRNO_MISC,
                        format!("TOC decompression failed: {e}"),
                    )));
                }
            };

            if step.consumed == 0 && step.produced == 0 && !step.finished {
                return Err(self.record_err(ArchiveError::fatal(
                    ARCHIVE_ERRNO_FILE_FORMAT,
                    "XAR decompressor made no progress",
                )));
            }

            if step.consumed > 0 {
                self.a_sum.update(&input[..step.consumed]);
                if let Err(e) = self.ctx.consume(step.consumed as u64) {
                    return Err(self.record_err(e));
                }
                self.toc_remaining -= step.consumed as u64;
                self.offset = match self.offset.checked_add(step.consumed as u64) {
                    Some(v) => v,
                    None => {
                        return Err(self.record_err(ArchiveError::fatal(
                            ARCHIVE_ERRNO_FILE_FORMAT,
                            "XAR stream offset overflow",
                        )));
                    }
                };
            }

            if step.produced > 0 {
                self.toc_total = match self.toc_total.checked_add(step.produced as u64) {
                    Some(v) => v,
                    None => {
                        return Err(self.record_err(ArchiveError::fatal(
                            ARCHIVE_ERRNO_MISC,
                            "TOC uncompressed size error",
                        )));
                    }
                };
                if self.toc_total > self.toc_uncompressed_size
                    || self.toc_total > MAX_TOC_UNCOMPRESSED_SIZE
                {
                    return Err(self.record_err(ArchiveError::fatal(
                        ARCHIVE_ERRNO_MISC,
                        "TOC uncompressed size error",
                    )));
                }
            }

            if step.finished {
                self.inflate_finished = true;
            }

            if step.produced > 0 {
                return Ok(step.produced);
            }
        }
    }
}

// ---------------------------------------------------------------------------
// XarReadFormat implementation
// ---------------------------------------------------------------------------

/// Streaming XAR v1 [`ReadFormat`] implementation.
#[derive(Debug)]
pub struct XarReadFormat {
    /// Current absolute byte offset in the archive stream.
    offset: u64,
    /// Start byte offset of the XAR heap (immediately after the compressed TOC).
    h_base: u64,
    /// Whether the TOC has been read and parsed.
    toc_parsed: bool,
    /// Whether all entries have been returned (`ARCHIVE_EOF`).
    end_of_file: bool,

    /// Parsed files from the XML TOC (indexed by `file_queue`).
    files: Vec<Option<XarFile>>,
    /// Remaining file indices sorted so `pop()` returns the smallest `file.id`.
    file_queue: Vec<usize>,

    // Current entry streaming data state
    entry_init: bool,
    entry_done: bool,
    entry_total: u64,
    entry_remaining: u64,
    entry_size: u64,
    entry_encoding: XarEncoding,
    entry_a_sum: CksumVal,
    entry_e_sum: CksumVal,
    checksums: Option<ChecksumPair>,
    decoder: Option<ActiveDecoder>,
    sconv: Option<StringConv>,
}

impl Default for XarReadFormat {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

impl XarReadFormat {
    /// Construct a fresh [`XarReadFormat`].
    #[must_use]
    pub fn new() -> Self {
        Self {
            offset: 0,
            h_base: 0,
            toc_parsed: false,
            end_of_file: false,
            files: Vec::new(),
            file_queue: Vec::new(),
            entry_init: false,
            entry_done: true,
            entry_total: 0,
            entry_remaining: 0,
            entry_size: 0,
            entry_encoding: XarEncoding::None,
            entry_a_sum: CksumVal::default(),
            entry_e_sum: CksumVal::default(),
            checksums: None,
            decoder: None,
            sconv: None,
        }
    }

    /// Move the stream cursor to `heap_offset` bytes past `self.h_base`.
    fn move_reading_point(
        &mut self,
        ctx: &mut ReadContext<'_>,
        heap_offset: u64,
    ) -> ArchiveResult<()> {
        let abs_target = self.h_base.checked_add(heap_offset).ok_or_else(|| {
            ArchiveError::fatal(ARCHIVE_ERRNO_FILE_FORMAT, "Too many bytes to skip")
        })?;
        if abs_target > i64::MAX as u64 {
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_FILE_FORMAT,
                "Too many bytes to skip",
            ));
        }

        if abs_target == self.offset {
            return Ok(());
        }

        if abs_target > self.offset {
            let step = abs_target - self.offset;
            let consumed = ctx.consume(step)?;
            self.offset = self.offset.checked_add(consumed).ok_or_else(|| {
                ArchiveError::fatal(ARCHIVE_ERRNO_FILE_FORMAT, "Stream offset overflow")
            })?;
        } else {
            let new_pos = ctx
                .seek(abs_target as i64, SeekWhence::Start)
                .map_err(|err| {
                    if err.is_fatal() {
                        ArchiveError::fatal(ARCHIVE_ERRNO_MISC, format!("Cannot seek: {err}"))
                    } else {
                        ArchiveError::failed(ARCHIVE_ERRNO_MISC, "Cannot seek")
                    }
                })?;
            self.offset = new_pos;
        }
        Ok(())
    }

    /// Parse the 28-byte binary header, decompress & parse the XML TOC, verify
    /// the TOC digest, and resolve hardlink chains.
    fn read_toc(&mut self, ctx: &mut ReadContext<'_>) -> ArchiveResult<()> {
        let header = ctx.peek(HEADER_SIZE)?;
        if header.len() < HEADER_SIZE {
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_FILE_FORMAT,
                "Truncated archive header",
            ));
        }

        let magic = be32dec(&header[0..4]).unwrap_or(0);
        if magic != HEADER_MAGIC {
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_FILE_FORMAT,
                "Invalid header magic",
            ));
        }
        let header_size = be16dec(&header[4..6]).unwrap_or(0);
        if usize::from(header_size) != HEADER_SIZE {
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_FILE_FORMAT,
                format!("Unsupported header size({header_size})"),
            ));
        }
        let header_version = be16dec(&header[6..8]).unwrap_or(0);
        if header_version != HEADER_VERSION {
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_FILE_FORMAT,
                format!("Unsupported header version({header_version})"),
            ));
        }

        let toc_compressed_size = be64dec(&header[8..16]).unwrap_or(0);
        let toc_uncompressed_size = be64dec(&header[16..24]).unwrap_or(0);
        let toc_chksum_code = be32dec(&header[24..28]).unwrap_or(u32::MAX);
        let toc_chksum_alg = CksumAlg::from_header_code(toc_chksum_code)
            .ok_or_else(|| ArchiveError::fatal(ARCHIVE_ERRNO_MISC, "Unsupported checksum"))?;

        ctx.consume(HEADER_SIZE as u64)?;
        self.offset = HEADER_SIZE as u64;

        // Stream compressed TOC -> zlib inflate -> BufReader -> quick-xml.
        let mut parser = TocParser::new();
        let (toc_total, toc_a_sum, new_offset) = {
            let toc_stream = TocStreamReader::new(
                ctx,
                toc_compressed_size,
                toc_uncompressed_size,
                toc_chksum_alg,
                self.offset,
            );
            let mut xml = XmlReader::from_reader(BufReader::new(toc_stream));
            let mut xml_buf = Vec::with_capacity(4096);

            let parse_res: ArchiveResult<()> = loop {
                xml_buf.clear();
                match xml.read_event_into(&mut xml_buf) {
                    Ok(Event::Start(e)) => {
                        if let Err(err) = parser.on_start(&e) {
                            break Err(err);
                        }
                    }
                    Ok(Event::Empty(e)) => {
                        if let Err(err) = parser.on_start(&e) {
                            break Err(err);
                        }
                        let local = e.local_name();
                        if let Err(err) = parser.on_end(local.as_ref()) {
                            break Err(err);
                        }
                    }
                    Ok(Event::End(e)) => {
                        let local = e.local_name();
                        if let Err(err) = parser.on_end(local.as_ref()) {
                            break Err(err);
                        }
                    }
                    Ok(Event::Text(e)) => {
                        let content = e.xml10_content();
                        if let Err(err) = parser.on_text(content.as_ref()) {
                            break Err(err);
                        }
                    }
                    Ok(Event::CData(e)) => {
                        let content = e.xml10_content();
                        if let Err(err) = parser.on_text(content.as_ref()) {
                            break Err(err);
                        }
                    }
                    Ok(Event::GeneralRef(r)) => match r.resolve_char_ref() {
                        Ok(Some(ch)) => {
                            let mut tmp = [0u8; 4];
                            let s = ch.encode_utf8(&mut tmp);
                            if let Err(err) = parser.on_text(s) {
                                break Err(err);
                            }
                        }
                        Ok(None) => {
                            if let Some(resolved) = resolve_predefined_entity(&r) {
                                if let Err(err) = parser.on_text(resolved) {
                                    break Err(err);
                                }
                            } else {
                                break Err(ArchiveError::fatal(
                                    ARCHIVE_ERRNO_MISC,
                                    format!("XML Parsing failed: unknown entity &{};", r.as_ref()),
                                ));
                            }
                        }
                        Err(e) => {
                            break Err(ArchiveError::fatal(
                                ARCHIVE_ERRNO_MISC,
                                format!("XML Parsing failed: {e}"),
                            ));
                        }
                    },
                    Ok(Event::Comment(_) | Event::Decl(_) | Event::PI(_) | Event::DocType(_)) => {}
                    Ok(Event::Eof) => break Ok(()),
                    Err(e) => {
                        break Err(ArchiveError::fatal(
                            ARCHIVE_ERRNO_MISC,
                            format!("XML Parsing failed: {e}"),
                        ));
                    }
                }
            };

            let inner = xml.into_inner().into_inner();
            if let Some(stream_err) = inner.last_error {
                return Err(stream_err);
            }
            parse_res?;
            (inner.toc_total, inner.a_sum, inner.offset)
        };

        self.offset = new_offset;
        self.h_base = self.offset;

        if parser.state != XmlState::Init
            || parser.current_file.is_some()
            || !parser.unknown_tags.is_empty()
        {
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_MISC,
                "XML Parsing failed: unclosed element",
            ));
        }

        if toc_total != toc_uncompressed_size {
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_MISC,
                "TOC uncompressed size error",
            ));
        }

        // Verify TOC checksum stored in the heap.
        if toc_chksum_alg != CksumAlg::None {
            if parser.toc_chksum_size > MAX_SUM_SIZE as u64 {
                return Err(ArchiveError::fatal(
                    ARCHIVE_ERRNO_FILE_FORMAT,
                    "Invalid TOC checksum size",
                ));
            }
            let chksum_len = parser.toc_chksum_size as usize;
            self.move_reading_point(ctx, parser.toc_chksum_offset)?;

            let mut expected = [0u8; MAX_SUM_SIZE];
            if chksum_len > 0 {
                let mut got = 0usize;
                while got < chksum_len {
                    let n = ctx.read_into(&mut expected[got..chksum_len])?;
                    if n == 0 {
                        return Err(ArchiveError::fatal(
                            ARCHIVE_ERRNO_FILE_FORMAT,
                            "Truncated archive file",
                        ));
                    }
                    got += n;
                }
                self.offset = self.offset.checked_add(chksum_len as u64).ok_or_else(|| {
                    ArchiveError::fatal(ARCHIVE_ERRNO_FILE_FORMAT, "Stream offset overflow")
                })?;
            }
            if !toc_a_sum.verify(Some(&expected[..chksum_len])) {
                return Err(ArchiveError::fatal(ARCHIVE_ERRNO_MISC, "Checksum error"));
            }
        }

        let (files, queue) = parser.resolve_hardlinks_and_build_queue();
        self.files = files.into_iter().map(Some).collect();
        self.file_queue = queue;
        self.toc_parsed = true;

        ctx.set_format(FormatCode::XAR, "xar");
        Ok(())
    }

    /// Read and decompress a single extended attribute (`<ea>`) payload from the heap.
    fn read_xattr_value(
        &mut self,
        ctx: &mut ReadContext<'_>,
        xattr: &XarXattr,
    ) -> ArchiveResult<Result<Vec<u8>, ArchiveStatus>> {
        if xattr.size > MAX_XATTR_SIZE {
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_FILE_FORMAT,
                "Extended attribute exceeds maximum allowed size",
            ));
        }

        // Always move to `xattr.offset` and verify at least 1 byte is readable
        // (matching `move_reading_point` + `rd_contents` -> `__archive_read_ahead(a, 1)`
        // in `archive_read_support_format_xar.c`, even when `xattr.length == 0`).
        self.move_reading_point(ctx, xattr.offset)?;

        let mut sums = ChecksumPair::new(xattr.a_sum.alg, xattr.e_sum.alg);
        let mut out = Vec::with_capacity((xattr.size as usize).min(OUTBUFF_SIZE));

        if xattr.length == 0 {
            let avail = ctx.peek(1)?;
            if avail.is_empty() {
                return Err(ArchiveError::fatal(
                    ARCHIVE_ERRNO_MISC,
                    "Truncated archive file",
                ));
            }
        } else {
            // Mirror C `xar_read_header` + `rd_contents` (`archive_read_support_format_xar.c`):
            // perform a single read-ahead (`__archive_read_ahead(a, 1)`) and single
            // decompression step (bounded to `OUTBUFF_SIZE` for compressed codecs)
            // without advancing `self.offset`, then verify `outbytes == xattr.size`.
            let avail = ctx.peek(1)?;
            if avail.is_empty() {
                return Err(ArchiveError::fatal(
                    ARCHIVE_ERRNO_MISC,
                    "Truncated archive file",
                ));
            }
            let take = avail.len().min(xattr.length.min(MAX_XATTR_SIZE) as usize);
            match xattr.encoding {
                XarEncoding::None => {
                    let slice = &avail[..take];
                    sums.update_archived(slice);
                    sums.update_extracted(slice);
                    out.extend_from_slice(slice);
                }
                XarEncoding::Zlib => {
                    let mut inflate = InflateState::new_zlib();
                    let mut chunk = vec![0u8; OUTBUFF_SIZE];
                    let input = &avail[..take];
                    let step = inflate.decompress(input, &mut chunk, false).map_err(|e| {
                        ArchiveError::fatal(
                            ARCHIVE_ERRNO_MISC,
                            format!("File decompression failed: {e}"),
                        )
                    })?;
                    if step.consumed == 0 && step.produced == 0 {
                        return Err(ArchiveError::fatal(
                            ARCHIVE_ERRNO_FILE_FORMAT,
                            "XAR decompressor made no progress",
                        ));
                    }
                    if step.consumed > 0 {
                        sums.update_archived(&input[..step.consumed]);
                    }
                    if step.produced > 0 {
                        sums.update_extracted(&chunk[..step.produced]);
                        out.extend_from_slice(&chunk[..step.produced]);
                    }
                }
                XarEncoding::Bzip2 | XarEncoding::Lzma | XarEncoding::Xz => {
                    let max_comp = MAX_XATTR_SIZE.saturating_add(64 * 1024);
                    if xattr.length > max_comp {
                        return Err(ArchiveError::fatal(
                            ARCHIVE_ERRNO_FILE_FORMAT,
                            "Compressed extended attribute exceeds maximum allowed size",
                        ));
                    }
                    let compressed = avail[..take].to_vec();
                    sums.update_archived(&compressed);
                    self.decompress_inline_into(
                        xattr.encoding,
                        compressed,
                        xattr.size.min(OUTBUFF_SIZE as u64),
                        &mut out,
                        &mut sums,
                    )?;
                }
            }
        }

        if out.len() as u64 != xattr.size {
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_MISC,
                "Decompressed size error",
            ));
        }

        if sums
            .verify(xattr.a_sum.val.as_deref(), xattr.e_sum.val.as_deref())
            .is_err()
        {
            ctx.set_error(ARCHIVE_ERRNO_MISC, "Xattr checksum error");
            return Ok(Err(ArchiveStatus::Warn));
        }

        Ok(Ok(out))
    }

    fn read_exact_archived(
        &mut self,
        ctx: &mut ReadContext<'_>,
        length: u64,
        sums: &mut ChecksumPair,
    ) -> ArchiveResult<Vec<u8>> {
        let mut compressed = Vec::with_capacity((length as usize).min(OUTBUFF_SIZE));
        let mut rem = length;
        let mut scratch = [0u8; 16 * 1024];
        while rem > 0 {
            let want = (rem as usize).min(scratch.len());
            let n = ctx.read_into(&mut scratch[..want])?;
            if n == 0 {
                return Err(ArchiveError::fatal(
                    ARCHIVE_ERRNO_MISC,
                    "Truncated archive file",
                ));
            }
            self.offset = self.offset.checked_add(n as u64).ok_or_else(|| {
                ArchiveError::fatal(ARCHIVE_ERRNO_FILE_FORMAT, "Stream offset overflow")
            })?;
            rem -= n as u64;
            sums.update_archived(&scratch[..n]);
            compressed.extend_from_slice(&scratch[..n]);
        }
        Ok(compressed)
    }

    fn drain_to_checksum(
        &mut self,
        ctx: &mut ReadContext<'_>,
        mut rem: u64,
        sums: &mut ChecksumPair,
    ) -> ArchiveResult<()> {
        let mut scratch = [0u8; 16 * 1024];
        while rem > 0 {
            let want = (rem as usize).min(scratch.len());
            let n = ctx.read_into(&mut scratch[..want])?;
            if n == 0 {
                return Err(ArchiveError::fatal(
                    ARCHIVE_ERRNO_MISC,
                    "Truncated archive file",
                ));
            }
            self.offset = self.offset.checked_add(n as u64).ok_or_else(|| {
                ArchiveError::fatal(ARCHIVE_ERRNO_FILE_FORMAT, "Stream offset overflow")
            })?;
            rem -= n as u64;
            sums.update_archived(&scratch[..n]);
        }
        Ok(())
    }

    fn decompress_inline_into(
        &self,
        encoding: XarEncoding,
        compressed: Vec<u8>,
        expected_size: u64,
        out: &mut Vec<u8>,
        sums: &mut ChecksumPair,
    ) -> ArchiveResult<()> {
        let mut chunk = [0u8; 16 * 1024];
        match encoding {
            XarEncoding::Bzip2 => {
                let mut dec = Bzip2Decoder::new_single_stream(Cursor::new(compressed));
                loop {
                    let n = dec.read(&mut chunk).map_err(|e| {
                        ArchiveError::fatal(
                            ARCHIVE_ERRNO_MISC,
                            format!("bzip decompression failed: {e}"),
                        )
                    })?;
                    if n == 0 {
                        break;
                    }
                    if (out.len() as u64).saturating_add(n as u64) > expected_size {
                        return Err(ArchiveError::fatal(
                            ARCHIVE_ERRNO_MISC,
                            "Decompressed size error",
                        ));
                    }
                    sums.update_extracted(&chunk[..n]);
                    out.extend_from_slice(&chunk[..n]);
                }
            }
            XarEncoding::Xz => {
                let src = IoReadSource::new(Cursor::new(compressed));
                let node = FilterNode::from_source(Box::new(src), FilterLimits::default());
                let mut dec = XzReadFilter::new(Box::new(node));
                loop {
                    let n = dec.read(&mut chunk).map_err(|e| {
                        ArchiveError::fatal(
                            ARCHIVE_ERRNO_MISC,
                            format!("xz decompression failed: {e}"),
                        )
                    })?;
                    if n == 0 {
                        break;
                    }
                    if (out.len() as u64).saturating_add(n as u64) > expected_size {
                        return Err(ArchiveError::fatal(
                            ARCHIVE_ERRNO_MISC,
                            "Decompressed size error",
                        ));
                    }
                    sums.update_extracted(&chunk[..n]);
                    out.extend_from_slice(&chunk[..n]);
                }
            }
            XarEncoding::Lzma => {
                let src = IoReadSource::new(Cursor::new(compressed));
                let node = FilterNode::from_source(Box::new(src), FilterLimits::default());
                let mut dec = LzmaReadFilter::new(Box::new(node));
                loop {
                    let n = dec.read(&mut chunk).map_err(|e| {
                        ArchiveError::fatal(
                            ARCHIVE_ERRNO_MISC,
                            format!("lzma decompression failed: {e}"),
                        )
                    })?;
                    if n == 0 {
                        break;
                    }
                    if (out.len() as u64).saturating_add(n as u64) > expected_size {
                        return Err(ArchiveError::fatal(
                            ARCHIVE_ERRNO_MISC,
                            "Decompressed size error",
                        ));
                    }
                    sums.update_extracted(&chunk[..n]);
                    out.extend_from_slice(&chunk[..n]);
                }
            }
            XarEncoding::None | XarEncoding::Zlib => {}
        }
        Ok(())
    }

    /// Initialize the streaming decoder and checksum state for the active entry.
    fn init_entry_decoder(&mut self, ctx: &mut ReadContext<'_>) -> ArchiveResult<()> {
        let mut sums = ChecksumPair::new(self.entry_a_sum.alg, self.entry_e_sum.alg);
        let decoder = match self.entry_encoding {
            XarEncoding::None => ActiveDecoder::None,
            XarEncoding::Zlib => ActiveDecoder::Zlib {
                state: InflateState::new_zlib(),
                finished: false,
            },
            XarEncoding::Bzip2 | XarEncoding::Lzma | XarEncoding::Xz => {
                if self.entry_remaining <= INLINE_DECODE_LIMIT {
                    let len = self.entry_remaining;
                    let compressed = self.read_exact_archived(ctx, len, &mut sums)?;
                    self.entry_remaining = 0;
                    match self.entry_encoding {
                        XarEncoding::Bzip2 => ActiveDecoder::InlineBzip2(
                            Bzip2Decoder::new_single_stream(Cursor::new(compressed)),
                        ),
                        XarEncoding::Xz => {
                            let src = IoReadSource::new(Cursor::new(compressed));
                            let node =
                                FilterNode::from_source(Box::new(src), FilterLimits::default());
                            ActiveDecoder::InlineXz(Box::new(XzReadFilter::new(Box::new(node))))
                        }
                        XarEncoding::Lzma => {
                            let src = IoReadSource::new(Cursor::new(compressed));
                            let node =
                                FilterNode::from_source(Box::new(src), FilterLimits::default());
                            ActiveDecoder::InlineLzma(LzmaReadFilter::new(Box::new(node)))
                        }
                        XarEncoding::None | XarEncoding::Zlib => unreachable!(),
                    }
                } else {
                    ActiveDecoder::Streaming(StreamingWorker::spawn(self.entry_encoding)?)
                }
            }
        };

        self.checksums = Some(sums);
        self.decoder = Some(decoder);
        self.entry_init = false;
        Ok(())
    }

    fn finalize_entry_checks(&mut self) -> ArchiveResult<()> {
        self.entry_done = true;
        self.decoder = None;
        if self.entry_total != self.entry_size {
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_MISC,
                "Decompressed size error",
            ));
        }
        if let Some(sums) = self.checksums.take() {
            sums.verify(
                self.entry_a_sum.val.as_deref(),
                self.entry_e_sum.val.as_deref(),
            )?;
        }
        Ok(())
    }
}

impl ReadFormat for XarReadFormat {
    fn name(&self) -> &str {
        "xar"
    }

    fn supports_options(&self) -> bool {
        false
    }

    fn bid(&mut self, ctx: &mut ReadContext<'_>, _best_bid: i32) -> ArchiveResult<i32> {
        let h = ctx.peek(HEADER_SIZE)?;
        if h.len() < HEADER_SIZE {
            return Ok(-1);
        }

        let mut bid = 0i32;
        if be32dec(&h[0..4]) != Some(HEADER_MAGIC) {
            return Ok(0);
        }
        bid += 32;

        if be16dec(&h[4..6]) != Some(HEADER_SIZE as u16) {
            return Ok(0);
        }
        bid += 16;

        if be16dec(&h[6..8]) != Some(HEADER_VERSION) {
            return Ok(0);
        }
        bid += 16;

        match be32dec(&h[24..28]).and_then(CksumAlg::from_header_code) {
            Some(_) => bid += 32,
            None => return Ok(0),
        }

        Ok(bid)
    }

    fn read_header(
        &mut self,
        ctx: &mut ReadContext<'_>,
        entry: &mut ArchiveEntry,
    ) -> ArchiveResult<ArchiveStatus> {
        // Release any leftover decoder state from a prior entry.
        self.decoder = None;
        self.checksums = None;

        if !self.toc_parsed {
            if self.sconv.is_none() {
                self.sconv = Some(StringConv::from_charset("UTF-8", true)?);
            }
            self.read_toc(ctx)?;
        }

        let file = loop {
            let Some(idx) = self.file_queue.pop() else {
                self.end_of_file = true;
                self.entry_done = true;
                self.entry_remaining = 0;
                return Ok(ArchiveStatus::Eof);
            };
            let Some(file) = self.files[idx].take() else {
                continue;
            };
            if (file.mode & AE_IFMT) != AE_IFDIR {
                break file;
            }
            if file.has != (HAS_PATHNAME | HAS_TYPE) {
                break file;
            }
            // Virtual directory without metadata: do not export (matches C).
        };

        if (file.has & HAS_ATIME) != 0 {
            entry.set_atime(file.atime, 0);
        }
        if (file.has & HAS_CTIME) != 0 {
            entry.set_ctime(file.ctime, 0);
        }
        if (file.has & HAS_MTIME) != 0 {
            entry.set_mtime(file.mtime, 0);
        }

        let sconv = self.sconv.as_ref();
        let mut status = ArchiveStatus::Ok;

        entry.set_gid(file.gid);
        if !file.gname.is_empty() && !entry.copy_gname_l(&file.gname, sconv)? {
            ctx.set_error(
                ARCHIVE_ERRNO_FILE_FORMAT,
                "Gname cannot be converted from UTF-8 to current locale",
            );
            status = ArchiveStatus::Warn;
        }

        entry.set_uid(file.uid);
        if !file.uname.is_empty() && !entry.copy_uname_l(&file.uname, sconv)? {
            ctx.set_error(
                ARCHIVE_ERRNO_FILE_FORMAT,
                "Uname cannot be converted from UTF-8 to current locale",
            );
            status = ArchiveStatus::Warn;
        }

        entry.set_mode(file.mode);
        if !entry.copy_pathname_l(&file.pathname, sconv)? {
            ctx.set_error(
                ARCHIVE_ERRNO_FILE_FORMAT,
                "Pathname cannot be converted from UTF-8 to current locale",
            );
            status = ArchiveStatus::Warn;
        }

        if !file.symlink.is_empty() && !entry.copy_symlink_l(Some(&file.symlink), sconv)? {
            ctx.set_error(
                ARCHIVE_ERRNO_FILE_FORMAT,
                "Linkname cannot be converted from UTF-8 to current locale",
            );
            status = ArchiveStatus::Warn;
        }

        if (file.mode & AE_IFMT) == AE_IFDIR {
            entry.set_nlink(file.subdirs.saturating_add(2));
        } else {
            entry.set_nlink(file.nlink);
        }

        entry.set_size(file.size as i64);

        if !file.hardlink.is_empty() {
            set_entry_hardlink(entry, &file.hardlink);
        }

        entry.set_ino64(file.ino64);
        if (file.has & HAS_DEV) != 0 {
            entry.set_dev(file.dev);
        }
        if (file.has & HAS_DEVMAJOR) != 0 {
            entry.set_devmajor(file.devmajor);
        }
        if (file.has & HAS_DEVMINOR) != 0 {
            entry.set_devminor(file.devminor);
        }
        if !file.fflags_text.is_empty() {
            let _ = entry.copy_fflags_text(&file.fflags_text);
        }

        self.entry_init = true;
        self.entry_done = file.length == 0;
        self.entry_total = 0;
        self.entry_remaining = file.length;
        self.entry_size = file.size;
        self.entry_encoding = file.encoding;
        self.entry_a_sum = file.a_sum;
        self.entry_e_sum = file.e_sum;

        // Read and attach extended attributes (`<ea>`).
        for xattr in &file.xattr_list {
            match self.read_xattr_value(ctx, xattr)? {
                Ok(data) => {
                    let Some(name) = xattr.name.as_deref() else {
                        ctx.set_error(ARCHIVE_ERRNO_MISC, "Xattr name error");
                        status = ArchiveStatus::Warn;
                        break;
                    };
                    entry.xattr_add_entry(name, &data);
                }
                Err(warn_status) => {
                    status = warn_status;
                    break;
                }
            }
        }

        if self.entry_remaining > 0 {
            self.move_reading_point(ctx, file.offset)?;
        }

        Ok(status)
    }

    fn read_data(
        &mut self,
        ctx: &mut ReadContext<'_>,
        buf: &mut Vec<u8>,
    ) -> ArchiveResult<ReadDataStatus> {
        if self.end_of_file || self.entry_done {
            buf.clear();
            return Ok(ReadDataStatus::Eof {
                offset: self.entry_total as i64,
            });
        }

        if self.entry_init {
            if let Err(err) = self.init_entry_decoder(ctx) {
                self.entry_remaining = 0;
                self.entry_done = true;
                return Err(err);
            }
        }

        buf.resize(OUTBUFF_SIZE, 0);

        loop {
            let chunk_offset = self.entry_total as i64;
            let decoder = self.decoder.as_mut().ok_or_else(|| {
                ArchiveError::fatal(ARCHIVE_ERRNO_MISC, "XAR decoder not initialized")
            })?;

            match decoder {
                ActiveDecoder::None => {
                    if self.entry_remaining == 0 {
                        buf.clear();
                        self.finalize_entry_checks()?;
                        return Ok(ReadDataStatus::Eof {
                            offset: self.entry_total as i64,
                        });
                    }
                    let want = (self.entry_remaining as usize).min(OUTBUFF_SIZE);
                    let n = ctx.read_into(&mut buf[..want])?;
                    if n == 0 {
                        return Err(ArchiveError::fatal(
                            ARCHIVE_ERRNO_MISC,
                            "Truncated archive file",
                        ));
                    }
                    self.offset = self.offset.checked_add(n as u64).ok_or_else(|| {
                        ArchiveError::fatal(ARCHIVE_ERRNO_FILE_FORMAT, "Stream offset overflow")
                    })?;
                    self.entry_remaining -= n as u64;
                    self.entry_total = self.entry_total.checked_add(n as u64).ok_or_else(|| {
                        ArchiveError::fatal(ARCHIVE_ERRNO_MISC, "Decompressed size error")
                    })?;
                    if self.entry_total > self.entry_size {
                        return Err(ArchiveError::fatal(
                            ARCHIVE_ERRNO_MISC,
                            "Decompressed size error",
                        ));
                    }
                    if let Some(sums) = self.checksums.as_mut() {
                        sums.update_archived(&buf[..n]);
                        sums.update_extracted(&buf[..n]);
                    }
                    buf.truncate(n);
                    if self.entry_remaining == 0 {
                        self.finalize_entry_checks()?;
                    }
                    return Ok(ReadDataStatus::Data {
                        offset: chunk_offset,
                        len: n,
                    });
                }
                ActiveDecoder::Zlib { state, finished } => {
                    if *finished {
                        if self.entry_remaining > 0 {
                            let rem = self.entry_remaining;
                            self.entry_remaining = 0;
                            let mut sums = self.checksums.take().unwrap_or_default();
                            let res = self.drain_to_checksum(ctx, rem, &mut sums);
                            self.checksums = Some(sums);
                            res?;
                        }
                        buf.clear();
                        self.finalize_entry_checks()?;
                        return Ok(ReadDataStatus::Eof {
                            offset: self.entry_total as i64,
                        });
                    }

                    let step = if self.entry_remaining > 0 {
                        let avail = ctx.peek(1)?;
                        if avail.is_empty() {
                            return Err(ArchiveError::fatal(
                                ARCHIVE_ERRNO_MISC,
                                "Truncated archive file",
                            ));
                        }
                        let take = avail
                            .len()
                            .min(self.entry_remaining.min(OUTBUFF_SIZE as u64) as usize);
                        let input = &avail[..take];
                        let s = state.decompress(input, buf, false).map_err(|e| {
                            ArchiveError::fatal(
                                ARCHIVE_ERRNO_MISC,
                                format!("File decompression failed: {e}"),
                            )
                        })?;
                        if s.consumed > 0 {
                            if let Some(sums) = self.checksums.as_mut() {
                                sums.update_archived(&input[..s.consumed]);
                            }
                            ctx.consume(s.consumed as u64)?;
                            self.offset =
                                self.offset.checked_add(s.consumed as u64).ok_or_else(|| {
                                    ArchiveError::fatal(
                                        ARCHIVE_ERRNO_FILE_FORMAT,
                                        "Stream offset overflow",
                                    )
                                })?;
                            self.entry_remaining -= s.consumed as u64;
                        }
                        s
                    } else {
                        state.decompress(&[], buf, true).map_err(|e| {
                            ArchiveError::fatal(
                                ARCHIVE_ERRNO_MISC,
                                format!("File decompression failed: {e}"),
                            )
                        })?
                    };

                    if step.finished {
                        *finished = true;
                    } else if step.consumed == 0 && step.produced == 0 {
                        return Err(ArchiveError::fatal(
                            ARCHIVE_ERRNO_FILE_FORMAT,
                            "XAR decompressor made no progress",
                        ));
                    }

                    if step.produced > 0 {
                        self.entry_total = self
                            .entry_total
                            .checked_add(step.produced as u64)
                            .ok_or_else(|| {
                                ArchiveError::fatal(ARCHIVE_ERRNO_MISC, "Decompressed size error")
                            })?;
                        if self.entry_total > self.entry_size {
                            return Err(ArchiveError::fatal(
                                ARCHIVE_ERRNO_MISC,
                                "Decompressed size error",
                            ));
                        }
                        if let Some(sums) = self.checksums.as_mut() {
                            sums.update_extracted(&buf[..step.produced]);
                        }
                        buf.truncate(step.produced);
                        if *finished && self.entry_remaining == 0 {
                            self.finalize_entry_checks()?;
                        }
                        return Ok(ReadDataStatus::Data {
                            offset: chunk_offset,
                            len: step.produced,
                        });
                    }
                }
                ActiveDecoder::InlineBzip2(dec) => {
                    let n = dec.read(buf).map_err(|e| {
                        ArchiveError::fatal(
                            ARCHIVE_ERRNO_MISC,
                            format!("bzip decompression failed: {e}"),
                        )
                    })?;
                    if n == 0 {
                        buf.clear();
                        self.finalize_entry_checks()?;
                        return Ok(ReadDataStatus::Eof {
                            offset: self.entry_total as i64,
                        });
                    }
                    self.entry_total = self.entry_total.checked_add(n as u64).ok_or_else(|| {
                        ArchiveError::fatal(ARCHIVE_ERRNO_MISC, "Decompressed size error")
                    })?;
                    if self.entry_total > self.entry_size {
                        return Err(ArchiveError::fatal(
                            ARCHIVE_ERRNO_MISC,
                            "Decompressed size error",
                        ));
                    }
                    if let Some(sums) = self.checksums.as_mut() {
                        sums.update_extracted(&buf[..n]);
                    }
                    buf.truncate(n);
                    return Ok(ReadDataStatus::Data {
                        offset: chunk_offset,
                        len: n,
                    });
                }
                ActiveDecoder::InlineXz(dec) => {
                    let n = dec.read(buf).map_err(|e| {
                        ArchiveError::fatal(
                            ARCHIVE_ERRNO_MISC,
                            format!("xz decompression failed: {e}"),
                        )
                    })?;
                    if n == 0 {
                        buf.clear();
                        self.finalize_entry_checks()?;
                        return Ok(ReadDataStatus::Eof {
                            offset: self.entry_total as i64,
                        });
                    }
                    self.entry_total = self.entry_total.checked_add(n as u64).ok_or_else(|| {
                        ArchiveError::fatal(ARCHIVE_ERRNO_MISC, "Decompressed size error")
                    })?;
                    if self.entry_total > self.entry_size {
                        return Err(ArchiveError::fatal(
                            ARCHIVE_ERRNO_MISC,
                            "Decompressed size error",
                        ));
                    }
                    if let Some(sums) = self.checksums.as_mut() {
                        sums.update_extracted(&buf[..n]);
                    }
                    buf.truncate(n);
                    return Ok(ReadDataStatus::Data {
                        offset: chunk_offset,
                        len: n,
                    });
                }
                ActiveDecoder::InlineLzma(dec) => {
                    let n = dec.read(buf).map_err(|e| {
                        ArchiveError::fatal(
                            ARCHIVE_ERRNO_MISC,
                            format!("lzma decompression failed: {e}"),
                        )
                    })?;
                    if n == 0 {
                        buf.clear();
                        self.finalize_entry_checks()?;
                        return Ok(ReadDataStatus::Eof {
                            offset: self.entry_total as i64,
                        });
                    }
                    self.entry_total = self.entry_total.checked_add(n as u64).ok_or_else(|| {
                        ArchiveError::fatal(ARCHIVE_ERRNO_MISC, "Decompressed size error")
                    })?;
                    if self.entry_total > self.entry_size {
                        return Err(ArchiveError::fatal(
                            ARCHIVE_ERRNO_MISC,
                            "Decompressed size error",
                        ));
                    }
                    if let Some(sums) = self.checksums.as_mut() {
                        sums.update_extracted(&buf[..n]);
                    }
                    buf.truncate(n);
                    return Ok(ReadDataStatus::Data {
                        offset: chunk_offset,
                        len: n,
                    });
                }
                ActiveDecoder::Streaming(worker) => {
                    if worker.waiting_for_next {
                        worker.waiting_for_next = false;
                        if let Some(cmd_tx) = worker.cmd_tx.as_ref() {
                            if cmd_tx.send(WorkerCmd::Next).is_err() {
                                return Err(ArchiveError::fatal(
                                    ARCHIVE_ERRNO_MISC,
                                    "Decompressor worker terminated unexpectedly",
                                ));
                            }
                        }
                    }

                    match worker.evt_rx.recv() {
                        Ok(WorkerEvent::NeedInput) => {
                            if self.entry_remaining == 0 {
                                if let Some(in_tx) = worker.in_tx.as_ref() {
                                    let _ = in_tx.send(WorkerInput::Eof);
                                }
                            } else {
                                let want = (self.entry_remaining as usize).min(OUTBUFF_SIZE);
                                let mut chunk = vec![0u8; want];
                                let n = ctx.read_into(&mut chunk)?;
                                if n == 0 {
                                    self.decoder = None;
                                    return Err(ArchiveError::fatal(
                                        ARCHIVE_ERRNO_MISC,
                                        "Truncated archive file",
                                    ));
                                }
                                chunk.truncate(n);
                                self.offset =
                                    self.offset.checked_add(n as u64).ok_or_else(|| {
                                        ArchiveError::fatal(
                                            ARCHIVE_ERRNO_FILE_FORMAT,
                                            "Stream offset overflow",
                                        )
                                    })?;
                                self.entry_remaining -= n as u64;
                                if let Some(sums) = self.checksums.as_mut() {
                                    sums.update_archived(&chunk);
                                }
                                if let Some(in_tx) = worker.in_tx.as_ref() {
                                    let _ = in_tx.send(WorkerInput::Data(chunk));
                                }
                            }
                        }
                        Ok(WorkerEvent::Output(chunk)) => {
                            worker.waiting_for_next = true;
                            let n = chunk.len();
                            self.entry_total =
                                self.entry_total.checked_add(n as u64).ok_or_else(|| {
                                    ArchiveError::fatal(
                                        ARCHIVE_ERRNO_MISC,
                                        "Decompressed size error",
                                    )
                                })?;
                            if self.entry_total > self.entry_size {
                                self.decoder = None;
                                return Err(ArchiveError::fatal(
                                    ARCHIVE_ERRNO_MISC,
                                    "Decompressed size error",
                                ));
                            }
                            if let Some(sums) = self.checksums.as_mut() {
                                sums.update_extracted(&chunk);
                            }
                            buf.clear();
                            buf.extend_from_slice(&chunk);
                            return Ok(ReadDataStatus::Data {
                                offset: chunk_offset,
                                len: n,
                            });
                        }
                        Ok(WorkerEvent::Eof) => {
                            self.decoder = None;
                            if self.entry_remaining > 0 {
                                let rem = self.entry_remaining;
                                self.entry_remaining = 0;
                                let mut sums = self.checksums.take().unwrap_or_default();
                                let res = self.drain_to_checksum(ctx, rem, &mut sums);
                                self.checksums = Some(sums);
                                res?;
                            }
                            buf.clear();
                            self.finalize_entry_checks()?;
                            return Ok(ReadDataStatus::Eof {
                                offset: self.entry_total as i64,
                            });
                        }
                        Ok(WorkerEvent::Error(err)) => {
                            self.decoder = None;
                            return Err(err);
                        }
                        Err(_) => {
                            self.decoder = None;
                            return Err(ArchiveError::fatal(
                                ARCHIVE_ERRNO_MISC,
                                "Decompressor worker terminated unexpectedly",
                            ));
                        }
                    }
                }
            }
        }
    }

    fn read_data_skip(&mut self, ctx: &mut ReadContext<'_>) -> ArchiveResult<ArchiveStatus> {
        self.decoder = None;
        self.checksums = None;
        if self.end_of_file {
            return Ok(ArchiveStatus::Eof);
        }
        if self.entry_remaining > 0 {
            let skipped = ctx.consume(self.entry_remaining)?;
            self.offset = self.offset.checked_add(skipped).ok_or_else(|| {
                ArchiveError::fatal(ARCHIVE_ERRNO_FILE_FORMAT, "Stream offset overflow")
            })?;
            self.entry_remaining = 0;
        }
        self.entry_done = true;
        Ok(ArchiveStatus::Ok)
    }

    fn cleanup(&mut self) -> ArchiveResult<()> {
        self.decoder = None;
        self.checksums = None;
        self.files.clear();
        self.file_queue.clear();
        Ok(())
    }
}

/// Stateless factory for [`XarReadFormat`].
#[derive(Debug, Default, Clone, Copy)]
pub struct XarReadFormatFactory;

impl ReadFormatFactory for XarReadFormatFactory {
    fn name(&self) -> &'static str {
        "xar"
    }

    fn format_code(&self) -> FormatCode {
        FormatCode::XAR
    }

    fn create(&self) -> Box<dyn ReadFormat> {
        Box::new(XarReadFormat::new())
    }

    fn handler_key(&self) -> Option<(std::any::TypeId, &'static str)> {
        Some((std::any::TypeId::of::<XarReadFormat>(), "xar"))
    }

    fn stateless_bid(
        &self,
        ctx: &mut ReadContext<'_>,
        _best_bid: i32,
    ) -> ArchiveResult<Option<i32>> {
        let h = ctx.peek(HEADER_SIZE)?;
        if h.len() < HEADER_SIZE {
            return Ok(Some(-1));
        }
        let mut bid = 0i32;
        if be32dec(&h[0..4]) != Some(HEADER_MAGIC) {
            return Ok(Some(0));
        }
        bid += 32;
        if be16dec(&h[4..6]) != Some(HEADER_SIZE as u16) {
            return Ok(Some(0));
        }
        bid += 16;
        if be16dec(&h[6..8]) != Some(HEADER_VERSION) {
            return Ok(Some(0));
        }
        bid += 16;
        match be32dec(&h[24..28]).and_then(CksumAlg::from_header_code) {
            Some(_) => bid += 32,
            None => return Ok(Some(0)),
        }
        Ok(Some(bid))
    }
}

// ---------------------------------------------------------------------------
// Parsing & formatting helpers (locale-independent, panic-free)
// ---------------------------------------------------------------------------

fn set_entry_hardlink(entry: &mut ArchiveEntry, bytes: &[u8]) {
    if let Ok(s) = std::str::from_utf8(bytes) {
        entry.set_hardlink(s);
    } else {
        entry.set_hardlink_bytes(bytes);
    }
}

/// Locale-independent unsigned integer parser matching C `atou64`.
fn parse_atou64(s: &str, base: u64) -> ArchiveResult<u64> {
    parse_atou64_bytes(s.as_bytes(), base)
}

/// Byte-slice unsigned integer parser matching C `atou64`.
fn parse_atou64_bytes(bytes: &[u8], base: u64) -> ArchiveResult<u64> {
    let mut val = 0u64;
    for &b in bytes {
        let Some(digit) = b.checked_sub(b'0') else {
            break;
        };
        let d = u64::from(digit);
        if d >= base {
            break;
        }
        val = val
            .checked_mul(base)
            .and_then(|v| v.checked_add(d))
            .ok_or_else(|| {
                ArchiveError::fatal(ARCHIVE_ERRNO_FILE_FORMAT, "Integer overflow in XAR TOC")
            })?;
    }
    Ok(val)
}

/// Parse an ASCII hex digest string into raw bytes (up to `MAX_SUM_SIZE`).
///
/// Mirrors C `atohex`: returns `None` if an invalid hex character is encountered.
fn decode_hex_digest(s: &str) -> Option<Vec<u8>> {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity((bytes.len() / 2).min(MAX_SUM_SIZE));
    let mut i = 0usize;
    while out.len() < MAX_SUM_SIZE && i + 1 < bytes.len() {
        let hi = hex_nibble(bytes[i])?;
        let lo = hex_nibble(bytes[i + 1])?;
        out.push((hi << 4) | lo);
        i += 2;
    }
    Some(out)
}

#[inline]
const fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Parse an ISO-8601 UTC timestamp `"YYYY-MM-DDTHH:MM:SSZ"` matching C `parse_time`.
fn parse_xar_time(s: &str) -> i64 {
    let b = s.as_bytes();
    if b.len() != 20 {
        return 0;
    }
    if b[4] != b'-' || b[7] != b'-' || b[10] != b'T' || b[13] != b':' || b[16] != b':' {
        return 0;
    }
    let Ok(year) = parse_atou64_bytes(&b[0..4], 10) else {
        return 0;
    };
    if year < 1900 {
        return 0;
    }
    let Ok(mon) = parse_atou64_bytes(&b[5..7], 10) else {
        return 0;
    };
    if !(1..=12).contains(&mon) {
        return 0;
    }
    let Ok(mday) = parse_atou64_bytes(&b[8..10], 10) else {
        return 0;
    };
    if !(1..=31).contains(&mday) {
        return 0;
    }
    let Ok(hour) = parse_atou64_bytes(&b[11..13], 10) else {
        return 0;
    };
    if hour > 23 {
        return 0;
    }
    let Ok(min) = parse_atou64_bytes(&b[14..16], 10) else {
        return 0;
    };
    if min > 59 {
        return 0;
    }
    let Ok(sec) = parse_atou64_bytes(&b[17..19], 10) else {
        return 0;
    };
    if sec > 60 {
        return 0;
    }

    civil_to_unix_raw(
        year as i64,
        mon as i64,
        mday as i64,
        hour as i64,
        min as i64,
        sec as i64,
    )
    .unwrap_or(0)
}

/// Decode base64 text from `<name enctype="base64">` matching C `strappend_base64`.
fn append_xar_base64(out: &mut Vec<u8>, input: &[u8]) {
    let mut i = 0usize;
    while input.len().saturating_sub(i) > 1 {
        let Some(c0) = b64_val(input[i]) else {
            break;
        };
        let Some(c1) = b64_val(input[i + 1]) else {
            break;
        };
        let mut n = (u32::from(c0) << 18) | (u32::from(c1) << 12);
        out.push((n >> 16) as u8);
        i += 2;

        if i < input.len() {
            let Some(c2) = b64_val(input[i]) else {
                break;
            };
            n |= u32::from(c2) << 6;
            out.push(((n >> 8) & 0xFF) as u8);
            i += 1;
        }
        if i < input.len() {
            let Some(c3) = b64_val(input[i]) else {
                break;
            };
            n |= u32::from(c3);
            out.push((n & 0xFF) as u8);
            i += 1;
        }
    }
}

#[inline]
const fn b64_val(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

fn parse_encoding_attr(tag: &BytesStart<'_>) -> ArchiveResult<XarEncoding> {
    let mut enc = XarEncoding::None;
    for attr in tag.attributes() {
        let attr = attr.map_err(|e| {
            ArchiveError::fatal(ARCHIVE_ERRNO_MISC, format!("XML attribute error: {e}"))
        })?;
        if attr.key.as_ref() == "style" {
            let val = attr
                .normalized_value(XmlVersion::Implicit1_0)
                .map_err(|e| {
                    ArchiveError::fatal(ARCHIVE_ERRNO_MISC, format!("XML attribute error: {e}"))
                })?;
            enc = match val.as_ref() {
                "application/octet-stream" => XarEncoding::None,
                "application/x-gzip" => XarEncoding::Zlib,
                "application/x-bzip2" => XarEncoding::Bzip2,
                "application/x-lzma" => XarEncoding::Lzma,
                "application/x-xz" => XarEncoding::Xz,
                _ => enc,
            };
        }
    }
    Ok(enc)
}

fn parse_sum_algorithm_attr(tag: &BytesStart<'_>) -> ArchiveResult<CksumAlg> {
    let mut alg = CksumAlg::None;
    for attr in tag.attributes() {
        let attr = attr.map_err(|e| {
            ArchiveError::fatal(ARCHIVE_ERRNO_MISC, format!("XML attribute error: {e}"))
        })?;
        if attr.key.as_ref() == "style" {
            let val = attr
                .normalized_value(XmlVersion::Implicit1_0)
                .map_err(|e| {
                    ArchiveError::fatal(ARCHIVE_ERRNO_MISC, format!("XML attribute error: {e}"))
                })?;
            alg = CksumAlg::from_style(val.as_ref());
        }
    }
    Ok(alg)
}

/// Map BSD `<flags>` XML child tag name to libarchive fflags text token.
fn map_bsd_flag(name: &str) -> Option<&'static str> {
    match name {
        "UserNoDump" => Some("nodump"),
        "UserImmutable" => Some("uimmutable"),
        "UserAppend" => Some("uappend"),
        "UserOpaque" => Some("opaque"),
        "UserNoUnlink" => Some("nouunlink"),
        "SystemArchived" => Some("archived"),
        "SystemImmutable" => Some("simmutable"),
        "SystemAppend" => Some("sappend"),
        "SystemNoUnlink" => Some("nosunlink"),
        "SystemSnapshot" => Some("snapshot"),
        _ => None,
    }
}

/// Map Linux `<ext2>` XML child tag name to libarchive fflags text token.
fn map_ext2_flag(name: &str) -> Option<&'static str> {
    match name {
        "SecureDeletion" => Some("securedeletion"),
        "Undelete" => Some("nouunlink"),
        "Compress" => Some("compress"),
        "Synchronous" => Some("sync"),
        "Immutable" => Some("simmutable"),
        "AppendOnly" => Some("sappend"),
        "NoDump" => Some("nodump"),
        "NoAtime" => Some("noatime"),
        "CompDirty" => Some("compdirty"),
        "CompBlock" => Some("comprblk"),
        "NoCompBlock" => Some("nocomprblk"),
        "CompError" => Some("comperr"),
        "BTree" => Some("btree"),
        "HashIndexed" => Some("hashidx"),
        "iMagic" => Some("imagic"),
        "Journaled" => Some("journal"),
        "NoTail" => Some("notail"),
        "DirSync" => Some("dirsync"),
        "TopDir" => Some("topdir"),
        "Reserved" => Some("reserved"),
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// Unit tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use libarchive_core::endian::{be16enc, be32enc, be64enc};
    use libarchive_crypto::digest::{md5, sha1, sha256, sha512, to_hex_lower};
    use libarchive_engine::read::ArchiveReader;
    use libarchive_filters::bzip2::bzip2_compress;
    use libarchive_filters::gzip::zlib_compress;
    use libarchive_filters::none::{SliceReadSource, VecWriteSink};
    use libarchive_filters::traits::WriteFilter;
    use libarchive_filters::xz::{LzmaWriteFilter, XzWriteFilter};

    fn compress_xz(data: &[u8]) -> Vec<u8> {
        let mut sink = VecWriteSink::new();
        let mut filter = XzWriteFilter::new().with_compression_level(1);
        filter.open(&mut sink).unwrap();
        filter.write(data, &mut sink).unwrap();
        filter.finish(&mut sink).unwrap();
        sink.into_inner()
    }

    fn compress_lzma(data: &[u8]) -> Vec<u8> {
        let mut sink = VecWriteSink::new();
        let mut filter = LzmaWriteFilter::new().with_compression_level(1);
        filter.open(&mut sink).unwrap();
        filter.write(data, &mut sink).unwrap();
        filter.finish(&mut sink).unwrap();
        sink.into_inner()
    }

    fn build_xar(toc_xml: &str, toc_alg: CksumAlg, heap_after_toc_cksum: &[u8]) -> Vec<u8> {
        let toc_raw = toc_xml.as_bytes();
        let toc_compressed = zlib_compress(toc_raw, 6).unwrap();

        let alg_code = match toc_alg {
            CksumAlg::None => CKSUM_NONE,
            CksumAlg::Sha1 => CKSUM_SHA1,
            CksumAlg::Md5 => CKSUM_MD5,
            CksumAlg::Sha256 => CKSUM_SHA256,
            CksumAlg::Sha512 => CKSUM_SHA512,
        };

        let toc_digest: Vec<u8> = match toc_alg {
            CksumAlg::None => Vec::new(),
            CksumAlg::Sha1 => sha1(&toc_compressed).to_vec(),
            CksumAlg::Md5 => md5(&toc_compressed).to_vec(),
            CksumAlg::Sha256 => sha256(&toc_compressed).to_vec(),
            CksumAlg::Sha512 => sha512(&toc_compressed).to_vec(),
        };

        let mut header = [0u8; HEADER_SIZE];
        be32enc(&mut header[0..4], HEADER_MAGIC).unwrap();
        be16enc(&mut header[4..6], HEADER_SIZE as u16).unwrap();
        be16enc(&mut header[6..8], HEADER_VERSION).unwrap();
        be64enc(&mut header[8..16], toc_compressed.len() as u64).unwrap();
        be64enc(&mut header[16..24], toc_raw.len() as u64).unwrap();
        be32enc(&mut header[24..28], alg_code).unwrap();

        let mut out = Vec::new();
        out.extend_from_slice(&header);
        out.extend_from_slice(&toc_compressed);
        out.extend_from_slice(&toc_digest);
        out.extend_from_slice(heap_after_toc_cksum);
        out
    }

    fn open_xar(bytes: &[u8]) -> ArchiveReader<'_> {
        let mut reader = ArchiveReader::new();
        reader
            .register_format(Box::new(XarReadFormat::new()))
            .unwrap();
        reader.open_memory(bytes).unwrap();
        reader
    }

    fn open_xar_unseekable(bytes: &[u8], chunk_size: usize) -> ArchiveReader<'_> {
        let mut reader = ArchiveReader::new();
        reader
            .register_format(Box::new(XarReadFormat::new()))
            .unwrap();
        let src = SliceReadSource::new(bytes)
            .with_seekable(false)
            .with_skippable(false)
            .with_chunk_size(chunk_size);
        reader.open_source(Box::new(src)).unwrap();
        reader
    }

    fn read_all_data(reader: &mut ArchiveReader<'_>) -> ArchiveResult<Vec<u8>> {
        let mut out = Vec::new();
        let mut buf = [0u8; 4096];
        loop {
            let n = reader.read_data(&mut buf)?;
            if n == 0 {
                break;
            }
            out.extend_from_slice(&buf[..n]);
        }
        Ok(out)
    }

    #[test]
    fn xar_read_factory_metadata() {
        let factory = XarReadFormatFactory;
        assert_eq!(factory.name(), "xar");
        assert_eq!(factory.format_code(), FormatCode::XAR);
        let fmt = factory.create();
        assert_eq!(fmt.name(), "xar");
        assert!(!fmt.supports_options());
    }

    #[test]
    fn bid_accepts_valid_headers_and_rejects_invalid() {
        let valid = build_xar(
            "<xar><toc><checksum style=\"sha1\"><offset>0</offset><size>20</size></checksum></toc></xar>",
            CksumAlg::Sha1,
            &[],
        );
        {
            let mut reader = open_xar(&valid);
            assert!(reader.next_header().unwrap().is_none());
            assert_eq!(reader.format(), FormatCode::XAR);
            assert_eq!(reader.format_name(), Some("xar"));
        }

        // Truncated (< 28 bytes) rejected.
        let mut r_short = ArchiveReader::new();
        r_short
            .register_format(Box::new(XarReadFormat::new()))
            .unwrap();
        assert!(r_short.open_memory(&valid[..10]).is_err());

        // Invalid magic rejected.
        let mut bad_magic = valid.clone();
        bad_magic[0] = b'X';
        let mut r_magic = ArchiveReader::new();
        r_magic
            .register_format(Box::new(XarReadFormat::new()))
            .unwrap();
        assert!(r_magic.open_memory(&bad_magic).is_err());

        // Invalid version rejected.
        let mut bad_ver = valid.clone();
        be16enc(&mut bad_ver[6..8], 2).unwrap();
        let mut r_ver = ArchiveReader::new();
        r_ver
            .register_format(Box::new(XarReadFormat::new()))
            .unwrap();
        assert!(r_ver.open_memory(&bad_ver).is_err());

        // Invalid checksum algorithm code rejected.
        let mut bad_alg = valid.clone();
        be32enc(&mut bad_alg[24..28], 99).unwrap();
        let mut r_alg = ArchiveReader::new();
        r_alg
            .register_format(Box::new(XarReadFormat::new()))
            .unwrap();
        assert!(r_alg.open_memory(&bad_alg).is_err());
    }

    #[test]
    fn toc_checksum_algorithms_and_mismatch_detection() {
        for (alg, style, size) in [
            (CksumAlg::None, "", 0),
            (CksumAlg::Sha1, "sha1", SHA1_DIGEST_LEN),
            (CksumAlg::Md5, "md5", MD5_DIGEST_LEN),
            (CksumAlg::Sha256, "sha256", SHA256_DIGEST_LEN),
            (CksumAlg::Sha512, "sha512", SHA512_DIGEST_LEN),
        ] {
            let cksum_xml = if size > 0 {
                format!(
                    "<checksum style=\"{style}\"><offset>0</offset><size>{size}</size></checksum>"
                )
            } else {
                String::new()
            };
            let toc = format!(
                "<?xml version=\"1.0\" encoding=\"UTF-8\"?><xar><toc>{cksum_xml}</toc></xar>"
            );
            let mut archive = build_xar(&toc, alg, &[]);
            {
                let mut reader = open_xar(&archive);
                assert!(reader.next_header().unwrap().is_none());
            }

            if size > 0 {
                // Flip a byte in the TOC checksum stored right after the compressed TOC.
                let last = archive.len() - 1;
                archive[last] ^= 0xFF;
                let mut bad_reader = open_xar(&archive);
                let err = bad_reader.next_header().unwrap_err();
                assert!(err.is_fatal());
            }
        }
    }

    #[test]
    fn read_all_five_encodings_and_verify_digests() {
        let plain = b"Hello XAR world! ".repeat(500);
        let z_data = zlib_compress(&plain, 6).unwrap();
        let bz_data = bzip2_compress(&plain, 1).unwrap();
        let lz_data = compress_lzma(&plain);
        let xz_data = compress_xz(&plain);

        let e_sha1 = to_hex_lower(&sha1(&plain));
        let e_md5 = to_hex_lower(&md5(&plain));
        let e_sha256 = to_hex_lower(&sha256(&plain));
        let e_sha512 = to_hex_lower(&sha512(&plain));

        let mut heap = Vec::new();
        let mut cursor = SHA1_DIGEST_LEN as u64; // TOC SHA-1 sits at heap offset 0..20

        let specs = [
            (
                "1",
                "none.bin",
                "application/octet-stream",
                plain.as_slice(),
                "sha1",
                e_sha1.as_str(),
            ),
            (
                "2",
                "zlib.bin",
                "application/x-gzip",
                z_data.as_slice(),
                "md5",
                e_md5.as_str(),
            ),
            (
                "3",
                "bzip2.bin",
                "application/x-bzip2",
                bz_data.as_slice(),
                "sha256",
                e_sha256.as_str(),
            ),
            (
                "4",
                "lzma.bin",
                "application/x-lzma",
                lz_data.as_slice(),
                "sha512",
                e_sha512.as_str(),
            ),
            (
                "5",
                "xz.bin",
                "application/x-xz",
                xz_data.as_slice(),
                "SHA256",
                e_sha256.as_str(),
            ),
        ];

        let mut files_xml = String::new();
        for (id, name, style, comp, alg_name, e_hex) in specs {
            let offset = cursor;
            let len = comp.len() as u64;
            let a_hex = match alg_name.to_ascii_lowercase().as_str() {
                "sha1" => to_hex_lower(&sha1(comp)),
                "md5" => to_hex_lower(&md5(comp)),
                "sha256" => to_hex_lower(&sha256(comp)),
                "sha512" => to_hex_lower(&sha512(comp)),
                _ => unreachable!(),
            };
            heap.extend_from_slice(comp);
            cursor += len;
            files_xml.push_str(&format!(
                "<file id=\"{id}\">\
                    <name>{name}</name>\
                    <type>file</type>\
                    <mode>0644</mode>\
                    <data>\
                        <length>{len}</length>\
                        <offset>{offset}</offset>\
                        <size>{size}</size>\
                        <encoding style=\"{style}\"/>\
                        <archived-checksum style=\"{alg_name}\">{a_hex}</archived-checksum>\
                        <extracted-checksum style=\"{alg_name}\">{e_hex}</extracted-checksum>\
                    </data>\
                </file>",
                size = plain.len()
            ));
        }

        let toc = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
            <xar><toc>\
                <checksum style=\"sha1\"><offset>0</offset><size>20</size></checksum>\
                {files_xml}\
            </toc></xar>"
        );
        let archive = build_xar(&toc, CksumAlg::Sha1, &heap);

        // Verify with small-chunk non-seekable streaming to prove streaming works cleanly.
        let mut reader = open_xar_unseekable(&archive, 257);
        for &(_, expected_name, _, _, _, _) in &specs {
            let (entry, status) = reader.next_header().unwrap().unwrap();
            assert_eq!(status, ArchiveStatus::Ok);
            assert_eq!(entry.pathname(), Some(expected_name));
            assert_eq!(entry.size(), plain.len() as i64);
            let data = read_all_data(&mut reader).unwrap();
            assert_eq!(data, plain);
        }
        assert!(reader.next_header().unwrap().is_none());
    }

    #[test]
    fn streaming_worker_handles_large_compressed_entries() {
        // Construct pseudo-random data whose bzip2/xz compressed representation
        // exceeds INLINE_DECODE_LIMIT (256 KiB) so the lock-step streaming worker runs.
        let mut payload = vec![0u8; 320 * 1024];
        let mut state = 0x1234_5678_9ABC_DEF0u64;
        for b in &mut payload {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            *b = (state & 0xFF) as u8;
        }
        let xz_data = compress_xz(&payload);
        assert!(xz_data.len() as u64 > INLINE_DECODE_LIMIT);
        let bz_data = bzip2_compress(&payload, 1).unwrap();
        assert!(bz_data.len() as u64 > INLINE_DECODE_LIMIT);

        let e_hex = to_hex_lower(&sha256(&payload));
        let xz_a_hex = to_hex_lower(&sha256(&xz_data));
        let bz_a_hex = to_hex_lower(&sha256(&bz_data));

        let mut heap = Vec::new();
        let off1 = 0u64;
        heap.extend_from_slice(&xz_data);
        let off2 = heap.len() as u64;
        heap.extend_from_slice(&bz_data);

        let toc = format!(
            "<xar><toc>\
                <file id=\"1\">\
                    <name>large.xz</name><type>file</type><mode>0600</mode>\
                    <data>\
                        <length>{l1}</length><offset>{off1}</offset><size>{sz}</size>\
                        <encoding style=\"application/x-xz\"/>\
                        <archived-checksum style=\"sha256\">{xz_a_hex}</archived-checksum>\
                        <extracted-checksum style=\"sha256\">{e_hex}</extracted-checksum>\
                    </data>\
                </file>\
                <file id=\"2\">\
                    <name>large.bz2</name><type>file</type><mode>0600</mode>\
                    <data>\
                        <length>{l2}</length><offset>{off2}</offset><size>{sz}</size>\
                        <encoding style=\"application/x-bzip2\"/>\
                        <archived-checksum style=\"sha256\">{bz_a_hex}</archived-checksum>\
                        <extracted-checksum style=\"sha256\">{e_hex}</extracted-checksum>\
                    </data>\
                </file>\
            </toc></xar>",
            l1 = xz_data.len(),
            l2 = bz_data.len(),
            sz = payload.len()
        );
        let archive = build_xar(&toc, CksumAlg::None, &heap);

        let mut reader = open_xar_unseekable(&archive, 8192);
        let (e1, s1) = reader.next_header().unwrap().unwrap();
        assert_eq!(s1, ArchiveStatus::Ok);
        assert_eq!(e1.pathname(), Some("large.xz"));
        assert_eq!(read_all_data(&mut reader).unwrap(), payload);

        let (e2, s2) = reader.next_header().unwrap().unwrap();
        assert_eq!(s2, ArchiveStatus::Ok);
        assert_eq!(e2.pathname(), Some("large.bz2"));
        assert_eq!(read_all_data(&mut reader).unwrap(), payload);

        assert!(reader.next_header().unwrap().is_none());

        // Also verify skipping a large streaming entry mid-read cleans up cleanly.
        let mut reader2 = open_xar_unseekable(&archive, 8192);
        let (_, s1) = reader2.next_header().unwrap().unwrap();
        assert_eq!(s1, ArchiveStatus::Ok);
        let mut partial = [0u8; 1024];
        assert!(reader2.read_data(&mut partial).unwrap() > 0);
        // Move straight to entry 2 (triggers read_data_skip).
        let (e2, s2) = reader2.next_header().unwrap().unwrap();
        assert_eq!(s2, ArchiveStatus::Ok);
        assert_eq!(e2.pathname(), Some("large.bz2"));
        assert_eq!(read_all_data(&mut reader2).unwrap(), payload);
    }

    #[test]
    fn highly_compressible_zlib_drains_after_input_consumed() {
        // 256 KiB of zeros compresses to ~300 bytes of zlib, exercising the
        // drain-after-entry_remaining==0 path across multiple 64 KiB read_data calls.
        let payload = vec![0u8; 256 * 1024];
        let z_data = zlib_compress(&payload, 9).unwrap();
        assert!(z_data.len() < 1024);

        let a_hex = to_hex_lower(&sha1(&z_data));
        let e_hex = to_hex_lower(&sha1(&payload));
        let toc = format!(
            "<xar><toc><file id=\"1\">\
                <name>zeros.bin</name><type>file</type><mode>0644</mode>\
                <data>\
                    <length>{}</length><offset>0</offset><size>{}</size>\
                    <encoding style=\"application/x-gzip\"/>\
                    <archived-checksum style=\"sha1\">{a_hex}</archived-checksum>\
                    <extracted-checksum style=\"sha1\">{e_hex}</extracted-checksum>\
                </data>\
            </file></toc></xar>",
            z_data.len(),
            payload.len()
        );
        let archive = build_xar(&toc, CksumAlg::None, &z_data);
        let mut reader = open_xar(&archive);
        let (_, status) = reader.next_header().unwrap().unwrap();
        assert_eq!(status, ArchiveStatus::Ok);
        let got = read_all_data(&mut reader).unwrap();
        assert_eq!(got.len(), payload.len());
        assert_eq!(got, payload);
    }

    #[test]
    fn metadata_hierarchy_hardlinks_base64_flags_and_virtual_dirs() {
        let content = b"linked content";
        let a_hex = to_hex_lower(&sha1(content));
        let toc = format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<xar>
  <subdoc subdoc_name="extra"><nested/></subdoc>
  <toc>
    <creation-time>2024-06-15T12:30:45Z</creation-time>
    <signature style="RSA"><offset>0</offset><size>0</size></signature>
    <file id="10">
      <name>virtual_dir</name>
      <type>directory</type>
      <file id="2">
        <name>real_dir</name>
        <type>directory</type>
        <mode>0750</mode>
        <uid>1000</uid>
        <user>alice</user>
        <gid>100</gid>
        <group>staff</group>
        <mtime>2024-01-02T03:04:05Z</mtime>
        <atime>2024-01-03T00:00:00Z</atime>
        <ctime>2024-01-01T00:00:00Z</ctime>
        <inode>42</inode>
        <deviceno>77</deviceno>
        <flags><UserNoDump/><UserAppend/></flags>
        <file id="3">
          <name>sub_dir</name>
          <type>directory</type>
          <mode>0700</mode>
        </file>
        <file id="4">
          <name>a&amp;b.txt</name>
          <type link="original">hardlink</type>
          <mode>0640</mode>
          <data>
            <length>{len}</length>
            <offset>0</offset>
            <size>{len}</size>
            <encoding style="application/octet-stream"/>
            <archived-checksum style="sha1">{a_hex}</archived-checksum>
            <extracted-checksum style="sha1">{a_hex}</extracted-checksum>
          </data>
        </file>
        <file id="5">
          <name enctype="base64">aGFyZGxpbmsudHh0</name>
          <type link="4">hardlink</type>
          <mode>0640</mode>
        </file>
      </file>
      <file id="6">
        <name>sym</name>
        <type>symlink</type>
        <mode>0777</mode>
        <link type="file">real_dir/a&amp;b.txt</link>
      </file>
      <file id="7">
        <name>chrdev</name>
        <type>character special</type>
        <mode>0660</mode>
        <device><major>3</major><minor>7</minor></device>
      </file>
      <file id="8">
        <name>blkdev</name>
        <type>block special</type>
        <mode>0600</mode>
        <device><major>8</major><minor>1</minor></device>
      </file>
      <file id="9">
        <name>pipe_and_sock</name>
        <type>fifo</type>
        <mode>0644</mode>
        <ext2><Immutable/><NoAtime/></ext2>
      </file>
      <file id="11">
        <name enctype="base64">gP8=</name>
        <type>socket</type>
        <mode>0755</mode>
      </file>
    </file>
  </toc>
</xar>"#,
            len = content.len()
        );

        let archive = build_xar(&toc, CksumAlg::None, content);
        let mut reader = open_xar(&archive);

        // id=2 comes first (virtual_dir id=10 is skipped because it only has HAS_PATHNAME|HAS_TYPE).
        let (e, status) = reader.next_header().unwrap().unwrap();
        assert_eq!(status, ArchiveStatus::Ok);
        assert_eq!(e.pathname(), Some("virtual_dir/real_dir"));
        assert_eq!(e.mode(), AE_IFDIR | 0o750);
        assert_eq!(e.uid(), 1000);
        assert_eq!(e.uname(), Some("alice"));
        assert_eq!(e.gid(), 100);
        assert_eq!(e.gname(), Some("staff"));
        assert_eq!(e.ino64(), 42);
        assert_eq!(e.dev(), 77);
        assert_eq!(e.nlink(), 3); // 1 subdir (`sub_dir`) + 2
        assert_eq!(e.mtime(), civil_to_unix_raw(2024, 1, 2, 3, 4, 5).unwrap());
        assert_eq!(e.atime(), civil_to_unix_raw(2024, 1, 3, 0, 0, 0).unwrap());
        assert_eq!(e.ctime(), civil_to_unix_raw(2024, 1, 1, 0, 0, 0).unwrap());
        assert_eq!(e.fflags_text_lossy().as_deref(), Some("nodump,uappend"));

        // id=3: sub_dir
        let (e, status) = reader.next_header().unwrap().unwrap();
        assert_eq!(status, ArchiveStatus::Ok);
        assert_eq!(e.pathname(), Some("virtual_dir/real_dir/sub_dir"));
        assert_eq!(e.nlink(), 2);

        // id=4: hardlink original with XML entity in name
        let (e, status) = reader.next_header().unwrap().unwrap();
        assert_eq!(status, ArchiveStatus::Ok);
        assert_eq!(e.pathname(), Some("virtual_dir/real_dir/a&b.txt"));
        assert_eq!(e.nlink(), 2);
        assert_eq!(e.hardlink(), None);
        assert_eq!(read_all_data(&mut reader).unwrap(), content);

        // id=5: hardlink target with base64 name ("hardlink.txt")
        let (e, status) = reader.next_header().unwrap().unwrap();
        assert_eq!(status, ArchiveStatus::Ok);
        assert_eq!(e.pathname(), Some("virtual_dir/real_dir/hardlink.txt"));
        assert_eq!(e.nlink(), 2);
        assert_eq!(e.hardlink(), Some("virtual_dir/real_dir/a&b.txt"));

        // id=6: symlink
        let (e, status) = reader.next_header().unwrap().unwrap();
        assert_eq!(status, ArchiveStatus::Ok);
        assert_eq!(e.pathname(), Some("virtual_dir/sym"));
        assert_eq!(e.filetype(), AE_IFLNK);
        assert_eq!(e.symlink(), Some("real_dir/a&b.txt"));

        // id=7: char device
        let (e, status) = reader.next_header().unwrap().unwrap();
        assert_eq!(status, ArchiveStatus::Ok);
        assert_eq!(e.pathname(), Some("virtual_dir/chrdev"));
        assert_eq!(e.filetype(), AE_IFCHR);
        assert_eq!(e.devmajor(), 3);
        assert_eq!(e.devminor(), 7);

        // id=8: block device
        let (e, status) = reader.next_header().unwrap().unwrap();
        assert_eq!(status, ArchiveStatus::Ok);
        assert_eq!(e.pathname(), Some("virtual_dir/blkdev"));
        assert_eq!(e.filetype(), AE_IFBLK);
        assert_eq!(e.devmajor(), 8);
        assert_eq!(e.devminor(), 1);

        // id=9: fifo with ext2 flags
        let (e, status) = reader.next_header().unwrap().unwrap();
        assert_eq!(status, ArchiveStatus::Ok);
        assert_eq!(e.pathname(), Some("virtual_dir/pipe_and_sock"));
        assert_eq!(e.filetype(), AE_IFIFO);
        assert_eq!(e.fflags_text_lossy().as_deref(), Some("simmutable,noatime"));

        // id=10 was virtual_dir (skipped); id=11 is socket with raw non-UTF-8 base64 bytes
        // (`copy_pathname_l` from UTF-8 warns on invalid UTF-8 and clears mbs, matching C).
        let (e, status) = reader.next_header().unwrap().unwrap();
        assert_eq!(status, ArchiveStatus::Warn);
        assert_eq!(e.filetype(), AE_IFSOCK);
        assert_eq!(e.pathname_bytes(), None);

        assert!(reader.next_header().unwrap().is_none());
    }

    #[test]
    fn xattrs_ordering_compression_empty_and_checksum_warnings() {
        let ea1_plain = b"first xattr value";
        let ea1_comp = zlib_compress(ea1_plain, 6).unwrap();
        let ea2_plain = b"second xattr value (bzip2)";
        let ea2_comp = bzip2_compress(ea2_plain, 1).unwrap();
        let file_plain = b"file body";

        let mut heap = Vec::new();
        let off_ea1 = 0u64;
        heap.extend_from_slice(&ea1_comp);
        let off_ea2 = heap.len() as u64;
        heap.extend_from_slice(&ea2_comp);
        let off_file = heap.len() as u64;
        heap.extend_from_slice(file_plain);

        let toc = format!(
            "<xar><toc><file id=\"1\">\
                <name>with_ea.txt</name><type>file</type><mode>0644</mode>\
                <ea id=\"2\">\
                    <name>user.second</name>\
                    <offset>{off_ea2}</offset><length>{l2}</length><size>{s2}</size>\
                    <encoding style=\"application/x-bzip2\"/>\
                    <archived-checksum style=\"sha1\">{a2}</archived-checksum>\
                    <extracted-checksum style=\"sha1\">{e2}</extracted-checksum>\
                </ea>\
                <ea id=\"1\">\
                    <name>user.first</name>\
                    <offset>{off_ea1}</offset><length>{l1}</length><size>{s1}</size>\
                    <encoding style=\"application/x-gzip\"/>\
                    <archived-checksum style=\"sha1\">{a1}</archived-checksum>\
                    <extracted-checksum style=\"sha1\">{e1}</extracted-checksum>\
                </ea>\
                <ea id=\"3\">\
                    <name>user.empty</name>\
                    <offset>0</offset><length>0</length><size>0</size>\
                    <encoding style=\"application/octet-stream\"/>\
                </ea>\
                <data>\
                    <offset>{off_file}</offset><length>{lf}</length><size>{lf}</size>\
                    <encoding style=\"application/octet-stream\"/>\
                </data>\
            </file></toc></xar>",
            l1 = ea1_comp.len(),
            s1 = ea1_plain.len(),
            a1 = to_hex_lower(&sha1(&ea1_comp)),
            e1 = to_hex_lower(&sha1(ea1_plain)),
            l2 = ea2_comp.len(),
            s2 = ea2_plain.len(),
            a2 = to_hex_lower(&sha1(&ea2_comp)),
            e2 = to_hex_lower(&sha1(ea2_plain)),
            lf = file_plain.len(),
        );

        let archive = build_xar(&toc, CksumAlg::None, &heap);
        let mut reader = open_xar(&archive);
        let (entry, status) = reader.next_header().unwrap().unwrap();
        assert_eq!(status, ArchiveStatus::Ok);
        let xattrs = entry.xattrs();
        assert_eq!(xattrs.len(), 3);
        assert_eq!(xattrs[0].name.as_bytes(), b"user.first");
        assert_eq!(xattrs[0].value, ea1_plain);
        assert_eq!(xattrs[1].name.as_bytes(), b"user.second");
        assert_eq!(xattrs[1].value, ea2_plain);
        assert_eq!(xattrs[2].name.as_bytes(), b"user.empty");
        assert_eq!(xattrs[2].value, b"");
        assert_eq!(read_all_data(&mut reader).unwrap(), file_plain);

        // Corrupt xattr checksum -> ArchiveStatus::Warn, file payload still readable.
        let bad_toc = toc.replace(
            &to_hex_lower(&sha1(ea1_plain)),
            "0000000000000000000000000000000000000000",
        );
        let bad_archive = build_xar(&bad_toc, CksumAlg::None, &heap);
        let mut bad_reader = open_xar(&bad_archive);
        let (_, status) = bad_reader.next_header().unwrap().unwrap();
        assert_eq!(status, ArchiveStatus::Warn);
        assert_eq!(read_all_data(&mut bad_reader).unwrap(), file_plain);
    }

    #[test]
    fn rejects_corrupted_file_digests_size_mismatch_and_malformed_xml() {
        let payload = b"integrity check";
        let z_data = zlib_compress(payload, 6).unwrap();

        // Bad extracted checksum -> fatal error during read_data.
        let toc_bad_esum = format!(
            "<xar><toc><file id=\"1\">\
                <name>bad.txt</name><type>file</type><mode>0644</mode>\
                <data>\
                    <length>{}</length><offset>0</offset><size>{}</size>\
                    <encoding style=\"application/x-gzip\"/>\
                    <extracted-checksum style=\"sha1\">deadbeef00000000000000000000000000000000</extracted-checksum>\
                </data>\
            </file></toc></xar>",
            z_data.len(),
            payload.len()
        );
        let arc = build_xar(&toc_bad_esum, CksumAlg::None, &z_data);
        let mut reader = open_xar(&arc);
        let (_, status) = reader.next_header().unwrap().unwrap();
        assert_eq!(status, ArchiveStatus::Ok);
        assert!(read_all_data(&mut reader).unwrap_err().is_fatal());

        // Decompression bomb / declared size smaller than actual decompressed output.
        let toc_small_size = format!(
            "<xar><toc><file id=\"1\">\
                <name>bomb.txt</name><type>file</type><mode>0644</mode>\
                <data>\
                    <length>{}</length><offset>0</offset><size>4</size>\
                    <encoding style=\"application/x-gzip\"/>\
                </data>\
            </file></toc></xar>",
            z_data.len()
        );
        let arc_bomb = build_xar(&toc_small_size, CksumAlg::None, &z_data);
        let mut r_bomb = open_xar(&arc_bomb);
        let (_, status) = r_bomb.next_header().unwrap().unwrap();
        assert_eq!(status, ArchiveStatus::Ok);
        assert!(read_all_data(&mut r_bomb).unwrap_err().is_fatal());

        // Deeply nested XML rejected cleanly without stack overflow.
        let mut deep = String::from("<xar><toc>");
        for _ in 0..(MAX_XML_DEPTH + 10) {
            deep.push_str("<unknown>");
        }
        for _ in 0..(MAX_XML_DEPTH + 10) {
            deep.push_str("</unknown>");
        }
        deep.push_str("</toc></xar>");
        let arc_deep = build_xar(&deep, CksumAlg::None, &[]);
        let mut r_deep = open_xar(&arc_deep);
        assert!(r_deep.next_header().unwrap_err().is_fatal());

        // Truncated/unclosed XML rejected.
        let arc_unclosed = build_xar("<xar><toc><file id=\"1\"><name>a", CksumAlg::None, &[]);
        let mut r_unclosed = open_xar(&arc_unclosed);
        assert!(r_unclosed.next_header().unwrap_err().is_fatal());

        // Duplicate link attribute rejected.
        let arc_duplink = build_xar(
            "<xar><toc><file id=\"1\"><name>x</name><type link=\"original\">hardlink</type><type link=\"1\">hardlink</type></file></toc></xar>",
            CksumAlg::None,
            &[],
        );
        let mut r_duplink = open_xar(&arc_duplink);
        assert!(r_duplink.next_header().unwrap_err().is_fatal());

        // Bad archived-checksum -> fatal error during read_data.
        let toc_bad_asum = format!(
            "<xar><toc><file id=\"1\">\
                <name>bad_a.txt</name><type>file</type><mode>0644</mode>\
                <data>\
                    <length>{}</length><offset>0</offset><size>{}</size>\
                    <encoding style=\"application/x-gzip\"/>\
                    <archived-checksum style=\"sha1\">0000000000000000000000000000000000000000</archived-checksum>\
                </data>\
            </file></toc></xar>",
            z_data.len(),
            payload.len()
        );
        let arc_asum = build_xar(&toc_bad_asum, CksumAlg::None, &z_data);
        let mut r_asum = open_xar(&arc_asum);
        assert!(r_asum.next_header().unwrap().is_some());
        assert!(read_all_data(&mut r_asum).unwrap_err().is_fatal());

        // Invalid hex characters in checksum -> fatal error during read_data.
        let toc_bad_hex = format!(
            "<xar><toc><file id=\"1\">\
                <name>bad_hex.txt</name><type>file</type><mode>0644</mode>\
                <data>\
                    <length>{}</length><offset>0</offset><size>{}</size>\
                    <encoding style=\"application/x-gzip\"/>\
                    <extracted-checksum style=\"sha1\">zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz</extracted-checksum>\
                </data>\
            </file></toc></xar>",
            z_data.len(),
            payload.len()
        );
        let arc_hex = build_xar(&toc_bad_hex, CksumAlg::None, &z_data);
        let mut r_hex = open_xar(&arc_hex);
        assert!(r_hex.next_header().unwrap().is_some());
        assert!(read_all_data(&mut r_hex).unwrap_err().is_fatal());

        // Oversized TOC checksum size (> MAX_SUM_SIZE) rejected.
        let arc_big_cksum = build_xar(
            "<xar><toc><checksum style=\"sha1\"><offset>0</offset><size>128</size></checksum></toc></xar>",
            CksumAlg::Sha1,
            &[],
        );
        let mut r_big = open_xar(&arc_big_cksum);
        assert!(r_big.next_header().unwrap_err().is_fatal());

        // TOC uncompressed size mismatch (both smaller and larger than actual).
        let mut arc_toc_small = build_xar("<xar><toc/></xar>", CksumAlg::None, &[]);
        be64enc(&mut arc_toc_small[16..24], 5).unwrap();
        let mut r_tsmall = open_xar(&arc_toc_small);
        assert!(r_tsmall.next_header().unwrap_err().is_fatal());

        let mut arc_toc_large = build_xar("<xar><toc/></xar>", CksumAlg::None, &[]);
        be64enc(&mut arc_toc_large[16..24], 9999).unwrap();
        let mut r_tlarge = open_xar(&arc_toc_large);
        assert!(r_tlarge.next_header().unwrap_err().is_fatal());

        // Truncated heap payload rejected cleanly.
        let toc_trunc = format!(
            "<xar><toc><file id=\"1\">\
                <name>trunc.txt</name><type>file</type><mode>0644</mode>\
                <data><length>{}</length><offset>0</offset><size>{}</size>\
                <encoding style=\"application/octet-stream\"/></data>\
            </file></toc></xar>",
            payload.len(),
            payload.len()
        );
        let arc_trunc = build_xar(&toc_trunc, CksumAlg::None, &payload[..4]);
        let mut r_trunc = open_xar(&arc_trunc);
        assert!(r_trunc.next_header().unwrap().is_some());
        assert!(read_all_data(&mut r_trunc).unwrap_err().is_fatal());
    }

    #[test]
    fn backward_seek_and_missing_xattr_name_warning_and_time_parsing() {
        let data_a = b"shared or earlier heap region";
        let data_b = b"later heap region";
        let mut heap = Vec::new();
        heap.extend_from_slice(data_a);
        let off_b = heap.len() as u64;
        heap.extend_from_slice(data_b);

        // File 1 reads at off_b, File 2 reads earlier at 0 (requires backward seek).
        let toc = format!(
            "<xar><toc>\
                <file id=\"1\">\
                    <name>later.txt</name><type>file</type><mode>0644</mode>\
                    <data><offset>{off_b}</offset><length>{lb}</length><size>{lb}</size>\
                    <encoding style=\"application/octet-stream\"/></data>\
                </file>\
                <file id=\"2\">\
                    <name>earlier.txt</name><type>file</type><mode>0644</mode>\
                    <data><offset>0</offset><length>{la}</length><size>{la}</size>\
                    <encoding style=\"application/octet-stream\"/></data>\
                </file>\
            </toc></xar>",
            la = data_a.len(),
            lb = data_b.len(),
        );
        let archive = build_xar(&toc, CksumAlg::None, &heap);

        // Seekable stream succeeds on backward heap jump.
        let mut seek_reader = open_xar(&archive);
        let (e1, _) = seek_reader.next_header().unwrap().unwrap();
        assert_eq!(e1.pathname(), Some("later.txt"));
        assert_eq!(read_all_data(&mut seek_reader).unwrap(), data_b);
        let (e2, _) = seek_reader.next_header().unwrap().unwrap();
        assert_eq!(e2.pathname(), Some("earlier.txt"));
        assert_eq!(read_all_data(&mut seek_reader).unwrap(), data_a);
        assert!(seek_reader.next_header().unwrap().is_none());

        // Non-seekable stream cleanly returns an error on backward jump.
        let mut noseek_reader = open_xar_unseekable(&archive, 64);
        assert!(noseek_reader.next_header().unwrap().is_some());
        assert_eq!(read_all_data(&mut noseek_reader).unwrap(), data_b);
        assert!(noseek_reader.next_header().is_err());

        // Missing <name> inside <ea> yields ArchiveStatus::Warn.
        let toc_nameless_ea = format!(
            "<xar><toc><file id=\"1\">\
                <name>f.txt</name><type>file</type><mode>0644</mode>\
                <ea id=\"1\"><offset>0</offset><length>{la}</length><size>{la}</size>\
                <encoding style=\"application/octet-stream\"/></ea>\
            </file></toc></xar>",
            la = data_a.len()
        );
        let arc_nameless = build_xar(&toc_nameless_ea, CksumAlg::None, data_a);
        let mut r_nameless = open_xar(&arc_nameless);
        let (_, st) = r_nameless.next_header().unwrap().unwrap();
        assert_eq!(st, ArchiveStatus::Warn);

        // Time parser edge cases.
        assert_eq!(parse_xar_time("1970-01-01T00:00:00Z"), 0);
        assert_eq!(
            parse_xar_time("2024-02-29T23:59:60Z"),
            civil_to_unix_raw(2024, 2, 29, 23, 59, 60).unwrap()
        );
        assert_eq!(parse_xar_time("short"), 0);
        assert_eq!(parse_xar_time("1899-01-01T00:00:00Z"), 0);
        assert_eq!(parse_xar_time("2024-13-01T00:00:00Z"), 0);
        assert_eq!(parse_xar_time("2024-01-01T25:00:00Z"), 0);

        // Multi-byte UTF-8 20-byte timestamps must not panic on non-char slice boundaries.
        let expected_midnight = civil_to_unix_raw(2024, 1, 1, 0, 0, 0).unwrap();
        assert_eq!(parse_xar_time("2024-01-01T00:00:0é"), expected_midnight);
        assert_eq!(parse_xar_time("2024-01-01T00:00:€"), expected_midnight);
        assert_eq!(parse_xar_time("20é-01-01T00:00:00Z"), 0);

        // Also verify end-to-end XAR TOC parsing with multi-byte UTF-8 timestamps.
        let toc_utf8_time = "<xar><toc><file id=\"1\">\
            <name>utf8time.txt</name><type>file</type><mode>0644</mode>\
            <mtime>2024-01-01T00:00:0é</mtime>\
            <atime>2024-01-01T00:00:€</atime>\
            <ctime>2024-01-01T00:00:0é</ctime>\
        </file></toc></xar>";
        let arc_utf8_time = build_xar(toc_utf8_time, CksumAlg::None, &[]);
        let mut r_utf8 = open_xar(&arc_utf8_time);
        let (entry_utf8, st_utf8) = r_utf8.next_header().unwrap().unwrap();
        assert_eq!(st_utf8, ArchiveStatus::Ok);
        assert_eq!(entry_utf8.pathname(), Some("utf8time.txt"));
        assert_eq!(entry_utf8.mtime(), expected_midnight);
        assert_eq!(entry_utf8.atime(), expected_midnight);
        assert_eq!(entry_utf8.ctime(), expected_midnight);
    }

    #[test]
    fn empty_xattr_at_eof_rejected_as_truncated() {
        let toc = "<xar><toc><file id=\"1\">\
            <name>ea_eof.txt</name><type>file</type><mode>0644</mode>\
            <ea id=\"1\">\
                <name>user.empty</name>\
                <offset>0</offset><length>0</length><size>0</size>\
                <encoding style=\"application/octet-stream\"/>\
            </ea>\
        </file></toc></xar>";
        // Heap is empty, so moving to offset 0 and peeking 1 byte hits EOF (matching C).
        let arc_eof = build_xar(toc, CksumAlg::None, &[]);
        let mut r_eof = open_xar(&arc_eof);
        let err = r_eof.next_header().unwrap_err();
        assert!(err.is_fatal());

        // With at least 1 byte in the heap, empty xattr succeeds.
        let arc_ok = build_xar(toc, CksumAlg::None, &[0u8]);
        let mut r_ok = open_xar(&arc_ok);
        let (entry, st) = r_ok.next_header().unwrap().unwrap();
        assert_eq!(st, ArchiveStatus::Ok);
        assert_eq!(entry.xattrs().len(), 1);
        assert_eq!(entry.xattrs()[0].name.as_bytes(), b"user.empty");
        assert!(entry.xattrs()[0].value.is_empty());
    }

    #[test]
    fn xattr_single_shot_rd_contents_and_non_consuming_offset_parity() {
        // 1. Truncated zlib <ea> fails immediately with "Decompressed size error"
        //    (matching C `xar_read_header` + single-shot `rd_contents`).
        let ea_plain = b"extended attribute payload for truncation test";
        let ea_comp = zlib_compress(ea_plain, 6).unwrap();
        assert!(ea_comp.len() > 12);
        let toc = format!(
            "<xar><toc><file id=\"1\">\
                <name>ea_trunc.txt</name><type>file</type><mode>0644</mode>\
                <ea id=\"1\">\
                    <name>user.trunc</name>\
                    <offset>0</offset><length>{len}</length><size>{sz}</size>\
                    <encoding style=\"application/x-gzip\"/>\
                </ea>\
            </file></toc></xar>",
            len = ea_comp.len(),
            sz = ea_plain.len()
        );
        let full = build_xar(&toc, CksumAlg::None, &ea_comp);
        let truncated = &full[..full.len() - 9];
        let mut r_trunc = open_xar(truncated);
        let err = r_trunc.next_header().unwrap_err();
        assert!(err.is_fatal());
        assert!(
            err.to_string().contains("Decompressed size error"),
            "unexpected error: {err}"
        );

        // 2. Two <ea> entries sharing offset 0 succeed even on a non-seekable stream
        //    because reading an <ea> peeks without consuming `used` (matching C).
        let toc_shared = format!(
            "<xar><toc><file id=\"1\">\
                <name>ea_shared.txt</name><type>file</type><mode>0644</mode>\
                <ea id=\"1\">\
                    <name>user.a</name>\
                    <offset>0</offset><length>{len}</length><size>{sz}</size>\
                    <encoding style=\"application/x-gzip\"/>\
                </ea>\
                <ea id=\"2\">\
                    <name>user.b</name>\
                    <offset>0</offset><length>{len}</length><size>{sz}</size>\
                    <encoding style=\"application/x-gzip\"/>\
                </ea>\
            </file></toc></xar>",
            len = ea_comp.len(),
            sz = ea_plain.len()
        );
        let shared = build_xar(&toc_shared, CksumAlg::None, &ea_comp);
        let mut r_shared = open_xar_unseekable(&shared, 4096);
        let (entry, st) = r_shared.next_header().unwrap().unwrap();
        assert_eq!(st, ArchiveStatus::Ok);
        assert_eq!(entry.xattrs().len(), 2);
        assert_eq!(entry.xattrs()[0].value, ea_plain);
        assert_eq!(entry.xattrs()[1].value, ea_plain);
    }
}
