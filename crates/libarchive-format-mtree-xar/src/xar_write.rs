//! XAR v1 archive writer matching `libarchive/archive_write_set_format_xar.c`.
//!
//! Emits XAR v1 archives using pure-Rust `quick-xml` TOC generation, a
//! temporary-file-backed heap with pure-Rust `none` / `gzip` (zlib) / `bzip2` /
//! `lzma` / `xz` compression, and pure-Rust `none` / `sha1` / `md5` / `sha256`
//! / `sha512` TOC and entry digests in 100% safe Rust (`#![forbid(unsafe_code)]`).

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::fs::{File, OpenOptions};
use std::io::{self, Read as _, Seek as _, SeekFrom, Write as _};
#[cfg(not(unix))]
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use libarchive_core::codes::FormatCode;
use libarchive_core::endian::{be16enc, be32enc, be64enc};
use libarchive_core::error::{
    ArchiveError, ArchiveResult, ArchiveStatus, ARCHIVE_ERRNO_FILE_FORMAT, ARCHIVE_ERRNO_MISC,
};
use libarchive_core::options::OptionOutcome;
use libarchive_core::string::StringConv;
use libarchive_core::time::unix_to_civil;
use libarchive_crypto::digest::{
    DigestAlgorithm, DigestOutput, StreamingDigest, MD5_DIGEST_LEN, SHA1_DIGEST_LEN,
    SHA256_DIGEST_LEN, SHA512_DIGEST_LEN,
};
use libarchive_crypto::random::random_u64;
use libarchive_engine::write::{WriteContext, WriteFormat, WriteFormatFactory};
use libarchive_entry::entry::{
    ArchiveEntry, AE_IFBLK, AE_IFCHR, AE_IFDIR, AE_IFIFO, AE_IFLNK, AE_IFREG, AE_IFSOCK,
};
use libarchive_filters::bzip2::Bzip2WriteFilter;
use libarchive_filters::gzip::ZlibEncoder;
use libarchive_filters::traits::{WriteFilter, WriteSink};
use libarchive_filters::xz::{LzmaWriteFilter, XzCheckType, XzWriteFilter};
use quick_xml::events::{BytesDecl, BytesEnd, BytesStart, BytesText, Event};
use quick_xml::Writer as XmlWriter;

// ---------------------------------------------------------------------------
// Format constants
// ---------------------------------------------------------------------------

/// XAR header magic (`"xar!"`, `0x78617221`).
const HEADER_MAGIC: u32 = 0x7861_7221;
/// XAR v1 fixed header length in bytes.
const HEADER_SIZE: u16 = 28;
/// XAR header version.
const HEADER_VERSION: u16 = 1;

/// Streaming buffer size for compression chunks and temporary heap copy-out.
const STREAM_BUF_SIZE: usize = 64 * 1024;
/// Maximum bytes scanned for `#!` script interpreter detection (matching `PATH_MAX`).
const MAX_SCRIPT_PATH: usize = 4096;
/// Zero padding chunk size used when finishing under-written regular files.
const ZERO_PAD_BUF_SIZE: usize = 16 * 1024;

/// Monotonic sequence counter for unique temporary file names.
static TEMP_FILE_COUNTER: AtomicU64 = AtomicU64::new(0);

// ---------------------------------------------------------------------------
// Checksum & compression configuration enums
// ---------------------------------------------------------------------------

/// XAR checksum algorithm matching `enum sumalg` in `archive_write_set_format_xar.c`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SumAlg {
    None = 0,
    Sha1 = 1,
    Md5 = 2,
    Sha256 = 3,
    Sha512 = 4,
}

impl SumAlg {
    const fn header_code(self) -> u32 {
        self as u32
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

    const fn xml_name(self) -> Option<&'static str> {
        match self {
            Self::None => None,
            Self::Sha1 => Some("sha1"),
            Self::Md5 => Some("md5"),
            Self::Sha256 => Some("sha256"),
            Self::Sha512 => Some("sha512"),
        }
    }

    const fn to_digest_algorithm(self) -> Option<DigestAlgorithm> {
        match self {
            Self::None => None,
            Self::Sha1 => Some(DigestAlgorithm::Sha1),
            Self::Md5 => Some(DigestAlgorithm::Md5),
            Self::Sha256 => Some(DigestAlgorithm::Sha256),
            Self::Sha512 => Some(DigestAlgorithm::Sha512),
        }
    }

    fn parse_option(value: Option<&str>) -> ArchiveResult<Self> {
        match value {
            None | Some("none") => Ok(Self::None),
            Some("sha1") => Ok(Self::Sha1),
            Some("md5") => Ok(Self::Md5),
            Some("sha256") => Ok(Self::Sha256),
            Some("sha512") => Ok(Self::Sha512),
            Some(other) => Err(ArchiveError::failed(
                ARCHIVE_ERRNO_MISC,
                format!("Unknown checksum name: `{other}'"),
            )),
        }
    }
}

/// XAR heap compression algorithm matching `enum enctype` in `archive_write_set_format_xar.c`.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
enum EncType {
    #[default]
    None,
    Gzip,
    Bzip2,
    Lzma,
    Xz,
}

impl EncType {
    const fn xml_style(self) -> &'static str {
        match self {
            Self::None => "application/octet-stream",
            Self::Gzip => "application/x-gzip",
            Self::Bzip2 => "application/x-bzip2",
            Self::Lzma => "application/x-lzma",
            Self::Xz => "application/x-xz",
        }
    }

    fn parse_option(value: Option<&str>) -> ArchiveResult<Self> {
        match value {
            None | Some("none") => Ok(Self::None),
            Some("gzip") => Ok(Self::Gzip),
            Some("bzip2") => Ok(Self::Bzip2),
            Some("lzma") => Ok(Self::Lzma),
            Some("xz") => Ok(Self::Xz),
            Some(other) => Err(ArchiveError::failed(
                ARCHIVE_ERRNO_MISC,
                format!("Unknown compression name: `{other}'"),
            )),
        }
    }
}

// ---------------------------------------------------------------------------
// Checksum streaming state & finalized value
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ChecksumValue {
    alg: SumAlg,
    digest: Option<DigestOutput>,
}

impl Default for ChecksumValue {
    fn default() -> Self {
        Self {
            alg: SumAlg::None,
            digest: None,
        }
    }
}

#[derive(Debug)]
struct ChecksumWork {
    alg: SumAlg,
    hasher: Option<StreamingDigest>,
}

impl ChecksumWork {
    fn new(alg: SumAlg) -> Self {
        Self {
            alg,
            hasher: alg.to_digest_algorithm().map(StreamingDigest::new),
        }
    }

    fn update(&mut self, data: &[u8]) {
        if let Some(ref mut h) = self.hasher {
            h.update(data);
        }
    }

    fn finalize(self) -> ChecksumValue {
        ChecksumValue {
            alg: self.alg,
            digest: self.hasher.map(StreamingDigest::finalize),
        }
    }
}

// ---------------------------------------------------------------------------
// Temp-backed heap file (100% safe Rust, auto-unlinked on Unix)
// ---------------------------------------------------------------------------

#[derive(Debug)]
struct TempHeapFile {
    file: File,
    #[cfg(not(unix))]
    path: Option<PathBuf>,
    offset: u64,
}

impl TempHeapFile {
    fn create(initial_offset: u64) -> ArchiveResult<Self> {
        let dir = std::env::temp_dir();
        let pid = std::process::id();
        let mut last_err = None;

        for _ in 0..64 {
            let seq = TEMP_FILE_COUNTER.fetch_add(1, Ordering::Relaxed);
            let rnd = random_u64().unwrap_or(seq.wrapping_mul(0x9E37_79B9_7F4A_7C15));
            let path = dir.join(format!("libarchive-xar-{pid}-{seq}-{rnd:016x}.tmp"));

            let mut opts = OpenOptions::new();
            opts.read(true).write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt as _;
                opts.mode(0o600);
            }

            match opts.open(&path) {
                Ok(mut file) => {
                    #[cfg(unix)]
                    let _ = std::fs::remove_file(&path);

                    if initial_offset > 0 {
                        if let Err(err) = file.seek(SeekFrom::Start(initial_offset)) {
                            #[cfg(not(unix))]
                            let _ = std::fs::remove_file(&path);
                            return Err(ArchiveError::fatal(
                                err.raw_os_error().unwrap_or(ARCHIVE_ERRNO_MISC),
                                format!("lseek failed: {err}"),
                            ));
                        }
                    }

                    return Ok(Self {
                        file,
                        #[cfg(not(unix))]
                        path: Some(path),
                        offset: initial_offset,
                    });
                }
                Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {
                    last_err = Some(err);
                    continue;
                }
                Err(err) => {
                    return Err(ArchiveError::fatal(
                        err.raw_os_error().unwrap_or(ARCHIVE_ERRNO_MISC),
                        format!("Couldn't create temporary file: {err}"),
                    ));
                }
            }
        }

        let err_msg = last_err
            .map(|e| format!("Couldn't create temporary file: {e}"))
            .unwrap_or_else(|| "Couldn't create temporary file".to_owned());
        Err(ArchiveError::fatal(ARCHIVE_ERRNO_MISC, err_msg))
    }

    fn write_bytes(&mut self, data: &[u8]) -> ArchiveResult<()> {
        if data.is_empty() {
            return Ok(());
        }
        self.file.write_all(data).map_err(|err| {
            ArchiveError::fatal(
                err.raw_os_error().unwrap_or(ARCHIVE_ERRNO_MISC),
                format!("write function failed: {err}"),
            )
        })?;
        self.offset = self.offset.checked_add(data.len() as u64).ok_or_else(|| {
            ArchiveError::fatal(ARCHIVE_ERRNO_MISC, "XAR temporary heap offset overflow")
        })?;
        Ok(())
    }

    fn copy_range_to(
        &mut self,
        start: u64,
        mut remaining: u64,
        ctx: &mut WriteContext<'_>,
    ) -> ArchiveResult<()> {
        if remaining == 0 {
            return Ok(());
        }
        self.file.seek(SeekFrom::Start(start)).map_err(|err| {
            ArchiveError::fatal(
                err.raw_os_error().unwrap_or(ARCHIVE_ERRNO_MISC),
                format!("lseek failed: {err}"),
            )
        })?;

        let mut buf = vec![0u8; STREAM_BUF_SIZE];
        while remaining > 0 {
            let to_read = (remaining as usize).min(buf.len());
            let n = loop {
                match self.file.read(&mut buf[..to_read]) {
                    Ok(n) => break n,
                    Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                    Err(err) => {
                        return Err(ArchiveError::fatal(
                            err.raw_os_error().unwrap_or(ARCHIVE_ERRNO_MISC),
                            format!("Can't read temporary file: {err}"),
                        ));
                    }
                }
            };
            if n == 0 {
                return Err(ArchiveError::fatal(
                    ARCHIVE_ERRNO_FILE_FORMAT,
                    "Truncated xar archive",
                ));
            }
            ctx.write_output(&buf[..n])?;
            remaining -= n as u64;
        }
        Ok(())
    }
}

#[cfg(not(unix))]
impl Drop for TempHeapFile {
    fn drop(&mut self) {
        if let Some(path) = self.path.take() {
            let _ = std::fs::remove_file(path);
        }
    }
}

// ---------------------------------------------------------------------------
// Heap compression sink & unified streaming encoder
// ---------------------------------------------------------------------------

struct HeapSink<'a> {
    temp: &'a mut TempHeapFile,
    a_sum: &'a mut ChecksumWork,
    archived_len: &'a mut u64,
}

impl WriteSink for HeapSink<'_> {
    fn write_all(&mut self, data: &[u8]) -> ArchiveResult<()> {
        if data.is_empty() {
            return Ok(());
        }
        self.a_sum.update(data);
        self.temp.write_bytes(data)?;
        *self.archived_len = self
            .archived_len
            .checked_add(data.len() as u64)
            .ok_or_else(|| {
                ArchiveError::fatal(ARCHIVE_ERRNO_MISC, "XAR archived length overflow")
            })?;
        Ok(())
    }

    fn flush(&mut self) -> ArchiveResult<()> {
        Ok(())
    }
}

enum HeapEncoder {
    None,
    /// XAR `application/x-gzip` uses zlib-wrapped DEFLATE (RFC 1950).
    Zlib(ZlibEncoder<Vec<u8>>),
    Bzip2(Bzip2WriteFilter),
    Lzma(Box<LzmaWriteFilter>),
    Xz(Box<XzWriteFilter>),
}

impl HeapEncoder {
    fn open(enc: EncType, level: u32, sink: &mut HeapSink<'_>) -> ArchiveResult<Self> {
        match enc {
            EncType::None => Ok(Self::None),
            EncType::Gzip => Ok(Self::Zlib(ZlibEncoder::new(Vec::new(), level.min(9)))),
            EncType::Bzip2 => {
                let mut filter = Bzip2WriteFilter::new().with_compression_level(level.min(9) as u8);
                filter.open(sink)?;
                Ok(Self::Bzip2(filter))
            }
            EncType::Lzma => {
                let mut filter =
                    Box::new(LzmaWriteFilter::new().with_compression_level(level.min(9)));
                filter.open(sink)?;
                Ok(Self::Lzma(filter))
            }
            EncType::Xz => {
                let mut filter = Box::new(
                    XzWriteFilter::new()
                        .with_compression_level(level.min(9))
                        .with_check_type(XzCheckType::Crc64),
                );
                filter.open(sink)?;
                Ok(Self::Xz(filter))
            }
        }
    }

    fn write(&mut self, data: &[u8], sink: &mut HeapSink<'_>) -> ArchiveResult<()> {
        if data.is_empty() {
            return Ok(());
        }
        match self {
            Self::None => sink.write_all(data),
            Self::Zlib(encoder) => {
                for chunk in data.chunks(STREAM_BUF_SIZE) {
                    encoder.write_all(chunk).map_err(|err| {
                        ArchiveError::fatal(
                            ARCHIVE_ERRNO_MISC,
                            format!("GZip compression failed: {err}"),
                        )
                    })?;
                    let buf = encoder.get_mut();
                    if !buf.is_empty() {
                        sink.write_all(buf)?;
                        buf.clear();
                    }
                }
                Ok(())
            }
            Self::Bzip2(filter) => filter.write(data, sink),
            Self::Lzma(filter) => filter.write(data, sink),
            Self::Xz(filter) => filter.write(data, sink),
        }
    }

    fn finish(self, sink: &mut HeapSink<'_>) -> ArchiveResult<()> {
        match self {
            Self::None => Ok(()),
            Self::Zlib(encoder) => {
                let rem = encoder.finish()?;
                if !rem.is_empty() {
                    sink.write_all(&rem)?;
                }
                Ok(())
            }
            Self::Bzip2(mut filter) => filter.finish(sink),
            Self::Lzma(mut filter) => filter.finish(sink),
            Self::Xz(mut filter) => filter.finish(sink),
        }
    }
}

// ---------------------------------------------------------------------------
// File tree & heap metadata structures
// ---------------------------------------------------------------------------

#[derive(Debug, Default, Clone)]
struct HeapData {
    temp_offset: u64,
    /// Archived (compressed) byte length in the heap.
    length: u64,
    /// Extracted (uncompressed) byte length.
    size: u64,
    compression: EncType,
    a_sum: ChecksumValue,
    e_sum: ChecksumValue,
}

#[derive(Debug, Clone)]
struct XattrHeapRecord {
    id: usize,
    name: String,
    heap: HeapData,
}

#[derive(Debug, Clone)]
struct FileNode {
    id: usize,
    entry: ArchiveEntry,
    /// Child node indices in insertion order.
    children: Vec<usize>,
    /// Fast basename -> child node index map.
    child_map: BTreeMap<Vec<u8>, usize>,
    parentdir: Vec<u8>,
    basename: Vec<u8>,
    symlink: Option<String>,
    xattrs: Vec<XattrHeapRecord>,
    data: HeapData,
    script: Option<String>,
    /// For hardlinked files: `Some(self_idx)` for `"original"`, `Some(target_idx)` for links.
    hardlink_target: Option<usize>,
    is_virtual: bool,
    is_dir: bool,
}

impl FileNode {
    fn new_root() -> Self {
        let mut entry = ArchiveEntry::new();
        entry.set_pathname("");
        entry.set_mode(0o555 | AE_IFDIR);
        Self {
            id: 0,
            entry,
            children: Vec::new(),
            child_map: BTreeMap::new(),
            parentdir: Vec::new(),
            basename: Vec::new(),
            symlink: None,
            xattrs: Vec::new(),
            data: HeapData::default(),
            script: None,
            hardlink_target: None,
            is_virtual: true,
            is_dir: true,
        }
    }

    fn new_virtual_dir(id: usize, parentdir: Vec<u8>, basename: Vec<u8>) -> Self {
        let mut full_path = Vec::with_capacity(parentdir.len() + basename.len() + 1);
        if !parentdir.is_empty() {
            full_path.extend_from_slice(&parentdir);
            full_path.push(b'/');
        }
        full_path.extend_from_slice(&basename);

        let mut entry = ArchiveEntry::new();
        entry.set_pathname_bytes(&full_path);
        entry.set_mode(0o555 | AE_IFDIR);
        Self {
            id,
            entry,
            children: Vec::new(),
            child_map: BTreeMap::new(),
            parentdir,
            basename,
            symlink: None,
            xattrs: Vec::new(),
            data: HeapData::default(),
            script: None,
            hardlink_target: None,
            is_virtual: true,
            is_dir: true,
        }
    }
}

/// Active streaming write state for the current regular file entry.
struct ActiveFileStream {
    file_idx: usize,
    bytes_remaining: u64,
    original_size: u64,
    compression: EncType,
    a_sum: ChecksumWork,
    e_sum: ChecksumWork,
    encoder: Option<HeapEncoder>,
}

// ---------------------------------------------------------------------------
// Path normalization & encoding helpers
// ---------------------------------------------------------------------------

/// Normalize a pathname identically to `file_gen_utility_names` in
/// `archive_write_set_format_xar.c`, returning `(parentdir, basename)`.
fn normalize_xar_path(raw: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let mut path = raw.to_vec();

    // 1. Strip leading '/', './', '../', '.', '..'
    let mut start = 0usize;
    while start < path.len() {
        let rem = &path[start..];
        if rem[0] == b'/' {
            start += 1;
        } else if rem[0] != b'.' {
            break;
        } else if rem.len() >= 3 && rem[1] == b'.' && rem[2] == b'/' {
            start += 3;
        } else if (rem.len() >= 2 && rem[1] == b'/') || (rem.len() == 2 && rem[1] == b'.') {
            start += 2;
        } else if rem.len() == 1 {
            start += 1;
        } else {
            break;
        }
    }
    if start > 0 {
        path.drain(..start);
    }

    // 2. Strip trailing '/', '/.', '/..'
    while !path.is_empty() {
        let old_len = path.len();
        if path.ends_with(b"/") {
            path.pop();
        }
        if path.len() > 1 && path.ends_with(b"/.") {
            path.truncate(path.len() - 2);
        }
        if path.len() > 2 && path.ends_with(b"/..") {
            path.truncate(path.len() - 3);
        }
        if path.len() == old_len {
            break;
        }
    }

    // 3. Collapse internal '//', '/./', '/dir/../', and leading '../'
    let mut i = 0usize;
    while i < path.len() {
        if path[i] == b'/' {
            if i + 1 < path.len() && path[i + 1] == b'/' {
                // '//' -> '/'
                path.remove(i);
            } else if i + 2 < path.len() && path[i + 1] == b'.' && path[i + 2] == b'/' {
                // '/./' -> '/'
                path.drain(i..i + 2);
            } else if i + 3 < path.len()
                && path[i + 1] == b'.'
                && path[i + 2] == b'.'
                && path[i + 3] == b'/'
            {
                // 'dir/dir1/../dir2' -> 'dir/dir2'
                let mut off = i + 4;
                while off < path.len() && path[off] == b'/' {
                    off += 1;
                }
                let prev_slash = path[..i].iter().rposition(|&b| b == b'/');
                if let Some(rp) = prev_slash {
                    if rp > 0 {
                        path.drain(rp + 1..off);
                        i = rp;
                    } else {
                        path.drain(..off);
                        i = 0;
                    }
                } else {
                    path.drain(..off);
                    i = 0;
                }
            } else {
                i += 1;
            }
        } else if i == 0 && path.len() >= 3 && path[0] == b'.' && path[1] == b'.' && path[2] == b'/'
        {
            let mut off = 3;
            while off < path.len() && path[off] == b'/' {
                off += 1;
            }
            path.drain(..off);
            i = 0;
        } else {
            i += 1;
        }
    }

    // 4. Split at last '/'
    if let Some(pos) = path.iter().rposition(|&b| b == b'/') {
        let basename = path[pos + 1..].to_vec();
        path.truncate(pos);
        (path, basename)
    } else {
        (Vec::new(), path)
    }
}

/// Returns `true` iff `bytes` is valid UTF-8 whose codepoints all fit in Latin-1 (`<= U+00FF`).
///
/// Strings beyond Latin-1 (or containing invalid UTF-8 bytes) are stored
/// base64-encoded (`<name enctype="base64">`) in the XAR TOC, matching
/// `is_u8_zstring_latin1()` in `archive_write_set_format_xar.c`.
fn is_utf8_latin1(bytes: &[u8]) -> bool {
    match std::str::from_utf8(bytes) {
        Ok(s) => s.chars().all(|ch| (ch as u32) <= 0xFF),
        Err(_) => false,
    }
}

/// Standard RFC 4648 base64 encoding without line breaks.
fn encode_base64(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    let (chunks, rem) = input.as_chunks::<3>();
    for chunk in chunks {
        let n = ((chunk[0] as usize) << 16) | ((chunk[1] as usize) << 8) | (chunk[2] as usize);
        out.push(TABLE[(n >> 18) & 0x3F] as char);
        out.push(TABLE[(n >> 12) & 0x3F] as char);
        out.push(TABLE[(n >> 6) & 0x3F] as char);
        out.push(TABLE[n & 0x3F] as char);
    }
    match rem.len() {
        1 => {
            let n = (rem[0] as usize) << 16;
            out.push(TABLE[(n >> 18) & 0x3F] as char);
            out.push(TABLE[(n >> 12) & 0x3F] as char);
            out.push('=');
            out.push('=');
        }
        2 => {
            let n = ((rem[0] as usize) << 16) | ((rem[1] as usize) << 8);
            out.push(TABLE[(n >> 18) & 0x3F] as char);
            out.push(TABLE[(n >> 12) & 0x3F] as char);
            out.push(TABLE[(n >> 6) & 0x3F] as char);
            out.push('=');
        }
        _ => {}
    }
    out
}

/// Detect `#!` script interpreter path from the initial bytes of a regular file.
fn detect_script_interpreter(bytes: &[u8]) -> Option<String> {
    if bytes.len() <= 2 || bytes[0] != b'#' || bytes[1] != b'!' {
        return None;
    }
    let mut off = 2usize;
    if bytes[off] == b' ' {
        off += 1;
    }
    let end = bytes.len().min(off.saturating_add(MAX_SCRIPT_PATH));
    let mut i = off;
    while i < end {
        let b = bytes[i];
        if matches!(b, 0 | b'\n' | b'\r' | b' ' | b'\t') {
            break;
        }
        i += 1;
    }
    if i > off {
        Some(String::from_utf8_lossy(&bytes[off..i]).into_owned())
    } else {
        None
    }
}

/// Format a Unix timestamp in UTC as `YYYY-MM-DDTHH:MM:SS` (or with trailing `Z`).
fn format_utc_time(secs: i64, with_z: bool) -> Option<String> {
    let dt = unix_to_civil(secs)?;
    if with_z {
        Some(format!(
            "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
            dt.year, dt.month, dt.day, dt.hour, dt.minute, dt.second
        ))
    } else {
        Some(format!(
            "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}",
            dt.year, dt.month, dt.day, dt.hour, dt.minute, dt.second
        ))
    }
}

/// BSD flag name mapping matching `flagbsd[]` in `archive_write_set_format_xar.c`.
const FLAG_BSD: &[(&str, &str)] = &[
    ("sappnd", "SystemAppend"),
    ("sappend", "SystemAppend"),
    ("arch", "SystemArchived"),
    ("archived", "SystemArchived"),
    ("schg", "SystemImmutable"),
    ("schange", "SystemImmutable"),
    ("simmutable", "SystemImmutable"),
    ("nosunlnk", "SystemNoUnlink"),
    ("nosunlink", "SystemNoUnlink"),
    ("snapshot", "SystemSnapshot"),
    ("uappnd", "UserAppend"),
    ("uappend", "UserAppend"),
    ("uchg", "UserImmutable"),
    ("uchange", "UserImmutable"),
    ("uimmutable", "UserImmutable"),
    ("nodump", "UserNoDump"),
    ("opaque", "UserOpaque"),
    ("noopaque", "UserOpaque"),
    ("nouunlnk", "UserNoUnlink"),
    ("nouunlink", "UserNoUnlink"),
];

/// Linux ext2 flag name mapping matching `flagext2[]` in `archive_write_set_format_xar.c`.
const FLAG_EXT2: &[(&str, &str)] = &[
    ("sappnd", "AppendOnly"),
    ("sappend", "AppendOnly"),
    ("schg", "Immutable"),
    ("schange", "Immutable"),
    ("simmutable", "Immutable"),
    ("nodump", "NoDump"),
    ("nouunlnk", "Undelete"),
    ("nouunlink", "Undelete"),
    ("btree", "BTree"),
    ("comperr", "CompError"),
    ("compress", "Compress"),
    ("noatime", "NoAtime"),
    ("compdirty", "CompDirty"),
    ("comprblk", "CompBlock"),
    ("dirsync", "DirSync"),
    ("hashidx", "HashIndexed"),
    ("imagic", "iMagic"),
    ("journal", "Journaled"),
    ("securedeletion", "SecureDeletion"),
    ("sync", "Synchronous"),
    ("notail", "NoTail"),
    ("topdir", "TopDir"),
    ("reserved", "Reserved"),
];

// ---------------------------------------------------------------------------
// XML emission helpers (pure-Rust quick-xml)
// ---------------------------------------------------------------------------

fn map_xml_err(op: &str, err: impl std::fmt::Display) -> ArchiveError {
    ArchiveError::fatal(ARCHIVE_ERRNO_MISC, format!("{op} failed: {err}"))
}

fn xml_write_text_elem(
    writer: &mut XmlWriter<Vec<u8>>,
    tag: &str,
    value: &str,
) -> ArchiveResult<()> {
    writer
        .create_element(tag)
        .write_text_content(BytesText::new(value))
        .map_err(|e| map_xml_err("xml_write_text_elem", e))?;
    Ok(())
}

fn xml_write_text_elem_attr(
    writer: &mut XmlWriter<Vec<u8>>,
    tag: &str,
    value: &str,
    attr_key: &str,
    attr_val: &str,
) -> ArchiveResult<()> {
    writer
        .create_element(tag)
        .with_attribute((attr_key, attr_val))
        .write_text_content(BytesText::new(value))
        .map_err(|e| map_xml_err("xml_write_text_elem_attr", e))?;
    Ok(())
}

fn xml_write_empty_elem(writer: &mut XmlWriter<Vec<u8>>, tag: &str) -> ArchiveResult<()> {
    writer
        .create_element(tag)
        .write_empty()
        .map_err(|e| map_xml_err("xml_write_empty_elem", e))?;
    Ok(())
}

fn xml_write_empty_elem_attr(
    writer: &mut XmlWriter<Vec<u8>>,
    tag: &str,
    attr_key: &str,
    attr_val: &str,
) -> ArchiveResult<()> {
    writer
        .create_element(tag)
        .with_attribute((attr_key, attr_val))
        .write_empty()
        .map_err(|e| map_xml_err("xml_write_empty_elem_attr", e))?;
    Ok(())
}

fn xml_write_sum(
    writer: &mut XmlWriter<Vec<u8>>,
    tag: &str,
    sum: &ChecksumValue,
) -> ArchiveResult<()> {
    if let (Some(alg_name), Some(digest)) = (sum.alg.xml_name(), sum.digest.as_ref()) {
        let hex = digest.to_hex();
        xml_write_text_elem_attr(writer, tag, &hex, "style", alg_name)?;
    }
    Ok(())
}

fn xml_write_heap(writer: &mut XmlWriter<Vec<u8>>, heap: &HeapData) -> ArchiveResult<()> {
    xml_write_text_elem(writer, "length", &heap.length.to_string())?;
    xml_write_text_elem(writer, "offset", &heap.temp_offset.to_string())?;
    xml_write_text_elem(writer, "size", &heap.size.to_string())?;
    xml_write_empty_elem_attr(writer, "encoding", "style", heap.compression.xml_style())?;
    xml_write_sum(writer, "archived-checksum", &heap.a_sum)?;
    xml_write_sum(writer, "extracted-checksum", &heap.e_sum)?;
    Ok(())
}

fn xml_write_fflags(
    writer: &mut XmlWriter<Vec<u8>>,
    element: &str,
    fflags_text: &str,
    table: &[(&str, &str)],
) -> ArchiveResult<()> {
    let mut matched: Vec<&str> = Vec::new();
    for token in fflags_text.split(',') {
        let token = token.trim();
        if token.is_empty() {
            continue;
        }
        if let Some(&(_, xar_name)) = table.iter().find(|&&(name, _)| name == token) {
            matched.push(xar_name);
        }
    }
    if matched.is_empty() {
        return Ok(());
    }
    writer
        .write_event(Event::Start(BytesStart::new(element)))
        .map_err(|e| map_xml_err("xml_writer_start_element", e))?;
    for xar_name in matched {
        xml_write_empty_elem(writer, xar_name)?;
    }
    writer
        .write_event(Event::End(BytesEnd::new(element)))
        .map_err(|e| map_xml_err("xml_writer_end_element", e))?;
    Ok(())
}

// ---------------------------------------------------------------------------
// XarWriteFormat implementation
// ---------------------------------------------------------------------------

/// XAR v1 [`WriteFormat`] implementation matching `archive_write_set_format_xar.c`.
///
/// Supported format options:
/// - `checksum`: `none`, `sha1` (default), `md5`, `sha256`, `sha512`
/// - `toc-checksum`: `none`, `sha1` (default), `md5`, `sha256`, `sha512`
/// - `compression`: `none`, `gzip` (default; zlib), `bzip2`, `lzma`, `xz`
/// - `compression-level`: `0`..=`9` (default `6`)
/// - `threads`: non-negative integer (`0` maps to `1`, default `1`)
pub struct XarWriteFormat {
    temp: Option<TempHeapFile>,
    files: Vec<FileNode>,
    cur_dirent: usize,
    cur_dirstr: Vec<u8>,
    active_file: Option<ActiveFileStream>,

    /// Maps raw target pathname bytes -> list of file indices (first is original).
    hardlink_groups: BTreeMap<Vec<u8>, Vec<usize>>,
    /// Maps normalized path bytes -> raw target pathname key in `hardlink_groups`.
    hardlink_norm_keys: BTreeMap<Vec<u8>, Vec<u8>>,

    opt_toc_sumalg: SumAlg,
    opt_sumalg: SumAlg,
    opt_compression: EncType,
    opt_compression_level: u32,
    opt_threads: u32,

    sconv: Option<StringConv>,
    /// Optional fixed creation timestamp (for deterministic unit tests).
    fixed_creation_time: Option<i64>,
}

impl std::fmt::Debug for XarWriteFormat {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("XarWriteFormat")
            .field("file_count", &self.files.len().saturating_sub(1))
            .field("opt_toc_sumalg", &self.opt_toc_sumalg)
            .field("opt_sumalg", &self.opt_sumalg)
            .field("opt_compression", &self.opt_compression)
            .field("opt_compression_level", &self.opt_compression_level)
            .field("opt_threads", &self.opt_threads)
            .finish()
    }
}

impl Default for XarWriteFormat {
    fn default() -> Self {
        Self::new()
    }
}

impl XarWriteFormat {
    /// Construct a fresh [`XarWriteFormat`] with default options
    /// (`compression=gzip`, `compression-level=6`, `checksum=sha1`,
    /// `toc-checksum=sha1`, `threads=1`).
    #[must_use]
    pub fn new() -> Self {
        Self {
            temp: None,
            files: vec![FileNode::new_root()],
            cur_dirent: 0,
            cur_dirstr: Vec::new(),
            active_file: None,
            hardlink_groups: BTreeMap::new(),
            hardlink_norm_keys: BTreeMap::new(),
            opt_toc_sumalg: SumAlg::Sha1,
            opt_sumalg: SumAlg::Sha1,
            opt_compression: EncType::Gzip,
            opt_compression_level: 6,
            opt_threads: 1,
            sconv: None,
            fixed_creation_time: None,
        }
    }

    #[cfg(test)]
    fn with_fixed_creation_time(mut self, unix_secs: i64) -> Self {
        self.fixed_creation_time = Some(unix_secs);
        self
    }

    fn ensure_sconv(&mut self) -> ArchiveResult<&StringConv> {
        if self.sconv.is_none() {
            self.sconv = Some(StringConv::to_charset("UTF-8", true)?);
        }
        // Invariant: initialized immediately above.
        Ok(self.sconv.as_ref().expect("sconv initialized"))
    }

    fn ensure_temp(&mut self) -> ArchiveResult<&mut TempHeapFile> {
        if self.temp.is_none() {
            let initial_offset = self.opt_toc_sumalg.digest_len() as u64;
            self.temp = Some(TempHeapFile::create(initial_offset)?);
        }
        // Invariant: initialized immediately above.
        Ok(self.temp.as_mut().expect("temp heap initialized"))
    }

    /// Insert `entry` into the directory tree, creating virtual parent
    /// directories as needed and handling duplicate paths.
    fn insert_into_tree(
        &mut self,
        ctx: &mut WriteContext<'_>,
        entry: ArchiveEntry,
        parentdir: Vec<u8>,
        basename: Vec<u8>,
        symlink: Option<String>,
    ) -> ArchiveResult<usize> {
        let is_dir = entry.filetype() == AE_IFDIR;
        let dent = if parentdir == self.cur_dirstr {
            self.cur_dirent
        } else {
            let mut cur = 0usize;
            let mut built_parent = Vec::new();

            for comp in parentdir.split(|&b| b == b'/') {
                if comp.is_empty() {
                    continue;
                }
                if let Some(&child_idx) = self.files[cur].child_map.get(comp) {
                    if !self.files[child_idx].is_dir {
                        let existing_path = self.files[child_idx]
                            .entry
                            .pathname_lossy()
                            .unwrap_or(Cow::Borrowed(""));
                        let new_path = entry.pathname_lossy().unwrap_or(Cow::Borrowed(""));
                        let msg = format!(
                            "`{existing_path}' is not directory, we cannot insert `{new_path}' "
                        );
                        ctx.set_error(ARCHIVE_ERRNO_MISC, msg.clone());
                        return Err(ArchiveError::failed(ARCHIVE_ERRNO_MISC, msg));
                    }
                    cur = child_idx;
                } else {
                    let vp_id = self.files.len();
                    let vp = FileNode::new_virtual_dir(vp_id, built_parent.clone(), comp.to_vec());
                    self.files.push(vp);
                    self.files[cur].children.push(vp_id);
                    self.files[cur].child_map.insert(comp.to_vec(), vp_id);
                    cur = vp_id;
                }

                if !built_parent.is_empty() {
                    built_parent.push(b'/');
                }
                built_parent.extend_from_slice(comp);
            }

            self.cur_dirent = cur;
            self.cur_dirstr = parentdir.clone();
            cur
        };

        if let Some(&existing_idx) = self.files[dent].child_map.get(&basename) {
            // Same path already present in tree.
            if self.files[existing_idx].entry.filetype() != entry.filetype() {
                let existing_path = self.files[existing_idx]
                    .entry
                    .pathname_lossy()
                    .unwrap_or(Cow::Borrowed(""));
                let msg = format!(
                    "Found duplicate entries `{existing_path}' and its file type is different"
                );
                ctx.set_error(ARCHIVE_ERRNO_MISC, msg.clone());
                return Err(ArchiveError::failed(ARCHIVE_ERRNO_MISC, msg));
            }
            let node = &mut self.files[existing_idx];
            node.entry = entry;
            node.symlink = symlink;
            node.is_virtual = false;
            node.xattrs.clear();
            node.data = HeapData::default();
            node.script = None;
            return Ok(existing_idx);
        }

        let new_id = self.files.len();
        let node = FileNode {
            id: new_id,
            entry,
            children: Vec::new(),
            child_map: BTreeMap::new(),
            parentdir,
            basename: basename.clone(),
            symlink,
            xattrs: Vec::new(),
            data: HeapData::default(),
            script: None,
            hardlink_target: None,
            is_virtual: false,
            is_dir,
        };
        self.files.push(node);
        self.files[dent].children.push(new_id);
        self.files[dent].child_map.insert(basename, new_id);
        Ok(new_id)
    }

    /// Register a regular file for hardlink resolution.
    fn register_hardlink(&mut self, file_idx: usize) {
        self.files[file_idx].entry.set_nlink(1);
        let hardlink_raw = self.files[file_idx]
            .entry
            .hardlink_bytes()
            .map(|b| b.to_vec());

        if let Some(target_bytes) = hardlink_raw {
            if let Some(group) = self.hardlink_groups.get_mut(&target_bytes) {
                group.push(file_idx);
            } else {
                let (pdir, base) = normalize_xar_path(&target_bytes);
                let norm_key = join_norm_path(&pdir, &base);
                if let Some(raw_key) = self.hardlink_norm_keys.get(&norm_key).cloned() {
                    if let Some(group) = self.hardlink_groups.get_mut(&raw_key) {
                        group.push(file_idx);
                    }
                }
            }
            self.files[file_idx].entry.unset_size();
        } else {
            let raw_path = self.files[file_idx]
                .entry
                .pathname_bytes()
                .map(|b| b.to_vec())
                .unwrap_or_default();
            let norm_key = join_norm_path(
                &self.files[file_idx].parentdir,
                &self.files[file_idx].basename,
            );
            self.hardlink_norm_keys
                .entry(norm_key)
                .or_insert_with(|| raw_path.clone());
            let group = self.hardlink_groups.entry(raw_path).or_default();
            if !group.contains(&file_idx) {
                group.push(file_idx);
            }
        }
    }

    /// Resolve all hardlink groups before emitting the TOC.
    fn connect_hardlink_files(&mut self) {
        for group in self.hardlink_groups.values() {
            let Some(&target_idx) = group.first() else {
                continue;
            };
            let nlink = u32::try_from(group.len()).unwrap_or(u32::MAX);
            self.files[target_idx].entry.set_nlink(nlink);
            if group.len() > 1 {
                self.files[target_idx].hardlink_target = Some(target_idx);
                for &link_idx in &group[1..] {
                    self.files[link_idx].hardlink_target = Some(target_idx);
                    self.files[link_idx].entry.set_nlink(nlink);
                }
            }
        }
    }

    /// Compress and append all extended attributes of `file_idx` into the temporary heap.
    fn save_xattrs(&mut self, file_idx: usize) -> ArchiveResult<()> {
        if self.files[file_idx].entry.xattr_count() == 0 {
            return Ok(());
        }

        let raw_xattrs: Vec<(String, Vec<u8>)> = self.files[file_idx]
            .entry
            .xattrs()
            .iter()
            .map(|ea| {
                (
                    String::from_utf8_lossy(ea.name_bytes()).into_owned(),
                    ea.value().to_vec(),
                )
            })
            .collect();

        let sum_alg = self.opt_sumalg;
        let compression = self.opt_compression;
        let level = self.opt_compression_level;

        let mut records = Vec::with_capacity(raw_xattrs.len());
        for (ea_id, (name, value)) in raw_xattrs.into_iter().enumerate() {
            let temp = self.ensure_temp()?;
            let start_offset = temp.offset;

            let mut e_work = ChecksumWork::new(sum_alg);
            e_work.update(&value);
            let e_sum = e_work.finalize();

            let mut a_work = ChecksumWork::new(sum_alg);
            let mut archived_len = 0u64;

            if compression == EncType::None {
                a_work.update(&value);
                temp.write_bytes(&value)?;
                archived_len = value.len() as u64;
            } else {
                let mut sink = HeapSink {
                    temp,
                    a_sum: &mut a_work,
                    archived_len: &mut archived_len,
                };
                let mut encoder = HeapEncoder::open(compression, level, &mut sink)?;
                encoder.write(&value, &mut sink)?;
                encoder.finish(&mut sink)?;
            }

            let a_sum = a_work.finalize();
            records.push(XattrHeapRecord {
                id: ea_id,
                name,
                heap: HeapData {
                    temp_offset: start_offset,
                    length: archived_len,
                    size: value.len() as u64,
                    compression,
                    a_sum,
                    e_sum,
                },
            });
        }

        self.files[file_idx].xattrs = records;
        Ok(())
    }

    /// Emit XML body elements for `file_idx` (excluding enclosing `<file>` tags).
    fn emit_file_entry(
        &mut self,
        ctx: &mut WriteContext<'_>,
        writer: &mut XmlWriter<Vec<u8>>,
        file_idx: usize,
    ) -> ArchiveResult<ArchiveStatus> {
        let mut status = ArchiveStatus::Ok;

        // 1. <name> (plain UTF-8 for Latin-1, or base64 for codepoints > U+00FF / raw bytes)
        {
            let basename = &self.files[file_idx].basename;
            if is_utf8_latin1(basename) {
                let name_str = std::str::from_utf8(basename).unwrap_or("");
                xml_write_text_elem(writer, "name", name_str)?;
            } else {
                let b64 = encode_base64(basename);
                xml_write_text_elem_attr(writer, "name", &b64, "enctype", "base64")?;
            }
        }

        // 2. <type> (with optional link="original"|"<target_id>" for hardlinks)
        let filetype = self.files[file_idx].entry.filetype();
        let hardlink_target = self.files[file_idx].hardlink_target;
        match filetype {
            AE_IFDIR => xml_write_text_elem(writer, "type", "directory")?,
            AE_IFLNK => xml_write_text_elem(writer, "type", "symlink")?,
            AE_IFCHR => xml_write_text_elem(writer, "type", "character special")?,
            AE_IFBLK => xml_write_text_elem(writer, "type", "block special")?,
            AE_IFSOCK => xml_write_text_elem(writer, "type", "socket")?,
            AE_IFIFO => xml_write_text_elem(writer, "type", "fifo")?,
            _ => {
                if let Some(target_idx) = hardlink_target {
                    let link_val = if target_idx == file_idx {
                        Cow::Borrowed("original")
                    } else {
                        Cow::Owned(self.files[target_idx].id.to_string())
                    };
                    xml_write_text_elem_attr(writer, "type", "hardlink", "link", &link_val)?;
                } else {
                    xml_write_text_elem(writer, "type", "file")?;
                }
            }
        }

        // Virtual directories record only <name> and <type>.
        if self.files[file_idx].is_virtual {
            return Ok(status);
        }

        // 3. Symlink target or device major/minor
        match filetype {
            AE_IFLNK => {
                let link_target = self.files[file_idx].symlink.as_deref().unwrap_or("");
                xml_write_text_elem_attr(writer, "link", link_target, "type", "broken")?;
            }
            AE_IFCHR | AE_IFBLK => {
                let major = self.files[file_idx].entry.rdevmajor();
                let minor = self.files[file_idx].entry.rdevminor();
                writer
                    .write_event(Event::Start(BytesStart::new("device")))
                    .map_err(|e| map_xml_err("xml_writer_start_element", e))?;
                xml_write_text_elem(writer, "major", &major.to_string())?;
                xml_write_text_elem(writer, "minor", &minor.to_string())?;
                writer
                    .write_event(Event::End(BytesEnd::new("device")))
                    .map_err(|e| map_xml_err("xml_writer_end_element", e))?;
            }
            _ => {}
        }

        // 4. <inode> and optional <deviceno>
        let ino = self.files[file_idx].entry.ino64();
        xml_write_text_elem(writer, "inode", &ino.to_string())?;
        let dev = self.files[file_idx].entry.dev();
        if dev != 0 {
            xml_write_text_elem(writer, "deviceno", &dev.to_string())?;
        }

        // 5. <mode> (4 octal digits)
        let mode_str = format!("{:04o}", self.files[file_idx].entry.mode() & 0o7777);
        xml_write_text_elem(writer, "mode", &mode_str)?;

        // 6. <uid> and optional <user>
        let uid = self.files[file_idx].entry.uid();
        xml_write_text_elem(writer, "uid", &uid.to_string())?;
        let _ = self.ensure_sconv()?;
        let uname_res = {
            let sconv = self.sconv.as_ref();
            self.files[file_idx]
                .entry
                .uname_l(sconv)?
                .map(|(b, clean)| (b.to_vec(), clean))
        };
        if let Some((uname_bytes, clean)) = uname_res {
            if !clean {
                let raw = self.files[file_idx]
                    .entry
                    .uname_lossy()
                    .unwrap_or(Cow::Borrowed(""));
                ctx.set_error(
                    ARCHIVE_ERRNO_FILE_FORMAT,
                    format!("Can't translate uname '{raw}' to UTF-8"),
                );
                status = ArchiveStatus::Warn;
            }
            if !uname_bytes.is_empty() {
                let uname_str = String::from_utf8_lossy(&uname_bytes);
                xml_write_text_elem(writer, "user", &uname_str)?;
            }
        }

        // 7. <gid> and optional <group>
        let gid = self.files[file_idx].entry.gid();
        xml_write_text_elem(writer, "gid", &gid.to_string())?;
        let gname_res = {
            let sconv = self.sconv.as_ref();
            self.files[file_idx]
                .entry
                .gname_l(sconv)?
                .map(|(b, clean)| (b.to_vec(), clean))
        };
        if let Some((gname_bytes, clean)) = gname_res {
            if !clean {
                let raw = self.files[file_idx]
                    .entry
                    .gname_lossy()
                    .unwrap_or(Cow::Borrowed(""));
                ctx.set_error(
                    ARCHIVE_ERRNO_FILE_FORMAT,
                    format!("Can't translate gname '{raw}' to UTF-8"),
                );
                status = ArchiveStatus::Warn;
            }
            if !gname_bytes.is_empty() {
                let gname_str = String::from_utf8_lossy(&gname_bytes);
                xml_write_text_elem(writer, "group", &gname_str)?;
            }
        }

        // 8. Timestamps (<ctime>, <mtime>, <atime>)
        if self.files[file_idx].entry.ctime_is_set() {
            if let Some(ts) = format_utc_time(self.files[file_idx].entry.ctime(), true) {
                xml_write_text_elem(writer, "ctime", &ts)?;
            }
        }
        if self.files[file_idx].entry.mtime_is_set() {
            if let Some(ts) = format_utc_time(self.files[file_idx].entry.mtime(), true) {
                xml_write_text_elem(writer, "mtime", &ts)?;
            }
        }
        if self.files[file_idx].entry.atime_is_set() {
            if let Some(ts) = format_utc_time(self.files[file_idx].entry.atime(), true) {
                xml_write_text_elem(writer, "atime", &ts)?;
            }
        }

        // 9. File flags (<flags> and <ext2>)
        if let Some(fflags) = self.files[file_idx].entry.fflags_text_lossy() {
            xml_write_fflags(writer, "flags", &fflags, FLAG_BSD)?;
            xml_write_fflags(writer, "ext2", &fflags, FLAG_EXT2)?;
        }

        // 10. Extended attributes (<ea id="...">)
        for ea in &self.files[file_idx].xattrs {
            let mut start = BytesStart::new("ea");
            let id_str = ea.id.to_string();
            start.push_attribute(("id", id_str.as_str()));
            writer
                .write_event(Event::Start(start))
                .map_err(|e| map_xml_err("xml_writer_start_element", e))?;
            xml_write_heap(writer, &ea.heap)?;
            xml_write_text_elem(writer, "name", &ea.name)?;
            writer
                .write_event(Event::End(BytesEnd::new("ea")))
                .map_err(|e| map_xml_err("xml_writer_end_element", e))?;
        }

        // 11. File payload (<data>)
        if self.files[file_idx].data.length > 0 {
            writer
                .write_event(Event::Start(BytesStart::new("data")))
                .map_err(|e| map_xml_err("xml_writer_start_element", e))?;
            xml_write_heap(writer, &self.files[file_idx].data)?;
            writer
                .write_event(Event::End(BytesEnd::new("data")))
                .map_err(|e| map_xml_err("xml_writer_end_element", e))?;
        }

        // 12. Shell script interpreter metadata (<content>)
        if let Some(ref interp) = self.files[file_idx].script {
            if !interp.is_empty() {
                writer
                    .write_event(Event::Start(BytesStart::new("content")))
                    .map_err(|e| map_xml_err("xml_writer_start_element", e))?;
                xml_write_text_elem(writer, "interpreter", interp)?;
                xml_write_text_elem(writer, "type", "script")?;
                writer
                    .write_event(Event::End(BytesEnd::new("content")))
                    .map_err(|e| map_xml_err("xml_writer_end_element", e))?;
            }
        }

        Ok(status)
    }

    /// Build the complete XML TOC document, compress it with zlib (level 6),
    /// and compute its checksum using `opt_toc_sumalg`.
    fn build_and_compress_toc(
        &mut self,
        ctx: &mut WriteContext<'_>,
    ) -> ArchiveResult<(Vec<u8>, u64, ChecksumValue, ArchiveStatus)> {
        let mut status = ArchiveStatus::Ok;
        let mut writer = XmlWriter::new_with_indent(Vec::new(), ' ', 4);

        writer
            .write_event(Event::Decl(BytesDecl::new("1.0", Some("UTF-8"), None)))
            .map_err(|e| map_xml_err("xml_writer_start_document", e))?;
        writer
            .write_event(Event::Start(BytesStart::new("xar")))
            .map_err(|e| map_xml_err("xml_writer_start_element", e))?;
        writer
            .write_event(Event::Start(BytesStart::new("toc")))
            .map_err(|e| map_xml_err("xml_writer_start_element", e))?;

        // <creation-time> (UTC without trailing 'Z', matching C)
        let now_secs = self.fixed_creation_time.unwrap_or_else(|| {
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0)
        });
        if let Some(ts) = format_utc_time(now_secs, false) {
            xml_write_text_elem(&mut writer, "creation-time", &ts)?;
        }

        // TOC <checksum> descriptor (at heap offset 0)
        let toc_alg_size = self.opt_toc_sumalg.digest_len();
        if let (Some(alg_name), true) = (self.opt_toc_sumalg.xml_name(), toc_alg_size > 0) {
            let mut cs_start = BytesStart::new("checksum");
            cs_start.push_attribute(("style", alg_name));
            writer
                .write_event(Event::Start(cs_start))
                .map_err(|e| map_xml_err("xml_writer_start_element", e))?;
            xml_write_text_elem(&mut writer, "offset", "0")?;
            xml_write_text_elem(&mut writer, "size", &toc_alg_size.to_string())?;
            writer
                .write_event(Event::End(BytesEnd::new("checksum")))
                .map_err(|e| map_xml_err("xml_writer_end_element", e))?;
        }

        // Iterative DFS walk of the file tree (safe for arbitrary nesting depth).
        enum WalkStep {
            Enter(usize),
            Leave,
        }
        let mut stack: Vec<WalkStep> = self.files[0]
            .children
            .iter()
            .rev()
            .map(|&idx| WalkStep::Enter(idx))
            .collect();

        while let Some(step) = stack.pop() {
            match step {
                WalkStep::Enter(idx) => {
                    let id_str = self.files[idx].id.to_string();
                    let mut file_start = BytesStart::new("file");
                    file_start.push_attribute(("id", id_str.as_str()));
                    writer
                        .write_event(Event::Start(file_start))
                        .map_err(|e| map_xml_err("xml_writer_start_element", e))?;

                    let entry_status = self.emit_file_entry(ctx, &mut writer, idx)?;
                    if entry_status == ArchiveStatus::Warn {
                        status = ArchiveStatus::Warn;
                    }

                    stack.push(WalkStep::Leave);
                    if self.files[idx].is_dir && !self.files[idx].children.is_empty() {
                        for &child_idx in self.files[idx].children.iter().rev() {
                            stack.push(WalkStep::Enter(child_idx));
                        }
                    }
                }
                WalkStep::Leave => {
                    writer
                        .write_event(Event::End(BytesEnd::new("file")))
                        .map_err(|e| map_xml_err("xml_writer_end_element", e))?;
                }
            }
        }

        writer
            .write_event(Event::End(BytesEnd::new("toc")))
            .map_err(|e| map_xml_err("xml_writer_end_element", e))?;
        writer
            .write_event(Event::End(BytesEnd::new("xar")))
            .map_err(|e| map_xml_err("xml_writer_end_element", e))?;

        let mut xml_bytes = writer.into_inner();
        if !xml_bytes.ends_with(b"\n") {
            xml_bytes.push(b'\n');
        }
        let uncompressed_len = xml_bytes.len() as u64;

        // XAR TOC is always zlib-compressed at level 6.
        let mut zlib = ZlibEncoder::new(Vec::new(), 6);
        zlib.write_all(&xml_bytes).map_err(|err| {
            ArchiveError::fatal(ARCHIVE_ERRNO_MISC, format!("TOC compression failed: {err}"))
        })?;
        let compressed = zlib.finish()?;

        let mut toc_sum_work = ChecksumWork::new(self.opt_toc_sumalg);
        toc_sum_work.update(&compressed);
        let toc_sum = toc_sum_work.finalize();

        Ok((compressed, uncompressed_len, toc_sum, status))
    }
}

fn join_norm_path(parentdir: &[u8], basename: &[u8]) -> Vec<u8> {
    if parentdir.is_empty() {
        return basename.to_vec();
    }
    let mut out = Vec::with_capacity(parentdir.len() + 1 + basename.len());
    out.extend_from_slice(parentdir);
    out.push(b'/');
    out.extend_from_slice(basename);
    out
}

impl WriteFormat for XarWriteFormat {
    fn name(&self) -> &str {
        "xar"
    }

    fn format_code(&self) -> FormatCode {
        FormatCode::XAR
    }

    fn format_display_name(&self) -> Cow<'static, str> {
        Cow::Borrowed("xar")
    }

    fn set_option(&mut self, key: &str, value: Option<&str>) -> ArchiveResult<OptionOutcome> {
        match key {
            "checksum" => {
                self.opt_sumalg = SumAlg::parse_option(value)?;
                Ok(OptionOutcome::Ok)
            }
            "toc-checksum" => {
                self.opt_toc_sumalg = SumAlg::parse_option(value)?;
                Ok(OptionOutcome::Ok)
            }
            "compression" => {
                self.opt_compression = EncType::parse_option(value)?;
                Ok(OptionOutcome::Ok)
            }
            "compression-level" => {
                let Some(val) = value else {
                    return Err(ArchiveError::failed(
                        ARCHIVE_ERRNO_MISC,
                        "Illegal value `(null)'",
                    ));
                };
                let bytes = val.as_bytes();
                if bytes.len() != 1 || !bytes[0].is_ascii_digit() {
                    return Err(ArchiveError::failed(
                        ARCHIVE_ERRNO_MISC,
                        format!("Illegal value `{val}'"),
                    ));
                }
                self.opt_compression_level = u32::from(bytes[0] - b'0');
                Ok(OptionOutcome::Ok)
            }
            "threads" => {
                let Some(val) = value else {
                    return Err(ArchiveError::failed(
                        ARCHIVE_ERRNO_MISC,
                        "Option 'threads' requires an argument",
                    ));
                };
                if val.is_empty() || !val.bytes().all(|b| b.is_ascii_digit()) {
                    self.opt_threads = 1;
                    return Err(ArchiveError::failed(
                        ARCHIVE_ERRNO_MISC,
                        format!("Illegal value `{val}'"),
                    ));
                }
                match val.parse::<u32>() {
                    Ok(n) if n <= i32::MAX as u32 => {
                        self.opt_threads = if n == 0 { 1 } else { n };
                        Ok(OptionOutcome::Ok)
                    }
                    _ => {
                        self.opt_threads = 1;
                        Err(ArchiveError::failed(
                            ARCHIVE_ERRNO_MISC,
                            format!("Illegal value `{val}'"),
                        ))
                    }
                }
            }
            _ => Ok(OptionOutcome::UnknownOption),
        }
    }

    fn write_header(
        &mut self,
        ctx: &mut WriteContext<'_>,
        entry: &ArchiveEntry,
    ) -> ArchiveResult<ArchiveStatus> {
        // Reset active entry state cleanly.
        self.active_file = None;

        let mut cloned = entry.clone_entry();
        let mut status = ArchiveStatus::Ok;

        // Convert pathname to UTF-8 via sconv.
        let _ = self.ensure_sconv()?;
        let (path_bytes, path_clean) = {
            let sconv = self.sconv.as_ref();
            match cloned.pathname_l(sconv)? {
                Some((bytes, clean)) => (bytes.to_vec(), clean),
                None => (Vec::new(), true),
            }
        };
        if !path_clean {
            let raw = cloned.pathname_lossy().unwrap_or(Cow::Borrowed(""));
            ctx.set_error(
                ARCHIVE_ERRNO_FILE_FORMAT,
                format!("Can't translate pathname '{raw}' to UTF-8"),
            );
            status = ArchiveStatus::Warn;
        }

        let (parentdir, basename) = normalize_xar_path(&path_bytes);

        // Ignore entries resolving to the virtual root ("" / "." / "/").
        if parentdir.is_empty() && basename.is_empty() {
            return Ok(status);
        }

        // Convert symlink target to UTF-8 if this entry is a symbolic link.
        let symlink = if cloned.filetype() == AE_IFLNK {
            let (sym_str, sym_clean) = {
                let sconv = self.sconv.as_ref();
                match cloned.symlink_l(sconv)? {
                    Some((bytes, clean)) => (String::from_utf8_lossy(bytes).into_owned(), clean),
                    None => (String::new(), true),
                }
            };
            if !sym_clean {
                let raw = cloned.symlink_lossy().unwrap_or(Cow::Borrowed(""));
                ctx.set_error(
                    ARCHIVE_ERRNO_FILE_FORMAT,
                    format!("Can't translate symlink '{raw}' to UTF-8"),
                );
                status = ArchiveStatus::Warn;
            }
            Some(sym_str)
        } else {
            None
        };

        let file_idx = self.insert_into_tree(ctx, cloned, parentdir, basename, symlink)?;

        if self.files[file_idx].is_virtual {
            return Ok(status);
        }

        // Ensure temporary heap file exists (skipping leading TOC checksum area).
        let _ = self.ensure_temp()?;

        // Save extended attributes for non-hardlink entries.
        if !self.files[file_idx].entry.hardlink_is_set() {
            self.save_xattrs(file_idx)?;
        }

        // Non-regular files have no heap payload.
        if self.files[file_idx].entry.filetype() != AE_IFREG {
            return Ok(status);
        }

        let is_hardlink = self.files[file_idx].entry.hardlink_is_set();
        if is_hardlink || self.files[file_idx].entry.nlink() > 1 {
            self.register_hardlink(file_idx);
            if is_hardlink {
                self.files[file_idx].entry.unset_size();
                return Ok(status);
            }
        } else {
            // Also index nlink <= 1 regular files so a subsequent hardlink entry
            // targeting this path resolves cleanly even if nlink was omitted.
            let raw_path = self.files[file_idx]
                .entry
                .pathname_bytes()
                .map(|b| b.to_vec())
                .unwrap_or_default();
            let norm_key = join_norm_path(
                &self.files[file_idx].parentdir,
                &self.files[file_idx].basename,
            );
            self.hardlink_norm_keys
                .entry(norm_key)
                .or_insert_with(|| raw_path.clone());
            let group = self.hardlink_groups.entry(raw_path).or_default();
            if !group.contains(&file_idx) {
                group.push(file_idx);
            }
        }

        let temp_offset = self.temp.as_ref().map_or(0, |t| t.offset);
        let entry_size = self.files[file_idx].entry.size().max(0) as u64;
        let compression = self.opt_compression;

        self.files[file_idx].data = HeapData {
            temp_offset,
            length: 0,
            size: entry_size,
            compression,
            a_sum: ChecksumValue::default(),
            e_sum: ChecksumValue::default(),
        };

        self.active_file = Some(ActiveFileStream {
            file_idx,
            bytes_remaining: entry_size,
            original_size: entry_size,
            compression,
            a_sum: ChecksumWork::new(self.opt_sumalg),
            e_sum: ChecksumWork::new(self.opt_sumalg),
            encoder: None,
        });

        Ok(status)
    }

    fn write_data(&mut self, _ctx: &mut WriteContext<'_>, data: &[u8]) -> ArchiveResult<usize> {
        let Some(ref mut active) = self.active_file else {
            return Ok(0);
        };

        let to_write = (data.len() as u64).min(active.bytes_remaining) as usize;
        if to_write == 0 {
            return Ok(0);
        }
        let slice = &data[..to_write];
        let file_idx = active.file_idx;

        // Detect shell script interpreter from initial bytes.
        if active.bytes_remaining == active.original_size {
            self.files[file_idx].script = detect_script_interpreter(slice);
        }

        active.e_sum.update(slice);

        let level = self.opt_compression_level;
        let temp = self.temp.as_mut().ok_or_else(|| {
            ArchiveError::fatal(ARCHIVE_ERRNO_MISC, "XAR temporary file is not open")
        })?;
        let archived_len = &mut self.files[file_idx].data.length;

        let mut sink = HeapSink {
            temp,
            a_sum: &mut active.a_sum,
            archived_len,
        };

        if active.encoder.is_none() {
            active.encoder = Some(HeapEncoder::open(active.compression, level, &mut sink)?);
        }
        if let Some(ref mut enc) = active.encoder {
            enc.write(slice, &mut sink)?;
        }

        active.bytes_remaining -= to_write as u64;

        // Finalize the compressor immediately once the full declared size is written.
        if active.bytes_remaining == 0 {
            if let Some(enc) = active.encoder.take() {
                enc.finish(&mut sink)?;
            }
        }

        Ok(to_write)
    }

    fn finish_entry(&mut self, ctx: &mut WriteContext<'_>) -> ArchiveResult<ArchiveStatus> {
        if self.active_file.is_none() {
            return Ok(ArchiveStatus::Ok);
        }

        // Zero-pad any unwritten bytes up to the declared entry size.
        let zeros = [0u8; ZERO_PAD_BUF_SIZE];
        loop {
            let remaining = self.active_file.as_ref().map_or(0, |a| a.bytes_remaining);
            if remaining == 0 {
                break;
            }
            let chunk = (remaining as usize).min(zeros.len());
            let written = self.write_data(ctx, &zeros[..chunk])?;
            if written == 0 {
                break;
            }
        }

        if let Some(mut active) = self.active_file.take() {
            let file_idx = active.file_idx;
            if let Some(enc) = active.encoder.take() {
                let temp = self.temp.as_mut().ok_or_else(|| {
                    ArchiveError::fatal(ARCHIVE_ERRNO_MISC, "XAR temporary file is not open")
                })?;
                let archived_len = &mut self.files[file_idx].data.length;
                let mut sink = HeapSink {
                    temp,
                    a_sum: &mut active.a_sum,
                    archived_len,
                };
                enc.finish(&mut sink)?;
            }
            self.files[file_idx].data.e_sum = active.e_sum.finalize();
            self.files[file_idx].data.a_sum = active.a_sum.finalize();
        }

        Ok(ArchiveStatus::Ok)
    }

    fn close(&mut self, ctx: &mut WriteContext<'_>) -> ArchiveResult<ArchiveStatus> {
        if self.active_file.is_some() {
            self.finish_entry(ctx)?;
        }

        // Empty archive: emit 0 bytes (matching archive_write_set_format_xar.c).
        if self.files[0].children.is_empty() {
            self.temp = None;
            return Ok(ArchiveStatus::Ok);
        }

        let heap_end = self.temp.as_ref().map_or(0, |t| t.offset);

        // Link hardlinked files before emitting TOC.
        self.connect_hardlink_files();

        // Build and zlib-compress TOC XML, computing TOC checksum.
        let (toc_compressed, toc_uncompressed_len, toc_sum, status) =
            self.build_and_compress_toc(ctx)?;

        // 1. Emit 28-byte big-endian XAR header.
        let mut header = [0u8; HEADER_SIZE as usize];
        be32enc(&mut header[0..4], HEADER_MAGIC);
        be16enc(&mut header[4..6], HEADER_SIZE);
        be16enc(&mut header[6..8], HEADER_VERSION);
        be64enc(&mut header[8..16], toc_compressed.len() as u64);
        be64enc(&mut header[16..24], toc_uncompressed_len);
        be32enc(&mut header[24..28], toc_sum.alg.header_code());
        ctx.write_output(&header)?;

        // 2. Emit zlib-compressed TOC.
        ctx.write_output(&toc_compressed)?;

        // 3. Emit TOC checksum at heap offset 0 (if enabled).
        let toc_sum_len = if let Some(ref digest) = toc_sum.digest {
            ctx.write_output(digest.as_bytes())?;
            digest.len() as u64
        } else {
            0
        };

        // 4. Stream all xattr and file data from the temporary heap file.
        if heap_end > toc_sum_len {
            if let Some(ref mut temp) = self.temp {
                temp.copy_range_to(toc_sum_len, heap_end - toc_sum_len, ctx)?;
            }
        }

        // Release temporary heap storage immediately.
        self.temp = None;

        Ok(status)
    }

    fn cleanup(&mut self) -> ArchiveResult<()> {
        self.active_file = None;
        self.temp = None;
        self.files.clear();
        self.files.push(FileNode::new_root());
        self.cur_dirent = 0;
        self.cur_dirstr.clear();
        self.hardlink_groups.clear();
        self.hardlink_norm_keys.clear();
        Ok(())
    }
}

/// Stateless factory for [`XarWriteFormat`].
#[derive(Debug, Default, Clone, Copy)]
pub struct XarWriteFormatFactory;

impl WriteFormatFactory for XarWriteFormatFactory {
    fn name(&self) -> &'static str {
        "xar"
    }

    fn format_code(&self) -> FormatCode {
        FormatCode::XAR
    }

    fn create(&self) -> Box<dyn WriteFormat> {
        Box::new(XarWriteFormat::new())
    }
}

#[cfg(test)]
mod tests {
    use libarchive_core::codes::FilterCode;
    use libarchive_core::endian::{be16dec, be32dec, be64dec};
    use libarchive_crypto::digest::{md5, sha1, sha256, sha512};
    use libarchive_engine::write::ArchiveWriter;
    use libarchive_filters::bzip2::bzip2_decompress;
    use libarchive_filters::chain::FilterChain;
    use libarchive_filters::gzip::zlib_decompress;
    use quick_xml::Reader as XmlReader;

    use super::*;

    /// Parsed representation of the outer XAR container for test assertions.
    struct ParsedXar {
        toc_xml: String,
        toc_compressed: Vec<u8>,
        toc_alg: u32,
        heap: Vec<u8>,
    }

    fn parse_xar_container(bytes: &[u8]) -> ParsedXar {
        assert!(bytes.len() >= HEADER_SIZE as usize, "XAR too short");
        assert_eq!(be32dec(&bytes[0..4]).unwrap(), HEADER_MAGIC);
        assert_eq!(be16dec(&bytes[4..6]).unwrap(), HEADER_SIZE);
        assert_eq!(be16dec(&bytes[6..8]).unwrap(), HEADER_VERSION);
        let toc_comp_len = be64dec(&bytes[8..16]).unwrap() as usize;
        let toc_uncomp_len = be64dec(&bytes[16..24]).unwrap() as usize;
        let toc_alg = be32dec(&bytes[24..28]).unwrap();

        let toc_start = HEADER_SIZE as usize;
        let toc_end = toc_start + toc_comp_len;
        assert!(bytes.len() >= toc_end, "truncated compressed TOC");
        let toc_compressed = bytes[toc_start..toc_end].to_vec();
        let toc_raw = zlib_decompress(&toc_compressed, Some(16 * 1024 * 1024)).unwrap();
        assert_eq!(toc_raw.len(), toc_uncomp_len);
        let toc_xml = String::from_utf8(toc_raw).expect("TOC XML must be valid UTF-8");

        // Verify the XML is strictly well-formed with quick-xml Reader.
        let mut reader = XmlReader::from_str(&toc_xml);
        let mut buf = Vec::new();
        loop {
            match reader.read_event_into(&mut buf) {
                Ok(Event::Eof) => break,
                Ok(_) => {}
                Err(e) => panic!("invalid TOC XML: {e}\n{toc_xml}"),
            }
            buf.clear();
        }

        let heap = bytes[toc_end..].to_vec();
        ParsedXar {
            toc_xml,
            toc_compressed,
            toc_alg,
            heap,
        }
    }

    /// Extract the text inside `<tag ...>TEXT</tag>` (first occurrence after `start`).
    fn extract_tag_text<'a>(xml: &'a str, tag: &str) -> Option<&'a str> {
        let open_prefix = format!("<{tag}");
        let start = xml.find(&open_prefix)?;
        let after_open = xml[start..].find('>')? + start + 1;
        let close = format!("</{tag}>");
        let end = xml[after_open..].find(&close)? + after_open;
        Some(&xml[after_open..end])
    }

    fn write_xar(
        options: Option<&str>,
        fixed_time: Option<i64>,
        entries: Vec<(ArchiveEntry, Vec<u8>)>,
    ) -> Vec<u8> {
        let mut out = Vec::new();
        {
            let mut writer = ArchiveWriter::new();
            let fmt = match fixed_time {
                Some(ts) => XarWriteFormat::new().with_fixed_creation_time(ts),
                None => XarWriteFormat::new(),
            };
            writer.set_format(Box::new(fmt)).unwrap();
            if let Some(opts) = options {
                writer.set_options(Some(opts)).unwrap();
            }
            writer.set_bytes_in_last_block(1).unwrap();
            writer.open_writer(&mut out).unwrap();
            for (entry, data) in entries {
                writer.write_header(&entry).unwrap();
                if !data.is_empty() {
                    let mut off = 0;
                    while off < data.len() {
                        let n = writer.write_data(&data[off..]).unwrap();
                        assert!(n > 0);
                        off += n;
                    }
                }
                writer.finish_entry().unwrap();
            }
            writer.close().unwrap();
        }
        out
    }

    fn decompress_filter(code: FilterCode, input: &[u8]) -> Vec<u8> {
        let mut builder = FilterChain::builder();
        builder.support_filter_by_code(code).unwrap();
        let mut chain = builder.open_slice(input).unwrap();
        let mut out = Vec::new();
        chain.read_to_end(&mut out).unwrap();
        chain.close().unwrap();
        out
    }

    #[test]
    fn xar_write_factory_metadata() {
        let factory = XarWriteFormatFactory;
        assert_eq!(factory.name(), "xar");
        assert_eq!(factory.format_code(), FormatCode::XAR);
        let fmt = factory.create();
        assert_eq!(fmt.name(), "xar");
        assert_eq!(fmt.format_code(), FormatCode::XAR);
    }

    #[test]
    fn xar_empty_archive_writes_zero_bytes() {
        let out = write_xar(None, Some(1_700_000_000), Vec::new());
        assert!(out.is_empty());

        // Root-only paths (".", "/") are ignored and produce an empty archive too.
        let mut dot = ArchiveEntry::new();
        dot.set_pathname(".");
        dot.set_mode(AE_IFDIR | 0o755);
        let mut slash = ArchiveEntry::new();
        slash.set_pathname("///");
        slash.set_mode(AE_IFDIR | 0o755);
        let out2 = write_xar(
            None,
            Some(1_700_000_000),
            vec![(dot, vec![]), (slash, vec![])],
        );
        assert!(out2.is_empty());
    }

    #[test]
    fn xar_options_parsing_and_validation() {
        let mut fmt = XarWriteFormat::new();
        assert_eq!(
            fmt.set_option("checksum", Some("none")).unwrap(),
            OptionOutcome::Ok
        );
        assert_eq!(fmt.opt_sumalg, SumAlg::None);
        assert_eq!(
            fmt.set_option("checksum", Some("md5")).unwrap(),
            OptionOutcome::Ok
        );
        assert_eq!(fmt.opt_sumalg, SumAlg::Md5);
        assert_eq!(
            fmt.set_option("checksum", Some("sha1")).unwrap(),
            OptionOutcome::Ok
        );
        assert_eq!(fmt.opt_sumalg, SumAlg::Sha1);
        assert_eq!(
            fmt.set_option("checksum", Some("sha256")).unwrap(),
            OptionOutcome::Ok
        );
        assert_eq!(fmt.opt_sumalg, SumAlg::Sha256);
        assert_eq!(
            fmt.set_option("checksum", Some("sha512")).unwrap(),
            OptionOutcome::Ok
        );
        assert_eq!(fmt.opt_sumalg, SumAlg::Sha512);
        assert_eq!(fmt.set_option("checksum", None).unwrap(), OptionOutcome::Ok);
        assert_eq!(fmt.opt_sumalg, SumAlg::None);
        assert_eq!(
            fmt.set_option("checksum", Some("crc32"))
                .unwrap_err()
                .status(),
            ArchiveStatus::Failed
        );

        assert_eq!(
            fmt.set_option("toc-checksum", Some("sha256")).unwrap(),
            OptionOutcome::Ok
        );
        assert_eq!(fmt.opt_toc_sumalg, SumAlg::Sha256);
        assert_eq!(
            fmt.set_option("toc-checksum", None).unwrap(),
            OptionOutcome::Ok
        );
        assert_eq!(fmt.opt_toc_sumalg, SumAlg::None);
        assert_eq!(
            fmt.set_option("toc-checksum", Some("bad"))
                .unwrap_err()
                .status(),
            ArchiveStatus::Failed
        );

        for (name, expected) in [
            ("none", EncType::None),
            ("gzip", EncType::Gzip),
            ("bzip2", EncType::Bzip2),
            ("lzma", EncType::Lzma),
            ("xz", EncType::Xz),
        ] {
            assert_eq!(
                fmt.set_option("compression", Some(name)).unwrap(),
                OptionOutcome::Ok
            );
            assert_eq!(fmt.opt_compression, expected);
        }
        assert_eq!(
            fmt.set_option("compression", None).unwrap(),
            OptionOutcome::Ok
        );
        assert_eq!(fmt.opt_compression, EncType::None);
        assert_eq!(
            fmt.set_option("compression", Some("zstd"))
                .unwrap_err()
                .status(),
            ArchiveStatus::Failed
        );

        for lvl in 0..=9u32 {
            assert_eq!(
                fmt.set_option("compression-level", Some(&lvl.to_string()))
                    .unwrap(),
                OptionOutcome::Ok
            );
            assert_eq!(fmt.opt_compression_level, lvl);
        }
        for bad in [None, Some(""), Some("10"), Some("-1"), Some("a")] {
            assert_eq!(
                fmt.set_option("compression-level", bad)
                    .unwrap_err()
                    .status(),
                ArchiveStatus::Failed
            );
        }

        assert_eq!(
            fmt.set_option("threads", Some("0")).unwrap(),
            OptionOutcome::Ok
        );
        assert_eq!(fmt.opt_threads, 1);
        assert_eq!(
            fmt.set_option("threads", Some("4")).unwrap(),
            OptionOutcome::Ok
        );
        assert_eq!(fmt.opt_threads, 4);
        assert_eq!(
            fmt.set_option("threads", None).unwrap_err().status(),
            ArchiveStatus::Failed
        );
        assert_eq!(
            fmt.set_option("threads", Some("abc")).unwrap_err().status(),
            ArchiveStatus::Failed
        );
        assert_eq!(fmt.opt_threads, 1);

        assert_eq!(
            fmt.set_option("nonexistent", Some("1")).unwrap(),
            OptionOutcome::UnknownOption
        );
    }

    #[test]
    fn xar_all_compression_modes_and_checksums_roundtrip() {
        let payload = b"The quick brown fox jumps over the lazy dog!\n".repeat(400);

        let cases: &[(&str, &str, &str, u32)] = &[
            ("none", "application/octet-stream", "none", 0),
            ("gzip", "application/x-gzip", "sha1", 1),
            ("bzip2", "application/x-bzip2", "md5", 2),
            ("lzma", "application/x-lzma", "sha256", 3),
            ("xz", "application/x-xz", "sha512", 4),
        ];

        for &(comp, expected_style, cksum, expected_alg_code) in cases {
            let mut e = ArchiveEntry::new();
            e.set_pathname("hello.txt");
            e.set_mode(AE_IFREG | 0o644);
            e.set_size(payload.len() as i64);
            e.set_uid(1000);
            e.set_gid(1000);
            e.set_uname("alice");
            e.set_gname("staff");
            e.set_mtime(1_700_000_000, 0);
            e.set_ctime(1_700_000_001, 0);
            e.set_atime(1_700_000_002, 0);

            let opts = format!(
                "xar:compression={comp},xar:compression-level=1,xar:checksum={cksum},xar:toc-checksum={cksum}"
            );
            let archive = write_xar(Some(&opts), Some(1_700_000_123), vec![(e, payload.clone())]);
            let parsed = parse_xar_container(&archive);

            assert_eq!(parsed.toc_alg, expected_alg_code, "comp={comp}");
            assert!(
                parsed
                    .toc_xml
                    .contains("<creation-time>2023-11-14T22:15:23</creation-time>"),
                "xml={}",
                parsed.toc_xml
            );
            assert!(
                parsed
                    .toc_xml
                    .contains(&format!(r#"<encoding style="{expected_style}"/>"#)),
                "xml={}",
                parsed.toc_xml
            );

            // Verify TOC checksum stored at heap[0..alg_len].
            let expected_toc_digest: Vec<u8> = match cksum {
                "none" => Vec::new(),
                "sha1" => sha1(&parsed.toc_compressed).to_vec(),
                "md5" => md5(&parsed.toc_compressed).to_vec(),
                "sha256" => sha256(&parsed.toc_compressed).to_vec(),
                "sha512" => sha512(&parsed.toc_compressed).to_vec(),
                _ => unreachable!(),
            };
            assert_eq!(
                &parsed.heap[..expected_toc_digest.len()],
                expected_toc_digest.as_slice(),
                "TOC checksum mismatch for {cksum}"
            );

            // Locate <data> section and verify offset, length, size, checksums, and decompression.
            let data_section = parsed
                .toc_xml
                .split("<data>")
                .nth(1)
                .and_then(|s| s.split("</data>").next())
                .expect("<data> section missing");
            let offset: usize = extract_tag_text(data_section, "offset")
                .unwrap()
                .parse()
                .unwrap();
            let length: usize = extract_tag_text(data_section, "length")
                .unwrap()
                .parse()
                .unwrap();
            let size: usize = extract_tag_text(data_section, "size")
                .unwrap()
                .parse()
                .unwrap();
            assert_eq!(offset, expected_toc_digest.len());
            assert_eq!(size, payload.len());
            assert_eq!(offset + length, parsed.heap.len());

            let archived_bytes = &parsed.heap[offset..offset + length];
            let decompressed = match comp {
                "none" => archived_bytes.to_vec(),
                "gzip" => zlib_decompress(archived_bytes, Some(payload.len() + 64)).unwrap(),
                "bzip2" => bzip2_decompress(archived_bytes, Some(payload.len() + 64)).unwrap(),
                "lzma" => decompress_filter(FilterCode::Lzma, archived_bytes),
                "xz" => decompress_filter(FilterCode::Xz, archived_bytes),
                _ => unreachable!(),
            };
            assert_eq!(decompressed, payload, "decompressed mismatch for {comp}");

            if cksum == "none" {
                assert!(!data_section.contains("archived-checksum"));
                assert!(!data_section.contains("extracted-checksum"));
            } else {
                let a_hex = extract_tag_text(data_section, "archived-checksum").unwrap();
                let e_hex = extract_tag_text(data_section, "extracted-checksum").unwrap();
                let expected_a = match cksum {
                    "sha1" => libarchive_crypto::to_hex_lower(&sha1(archived_bytes)),
                    "md5" => libarchive_crypto::to_hex_lower(&md5(archived_bytes)),
                    "sha256" => libarchive_crypto::to_hex_lower(&sha256(archived_bytes)),
                    "sha512" => libarchive_crypto::to_hex_lower(&sha512(archived_bytes)),
                    _ => unreachable!(),
                };
                let expected_e = match cksum {
                    "sha1" => libarchive_crypto::to_hex_lower(&sha1(&payload)),
                    "md5" => libarchive_crypto::to_hex_lower(&md5(&payload)),
                    "sha256" => libarchive_crypto::to_hex_lower(&sha256(&payload)),
                    "sha512" => libarchive_crypto::to_hex_lower(&sha512(&payload)),
                    _ => unreachable!(),
                };
                assert_eq!(a_hex, expected_a, "archived checksum mismatch for {comp}");
                assert_eq!(e_hex, expected_e, "extracted checksum mismatch for {comp}");
            }
        }
    }

    #[test]
    fn xar_all_filetypes_virtual_dirs_hardlinks_xattrs_fflags_scripts_and_unicode() {
        let mut entries = Vec::new();

        // 1. File inside implicit virtual directory "sub/nested/script.sh"
        let script_body = b"#!/usr/bin/env sh\necho hello\n".to_vec();
        let mut f_script = ArchiveEntry::new();
        f_script.set_pathname("./sub/nested/script.sh");
        f_script.set_mode(AE_IFREG | 0o755);
        f_script.set_size(script_body.len() as i64);
        f_script.set_ino(42);
        f_script.set_dev(99);
        f_script.set_nlink(2);
        f_script.copy_fflags_text("nodump,uimmutable,noatime");
        f_script.xattr_add_entry(b"user.note", b"hello\x00world");
        f_script.xattr_add_entry(b"user.empty", b"");
        entries.push((f_script, script_body.clone()));

        // 2. Hardlink pointing to "./sub/nested/script.sh"
        let mut f_hardlink = ArchiveEntry::new();
        f_hardlink.set_pathname("sub/nested/script_link.sh");
        f_hardlink.set_mode(AE_IFREG | 0o755);
        f_hardlink.set_nlink(2);
        f_hardlink.set_hardlink("./sub/nested/script.sh");
        entries.push((f_hardlink, vec![]));

        // 3. Upgrade virtual directory "sub" to a real directory with metadata
        let mut d_sub = ArchiveEntry::new();
        d_sub.set_pathname("sub/");
        d_sub.set_mode(AE_IFDIR | 0o750);
        d_sub.set_mtime(1_700_000_000, 0);
        entries.push((d_sub, vec![]));

        // 4. Empty regular file (should not emit <data>)
        let mut f_empty = ArchiveEntry::new();
        f_empty.set_pathname("empty.dat");
        f_empty.set_mode(AE_IFREG | 0o600);
        f_empty.set_size(0);
        entries.push((f_empty, vec![]));

        // 5. Symlink with XML special characters
        let mut f_sym = ArchiveEntry::new();
        f_sym.set_pathname("a&b<link>");
        f_sym.set_mode(AE_IFLNK | 0o777);
        f_sym.set_symlink("../target&1<2>");
        entries.push((f_sym, vec![]));

        // 6. Character device, block device, FIFO, socket
        let mut f_chr = ArchiveEntry::new();
        f_chr.set_pathname("dev_chr");
        f_chr.set_mode(AE_IFCHR | 0o666);
        f_chr.set_rdevmajor(1);
        f_chr.set_rdevminor(3);
        entries.push((f_chr, vec![]));

        let mut f_blk = ArchiveEntry::new();
        f_blk.set_pathname("dev_blk");
        f_blk.set_mode(AE_IFBLK | 0o660);
        f_blk.set_rdevmajor(8);
        f_blk.set_rdevminor(0);
        entries.push((f_blk, vec![]));

        let mut f_fifo = ArchiveEntry::new();
        f_fifo.set_pathname("my_fifo");
        f_fifo.set_mode(AE_IFIFO | 0o644);
        entries.push((f_fifo, vec![]));

        let mut f_sock = ArchiveEntry::new();
        f_sock.set_pathname("my_sock");
        f_sock.set_mode(AE_IFSOCK | 0o755);
        entries.push((f_sock, vec![]));

        // 7. Latin-1 UTF-8 filename (plain <name>) vs CJK UTF-8 filename (base64 <name>)
        let mut f_latin1 = ArchiveEntry::new();
        f_latin1.set_pathname("café.txt");
        f_latin1.set_mode(AE_IFREG | 0o644);
        f_latin1.set_size(2);
        entries.push((f_latin1, b"ok".to_vec()));

        let mut f_cjk = ArchiveEntry::new();
        f_cjk.set_pathname("日本語.txt");
        f_cjk.set_mode(AE_IFREG | 0o644);
        f_cjk.set_size(3);
        entries.push((f_cjk, b"123".to_vec()));

        let archive = write_xar(None, Some(1_700_000_000), entries);
        let parsed = parse_xar_container(&archive);
        let xml = &parsed.toc_xml;

        // Virtual "nested" directory has ONLY <name> and <type> (no <mode>) before its child.
        assert!(xml.contains("<name>nested</name>"));
        // Upgraded "sub" directory now has its real <mode>0750</mode>.
        assert!(xml.contains("<mode>0750</mode>"));
        // Hardlinks: original and numeric target id (script.sh got id=3 after sub=1, nested=2).
        assert!(xml.contains(r#"<type link="original">hardlink</type>"#));
        assert!(xml.contains(r#"<type link="3">hardlink</type>"#));
        // Device & inode
        assert!(xml.contains("<inode>42</inode>"));
        assert!(xml.contains("<deviceno>99</deviceno>"));
        // Fflags: both <flags> and <ext2>
        assert!(xml.contains("<flags>"));
        assert!(xml.contains("<UserNoDump/>"));
        assert!(xml.contains("<UserImmutable/>"));
        assert!(xml.contains("<ext2>"));
        assert!(xml.contains("<NoDump/>"));
        assert!(xml.contains("<NoAtime/>"));
        // Extended attributes
        assert!(xml.contains(r#"<ea id="0">"#));
        assert!(xml.contains("<name>user.note</name>"));
        assert!(xml.contains(r#"<ea id="1">"#));
        assert!(xml.contains("<name>user.empty</name>"));
        // Script interpreter detection
        assert!(xml.contains("<interpreter>/usr/bin/env</interpreter>"));
        assert!(xml.contains("<type>script</type>"));
        // XML escaping on symlink name and target
        assert!(xml.contains("<name>a&amp;b&lt;link&gt;</name>"));
        assert!(xml.contains(r#"<link type="broken">../target&amp;1&lt;2&gt;</link>"#));
        // Special filetypes
        assert!(xml.contains("<type>character special</type>"));
        assert!(xml.contains("<major>1</major>"));
        assert!(xml.contains("<minor>3</minor>"));
        assert!(xml.contains("<type>block special</type>"));
        assert!(xml.contains("<major>8</major>"));
        assert!(xml.contains("<type>fifo</type>"));
        assert!(xml.contains("<type>socket</type>"));
        // Latin-1 vs non-Latin-1 base64 filename
        assert!(xml.contains("<name>café.txt</name>"));
        let expected_b64 = encode_base64("日本語.txt".as_bytes());
        assert!(xml.contains(&format!(r#"<name enctype="base64">{expected_b64}</name>"#)));

        // Verify empty.dat has no <data> element.
        let empty_section = xml
            .split("<name>empty.dat</name>")
            .nth(1)
            .and_then(|s| s.split("</file>").next())
            .unwrap();
        assert!(!empty_section.contains("<data>"));
    }

    #[test]
    fn xar_partial_write_zero_pads_and_streaming_large_file() {
        // Test 1: Declared 100 bytes, write only 10 bytes -> remaining 90 zero-padded.
        let mut e = ArchiveEntry::new();
        e.set_pathname("padded.bin");
        e.set_mode(AE_IFREG | 0o644);
        e.set_size(100);

        let mut out = Vec::new();
        {
            let mut writer = ArchiveWriter::new();
            writer.set_format(Box::new(XarWriteFormat::new())).unwrap();
            writer.set_options(Some("xar:compression=none")).unwrap();
            writer.set_bytes_in_last_block(1).unwrap();
            writer.open_writer(&mut out).unwrap();
            writer.write_header(&e).unwrap();
            assert_eq!(writer.write_data(b"0123456789").unwrap(), 10);
            writer.finish_entry().unwrap();
            writer.close().unwrap();
        }
        let parsed = parse_xar_container(&out);
        let mut expected = b"0123456789".to_vec();
        expected.resize(100, 0);
        // SHA-1 TOC checksum is 20 bytes at heap[0..20], file data is at heap[20..120].
        assert_eq!(&parsed.heap[20..], expected.as_slice());

        // Test 2: Large multi-chunk streaming payload (> 256 KiB) written in 137-byte chunks.
        let large: Vec<u8> = (0..300_000usize)
            .map(|i| ((i.wrapping_mul(37) ^ (i >> 4)) & 0xFF) as u8)
            .collect();
        let mut e2 = ArchiveEntry::new();
        e2.set_pathname("large.bin");
        e2.set_mode(AE_IFREG | 0o644);
        e2.set_size(large.len() as i64);

        let mut out2 = Vec::new();
        {
            let mut writer = ArchiveWriter::new();
            writer.set_format(Box::new(XarWriteFormat::new())).unwrap();
            writer.set_bytes_in_last_block(1).unwrap();
            writer.open_writer(&mut out2).unwrap();
            writer.write_header(&e2).unwrap();
            for chunk in large.chunks(137) {
                assert_eq!(writer.write_data(chunk).unwrap(), chunk.len());
            }
            writer.finish_entry().unwrap();
            writer.close().unwrap();
        }
        let parsed2 = parse_xar_container(&out2);
        let decompressed = zlib_decompress(&parsed2.heap[20..], Some(large.len() + 64)).unwrap();
        assert_eq!(decompressed, large);
    }

    #[test]
    fn xar_path_normalization_and_error_cases() {
        assert_eq!(
            normalize_xar_path(b"///./../a//b/./c/../d/"),
            (b"a/b".to_vec(), b"d".to_vec())
        );
        assert_eq!(normalize_xar_path(b"a/../b"), (Vec::new(), b"b".to_vec()));
        assert_eq!(normalize_xar_path(b"."), (Vec::new(), Vec::new()));
        assert_eq!(normalize_xar_path(b"/"), (Vec::new(), Vec::new()));
        assert_eq!(normalize_xar_path(b"../.."), (Vec::new(), Vec::new()));

        // Conflicting duplicate filetypes must return ARCHIVE_FAILED.
        let mut out = Vec::new();
        let mut writer = ArchiveWriter::new();
        writer.set_format(Box::new(XarWriteFormat::new())).unwrap();
        writer.set_bytes_in_last_block(1).unwrap();
        writer.open_writer(&mut out).unwrap();

        let mut file_e = ArchiveEntry::new();
        file_e.set_pathname("conflict");
        file_e.set_mode(AE_IFREG | 0o644);
        file_e.set_size(0);
        writer.write_header(&file_e).unwrap();
        writer.finish_entry().unwrap();

        let mut dir_e = ArchiveEntry::new();
        dir_e.set_pathname("conflict");
        dir_e.set_mode(AE_IFDIR | 0o755);
        let err = writer.write_header(&dir_e).unwrap_err();
        assert_eq!(err.status(), ArchiveStatus::Failed);
        assert!(err.message().contains("duplicate entries"));

        // Inserting under a non-directory parent must return ARCHIVE_FAILED.
        let mut child_e = ArchiveEntry::new();
        child_e.set_pathname("conflict/child.txt");
        child_e.set_mode(AE_IFREG | 0o644);
        child_e.set_size(0);
        let err2 = writer.write_header(&child_e).unwrap_err();
        assert_eq!(err2.status(), ArchiveStatus::Failed);
        assert!(err2.message().contains("is not directory"));

        writer.close().unwrap();
    }

    #[test]
    fn xar_script_interpreter_detection() {
        assert_eq!(
            detect_script_interpreter(b"#!/bin/sh\necho hi"),
            Some("/bin/sh".to_owned())
        );
        assert_eq!(
            detect_script_interpreter(b"#! /usr/bin/python3 -u\n"),
            Some("/usr/bin/python3".to_owned())
        );
        assert_eq!(detect_script_interpreter(b"#!"), None);
        assert_eq!(detect_script_interpreter(b"plain text"), None);
    }

    #[test]
    fn xar_base64_and_latin1_helpers() {
        assert!(is_utf8_latin1(b"hello.txt"));
        assert!(is_utf8_latin1("café\u{00FF}".as_bytes()));
        assert!(!is_utf8_latin1("日本語".as_bytes()));
        assert!(!is_utf8_latin1(&[0xFF, 0xFE]));

        assert_eq!(encode_base64(b""), "");
        assert_eq!(encode_base64(b"f"), "Zg==");
        assert_eq!(encode_base64(b"fo"), "Zm8=");
        assert_eq!(encode_base64(b"foo"), "Zm9v");
        assert_eq!(encode_base64(b"foobar"), "Zm9vYmFy");
    }

    #[test]
    fn xar_duplicate_regular_file_overwrites_without_false_hardlink() {
        let mut e1 = ArchiveEntry::new();
        e1.set_pathname("dup.txt");
        e1.set_mode(AE_IFREG | 0o644);
        e1.set_size(5);

        let mut e2 = ArchiveEntry::new();
        e2.set_pathname("dup.txt");
        e2.set_mode(AE_IFREG | 0o600);
        e2.set_size(7);

        let archive = write_xar(
            Some("xar:compression=none,xar:toc-checksum=sha256,xar:checksum=md5"),
            Some(1_700_000_000),
            vec![(e1, b"first".to_vec()), (e2, b"updated".to_vec())],
        );
        let parsed = parse_xar_container(&archive);
        assert_eq!(parsed.toc_alg, 3); // SHA-256 TOC checksum
        assert_eq!(
            &parsed.heap[..32],
            sha256(&parsed.toc_compressed).as_slice()
        );
        assert!(parsed.toc_xml.contains("<type>file</type>"));
        assert!(!parsed.toc_xml.contains("hardlink"));
        assert!(parsed.toc_xml.contains("<mode>0600</mode>"));
        assert!(parsed.toc_xml.contains(r#"style="md5""#));

        // Verify the second entry's offset/length points to "updated".
        let data_section = parsed
            .toc_xml
            .split("<data>")
            .nth(1)
            .and_then(|s| s.split("</data>").next())
            .unwrap();
        let offset: usize = extract_tag_text(data_section, "offset")
            .unwrap()
            .parse()
            .unwrap();
        let length: usize = extract_tag_text(data_section, "length")
            .unwrap()
            .parse()
            .unwrap();
        assert_eq!(&parsed.heap[offset..offset + length], b"updated");
        assert_eq!(
            extract_tag_text(data_section, "extracted-checksum").unwrap(),
            libarchive_crypto::to_hex_lower(&md5(b"updated"))
        );
    }

    #[test]
    fn xar_xattr_heap_decompression_and_checksums_across_codecs() {
        let ea_val = b"\x00binary\xffxattr-payload-repeated-repeated-repeated!".to_vec();
        for comp in ["none", "gzip", "bzip2", "lzma", "xz"] {
            let mut e = ArchiveEntry::new();
            e.set_pathname("with_ea.txt");
            e.set_mode(AE_IFREG | 0o644);
            e.set_size(4);
            e.xattr_add_entry(b"user.bin", &ea_val);

            let opts =
                format!("xar:compression={comp},xar:compression-level=1,xar:checksum=sha256");
            let archive = write_xar(
                Some(&opts),
                Some(1_700_000_000),
                vec![(e, b"body".to_vec())],
            );
            let parsed = parse_xar_container(&archive);

            let ea_section = parsed
                .toc_xml
                .split(r#"<ea id="0">"#)
                .nth(1)
                .and_then(|s| s.split("</ea>").next())
                .expect("<ea id=0> missing");
            let offset: usize = extract_tag_text(ea_section, "offset")
                .unwrap()
                .parse()
                .unwrap();
            let length: usize = extract_tag_text(ea_section, "length")
                .unwrap()
                .parse()
                .unwrap();
            let size: usize = extract_tag_text(ea_section, "size")
                .unwrap()
                .parse()
                .unwrap();
            assert_eq!(size, ea_val.len());

            let raw_ea = &parsed.heap[offset..offset + length];
            let dec_ea = match comp {
                "none" => raw_ea.to_vec(),
                "gzip" => zlib_decompress(raw_ea, Some(ea_val.len() + 64)).unwrap(),
                "bzip2" => bzip2_decompress(raw_ea, Some(ea_val.len() + 64)).unwrap(),
                "lzma" => decompress_filter(FilterCode::Lzma, raw_ea),
                "xz" => decompress_filter(FilterCode::Xz, raw_ea),
                _ => unreachable!(),
            };
            assert_eq!(dec_ea, ea_val, "xattr decode mismatch for {comp}");
            assert_eq!(
                extract_tag_text(ea_section, "archived-checksum").unwrap(),
                libarchive_crypto::to_hex_lower(&sha256(raw_ea))
            );
            assert_eq!(
                extract_tag_text(ea_section, "extracted-checksum").unwrap(),
                libarchive_crypto::to_hex_lower(&sha256(&ea_val))
            );
        }
    }

    #[test]
    fn xar_deep_directory_tree_iterative_toc_generation() {
        let mut path = String::new();
        for i in 0..128 {
            if i > 0 {
                path.push('/');
            }
            path.push_str(&format!("d{i}"));
        }
        path.push_str("/leaf.txt");

        let mut e = ArchiveEntry::new();
        e.set_pathname(&path);
        e.set_mode(AE_IFREG | 0o644);
        e.set_size(4);

        let archive = write_xar(None, Some(1_700_000_000), vec![(e, b"leaf".to_vec())]);
        let parsed = parse_xar_container(&archive);
        assert!(parsed.toc_xml.contains("<name>d0</name>"));
        assert!(parsed.toc_xml.contains("<name>d127</name>"));
        assert!(parsed.toc_xml.contains("<name>leaf.txt</name>"));
    }

    #[test]
    fn xar_xml_declaration_and_cleanup() {
        let mut e = ArchiveEntry::new();
        e.set_pathname("hello.txt");
        e.set_mode(AE_IFREG | 0o644);
        e.set_size(5);

        let archive = write_xar(None, Some(1_700_000_000), vec![(e, b"hello".to_vec())]);
        let parsed = parse_xar_container(&archive);
        assert!(
            parsed
                .toc_xml
                .starts_with("<?xml version=\"1.0\" encoding=\"UTF-8\"?>"),
            "unexpected XML header:\n{}",
            parsed.toc_xml
        );

        let mut fmt = XarWriteFormat::new();
        fmt.cleanup().unwrap();
        assert_eq!(fmt.files.len(), 1);
    }
}
