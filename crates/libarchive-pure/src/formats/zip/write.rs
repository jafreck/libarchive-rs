//! Streaming ZIP and ZIP64 archive writer (`#![forbid(unsafe_code)]`).
//!
//! Mirrors `libarchive/archive_write_set_format_zip.c` in 100% safe Rust:
//! - Compression methods: Store (0), Deflate (8, levels 0..=9), Bzip2 (12),
//!   LZMA1 (14 with 9-byte ZIP LZMA header and EOPM), Zstd (93), and XZ (95,
//!   check type None).
//! - Encryption: Traditional PKWARE ZipCrypto (`traditional` / `zipcrypt` /
//!   `ZipCrypt` / `1`) and WinZip AES-128 / AES-256 (`aes128` / `aes256`,
//!   automatic AE-2 for known size < 20 bytes and AE-1 otherwise, with 10-byte
//!   HMAC-SHA1 authentication codes).
//! - Streaming data descriptors (`PK\x07\x08`, 16-byte standard and 24-byte
//!   ZIP64), ZIP64 Extended Information extra fields, ZIP64 End of Central
//!   Directory & Locator records, and `zip64` / `!zip64` options.
//! - Extra fields: Info-ZIP Unix `ux` (`0x7875`, UID/GID), Extended Timestamp
//!   `UT` (`0x5455`, mtime/atime/ctime in local header, mtime-only in central
//!   directory), WinZip AES (`0x9901`), ZIP64 (`0x0001`), and experimental
//!   `xl` (`0x6c78`, external attributes in local header for streamable
//!   readers).
//! - Options: `compression`, `compression-level`, `threads`, `encryption`,
//!   `experimental`, `fakecrc32`, `zip64`, and `hdrcharset`.

use std::borrow::Cow;
use std::io::{self, Cursor, Write};
use std::sync::{Arc, Mutex};

use crate::core::codes::FormatCode;
use crate::core::endian::{le16dec, le16enc, le32enc, le64enc};
use crate::core::error::{
    ArchiveError, ArchiveResult, ArchiveStatus, ARCHIVE_ERRNO_FILE_FORMAT, ARCHIVE_ERRNO_MISC,
};
use crate::core::options::OptionOutcome;
use crate::core::string::{default_locale_charset, StringConv};
use crate::core::time::unix_to_dos;
use crate::crypto::crc32::crc32_update;
use crate::crypto::cryptor::{
    AesCtr, WinZipAesKeys, WinZipAesStrength, ZipCrypto, ZIPCRYPTO_HEADER_SIZE,
};
use crate::crypto::hmac::{HmacSha1, WINZIP_AUTH_CODE_LEN};
use crate::crypto::random::archive_random;
use crate::engine::write::{
    option_header_charset, ArchiveWriter, WriteContext, WriteFormat, WriteFormatFactory,
};
use crate::entry::entry::{ArchiveEntry, AE_IFDIR, AE_IFLNK, AE_IFREG};
use crate::filters::bzip2::Bzip2Encoder;
use crate::filters::gzip::DeflateState;
use crate::filters::xz::RawLzma1Encoder;
use crate::filters::zstd::ZSTD_MAGIC_BYTES;
use lzma_rust2::{CheckType, XzOptions, XzWriter};
use ruzstd::encoding::{CompressionLevel, FrameCompressor, MatchGeneratorDriver};

// ---------------------------------------------------------------------------
// Constants (matching libarchive/archive_write_set_format_zip.c)
// ---------------------------------------------------------------------------

/// General purpose bit flags.
const ZIP_ENTRY_FLAG_ENCRYPTED: u16 = 1 << 0;
const ZIP_ENTRY_FLAG_LZMA_EOPM: u16 = 1 << 1;
const ZIP_ENTRY_FLAG_DEFLATE_MAX: u16 = 1 << 1; // levels 8 & 9
const ZIP_ENTRY_FLAG_DEFLATE_FAST: u16 = 1 << 2; // levels 3 & 4
const ZIP_ENTRY_FLAG_DEFLATE_SUPER_FAST: u16 = (1 << 1) | (1 << 2); // levels 1 & 2
const ZIP_ENTRY_FLAG_LENGTH_AT_END: u16 = 1 << 3;
const ZIP_ENTRY_FLAG_UTF8_NAME: u16 = 1 << 11;

/// ZIP 32-bit field ceiling (`0xffff_ffff`).
const ZIP_4GB_MAX: u64 = 0xffff_ffff;
/// Threshold above which compressed entries proactively request ZIP64 (4.5).
const ZIP_4GB_MAX_UNCOMPRESSED: u64 = 0xff00_0000;

/// WinZip AES compression method code stored in headers when AES is active.
const WINZIP_AES_ENCRYPTION: u16 = 99;
/// WinZip AES-128 salt (8) + password verifier (2) bytes.
const WINZIP_AES128_HEADER_SIZE: u64 = 8 + 2;
/// WinZip AES-256 salt (16) + password verifier (2) bytes.
const WINZIP_AES256_HEADER_SIZE: u64 = 16 + 2;
/// WinZip AES vendor version AE-1 (stores CRC-32).
const AES_VENDOR_AE_1: u16 = 0x0001;
/// WinZip AES vendor version AE-2 (omits CRC-32; used for known size < 20).
const AES_VENDOR_AE_2: u16 = 0x0002;

/// Writer behavior flags.
const ZIP_FLAG_AVOID_ZIP64: u32 = 1 << 0;
const ZIP_FLAG_FORCE_ZIP64: u32 = 1 << 1;
const ZIP_FLAG_EXPERIMENT_XL: u32 = 1 << 2;

/// Working buffer size for streaming compression and encryption (64 KiB, O(1) memory).
const WORK_BUF_SIZE: usize = 64 * 1024;

/// RFC 8878 maximum Zstandard block size (128 KiB), matching `ruzstd`'s window size.
const ZSTD_MAX_BLOCK_SIZE: usize = 128 * 1024;
/// RFC 8878 Frame Header Descriptor for a streaming frame without content checksum
/// (`Single_Segment = 0`, `Content_Checksum = 0`, `Dictionary_ID = 0`, `FCS = 0`).
const ZSTD_FHD_STREAMING_NO_CHECKSUM: u8 = 0x00;
/// RFC 8878 Window_Descriptor for a 128 KiB window (`Exponent = 7, Mantissa = 0`).
const ZSTD_WINDOW_DESC_128K: u8 = 0x38;
/// RFC 8878 3-byte empty final Raw block (`Last_Block = 1, Raw = 0, Size = 0`).
const ZSTD_EMPTY_FINAL_BLOCK: [u8; 3] = [0x01, 0x00, 0x00];

/// ZIP record signatures.
const SIG_LOCAL_HEADER: &[u8; 4] = b"PK\x03\x04";
const SIG_CENTRAL_DIR: &[u8; 4] = b"PK\x01\x02";
const SIG_DATA_DESC: &[u8; 4] = b"PK\x07\x08";
const SIG_ZIP64_EOCD: &[u8; 4] = b"PK\x06\x06";
const SIG_ZIP64_LOCATOR: &[u8; 4] = b"PK\x06\x07";
const SIG_EOCD: &[u8; 4] = b"PK\x05\x06";

/// Errno used for overlong pathnames.
const ERRNO_NAMETOOLONG: i32 = ARCHIVE_ERRNO_MISC;

// ---------------------------------------------------------------------------
// Compression and Encryption enums
// ---------------------------------------------------------------------------

/// ZIP compression method selection (`enum compression` in `archive_write_set_format_zip.c`).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ZipCompression {
    /// Automatically choose default compression (`Deflate`).
    #[default]
    Unspecified,
    /// Uncompressed (`0`).
    Store,
    /// Raw DEFLATE (`8`).
    Deflate,
    /// Bzip2 (`12`).
    Bzip2,
    /// LZMA1 (`14`).
    Lzma,
    /// Zstandard (`93`).
    Zstd,
    /// XZ (`95`).
    Xz,
}

impl ZipCompression {
    /// Resolve `Unspecified` to the default compression method (`Deflate`).
    #[inline]
    const fn resolve(self) -> Self {
        match self {
            Self::Unspecified => Self::Deflate,
            other => other,
        }
    }

    /// PKWARE ZIP compression method code.
    #[inline]
    const fn method_code(self) -> u16 {
        match self {
            Self::Store => 0,
            Self::Deflate | Self::Unspecified => 8,
            Self::Bzip2 => 12,
            Self::Lzma => 14,
            Self::Zstd => 93,
            Self::Xz => 95,
        }
    }
}

/// ZIP encryption scheme selection (`enum encryption` in `archive_write_set_format_zip.c`).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ZipEncryption {
    /// No encryption.
    #[default]
    None,
    /// Traditional PKWARE ZipCrypto stream cipher.
    Traditional,
    /// WinZip AES-128 CTR + HMAC-SHA1.
    WinZipAes128,
    /// WinZip AES-256 CTR + HMAC-SHA1.
    WinZipAes256,
}

impl ZipEncryption {
    #[inline]
    const fn is_winzip_aes(self) -> bool {
        matches!(self, Self::WinZipAes128 | Self::WinZipAes256)
    }

    #[inline]
    const fn winzip_strength(self) -> Option<WinZipAesStrength> {
        match self {
            Self::WinZipAes128 => Some(WinZipAesStrength::Aes128),
            Self::WinZipAes256 => Some(WinZipAesStrength::Aes256),
            Self::None | Self::Traditional => None,
        }
    }
}

// ---------------------------------------------------------------------------
// Streaming staging buffer & active entry encoder/encryptor
// ---------------------------------------------------------------------------

/// Bounded O(1)-memory staging buffer passed into streaming `io::Write`
/// compressors (`Bzip2Encoder`, `RawLzma1Encoder`, `XzWriter`, `ZstdEncoder`)
/// and drained on every `write_data` / `finish_entry` call.
#[derive(Debug, Default, Clone)]
struct SharedSinkBuf {
    inner: Arc<Mutex<Vec<u8>>>,
}

impl SharedSinkBuf {
    fn with_capacity(cap: usize) -> Self {
        Self {
            inner: Arc::new(Mutex::new(Vec::with_capacity(cap))),
        }
    }

    fn drain_into(&self, dst: &mut Vec<u8>) -> ArchiveResult<()> {
        dst.clear();
        let mut guard = self.inner.lock().map_err(|_| {
            ArchiveError::fatal(ARCHIVE_ERRNO_MISC, "ZIP compressor buffer lock poisoned")
        })?;
        std::mem::swap(&mut *guard, dst);
        Ok(())
    }
}

impl Write for SharedSinkBuf {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| io::Error::other("ZIP compressor buffer lock poisoned"))?;
        guard.extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Streaming O(1)-memory single-frame RFC 8878 Zstandard encoder for ZIP method 93.
///
/// Emits a single multi-block RFC 8878 Zstandard frame per ZIP entry (matching
/// `ZSTD_compressStream` / `ZSTD_endStream` in C libarchive) so streamable ZIP
/// readers that stop at the first frame boundary under `ZIP_LENGTH_AT_END` can
/// decode entries of arbitrary size cleanly.
struct SingleFrameZstdEncoder {
    compressor: FrameCompressor<Cursor<Vec<u8>>, Vec<u8>, MatchGeneratorDriver>,
    pending: Vec<u8>,
    scratch: Vec<u8>,
    header_written: bool,
    finished: bool,
}

impl SingleFrameZstdEncoder {
    fn new() -> Self {
        Self {
            compressor: FrameCompressor::new(CompressionLevel::Fastest),
            pending: Vec::with_capacity(WORK_BUF_SIZE),
            scratch: Vec::new(),
            header_written: false,
            finished: false,
        }
    }

    /// Encode `self.pending` (at most `ZSTD_MAX_BLOCK_SIZE` bytes) as one
    /// self-contained RFC 8878 block, prepending the 6-byte streaming frame
    /// header on the first emitted block and returning the mutable byte slice
    /// to encrypt/write out.
    fn encode_pending_block(&mut self, is_last: bool) -> ArchiveResult<&mut [u8]> {
        if self.pending.is_empty() {
            self.scratch.clear();
            if !self.header_written {
                self.scratch.extend_from_slice(&ZSTD_MAGIC_BYTES);
                self.scratch.push(ZSTD_FHD_STREAMING_NO_CHECKSUM);
                self.scratch.push(ZSTD_WINDOW_DESC_128K);
                self.header_written = true;
            }
            if is_last {
                self.scratch.extend_from_slice(&ZSTD_EMPTY_FINAL_BLOCK);
            }
            return Ok(&mut self.scratch[..]);
        }

        let src = std::mem::take(&mut self.pending);
        let mut dst = std::mem::take(&mut self.scratch);
        dst.clear();

        self.compressor.set_source(Cursor::new(src));
        self.compressor.set_drain(dst);
        self.compressor.compress();

        if let Some(cursor) = self.compressor.take_source() {
            let mut reused_src = cursor.into_inner();
            reused_src.clear();
            self.pending = reused_src;
        }
        let compressed = self.compressor.take_drain().ok_or_else(|| {
            ArchiveError::fatal(ARCHIVE_ERRNO_MISC, "Internal error finalizing zstd block")
        })?;
        self.scratch = compressed;

        // `FrameCompressor::compress` emits:
        //   [0..4] ZSTD_MAGIC_BYTES
        //   [4]    FHD (0x04 with `hash` feature or 0x00 without; single_segment=0, fcs=0, dict=0)
        //   [5]    Window_Descriptor (0x38 = 128 KiB)
        //   [6..9] 3-byte Block_Header (bit 0 = Last_Block, bits 1..=2 = Block_Type, bits 3..=23 = Size)
        //   [9..]  Block payload (followed by optional empty last block and/or 4-byte checksum)
        if self.scratch.len() < 9
            || self.scratch[0..4] != ZSTD_MAGIC_BYTES
            || (self.scratch[4] & !0x04) != 0x00
            || self.scratch[5] != ZSTD_WINDOW_DESC_128K
        {
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_MISC,
                "Unexpected zstd frame header layout",
            ));
        }

        let hdr_u24 = u32::from(self.scratch[6])
            | (u32::from(self.scratch[7]) << 8)
            | (u32::from(self.scratch[8]) << 16);
        let block_type = (hdr_u24 >> 1) & 0x03;
        let block_size = (hdr_u24 >> 3) as usize;
        let payload_len = match block_type {
            0 | 2 => block_size, // Raw or Compressed block
            1 => 1,              // RLE block (single repeated byte)
            _ => {
                return Err(ArchiveError::fatal(
                    ARCHIVE_ERRNO_MISC,
                    "Invalid reserved zstd block type",
                ));
            }
        };
        let block_end = 9usize
            .checked_add(payload_len)
            .ok_or_else(|| ArchiveError::fatal(ARCHIVE_ERRNO_MISC, "Zstd block length overflow"))?;
        if block_end > self.scratch.len() {
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_MISC,
                "Truncated zstd block payload",
            ));
        }

        // Patch the Last_Block bit (bit 0 of the 3-byte block header).
        if is_last {
            self.scratch[6] |= 0x01;
        } else {
            self.scratch[6] &= !0x01;
        }

        let start = if !self.header_written {
            // Clear Content_Checksum_flag so no 4-byte trailer is expected at frame end
            // (matching C libarchive's ZSTD_initCStream default; ZIP verifies CRC-32/HMAC).
            self.scratch[4] = ZSTD_FHD_STREAMING_NO_CHECKSUM;
            self.header_written = true;
            0
        } else {
            6
        };

        Ok(&mut self.scratch[start..block_end])
    }

    fn write_slice<F>(&mut self, mut data: &[u8], mut emit: F) -> ArchiveResult<()>
    where
        F: FnMut(&mut [u8]) -> ArchiveResult<()>,
    {
        if self.finished {
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_MISC,
                "Zstd encoder already finished",
            ));
        }
        while !data.is_empty() {
            // Only emit a non-final block when `pending` is full AND more bytes
            // are still arriving, so exact 128 KiB multiples end cleanly in
            // `finish()` without an extra empty block.
            if self.pending.len() >= ZSTD_MAX_BLOCK_SIZE {
                let block = self.encode_pending_block(false)?;
                emit(block)?;
            }
            let space = ZSTD_MAX_BLOCK_SIZE - self.pending.len();
            let take = data.len().min(space);
            self.pending.extend_from_slice(&data[..take]);
            data = &data[take..];
        }
        Ok(())
    }

    fn finish<F>(&mut self, mut emit: F) -> ArchiveResult<()>
    where
        F: FnMut(&mut [u8]) -> ArchiveResult<()>,
    {
        if self.finished {
            return Ok(());
        }
        self.finished = true;
        let block = self.encode_pending_block(true)?;
        if !block.is_empty() {
            emit(block)?;
        }
        Ok(())
    }
}

/// Active per-entry compressor state.
enum EntryEncoder {
    None,
    Store,
    Deflate(DeflateState),
    Bzip2 {
        encoder: Box<Bzip2Encoder<SharedSinkBuf>>,
        sink: SharedSinkBuf,
    },
    Lzma {
        encoder: Box<RawLzma1Encoder<SharedSinkBuf>>,
        sink: SharedSinkBuf,
        header: [u8; 9],
        header_written: bool,
    },
    Xz {
        encoder: Box<XzWriter<SharedSinkBuf>>,
        sink: SharedSinkBuf,
    },
    Zstd(Box<SingleFrameZstdEncoder>),
}

/// Active per-entry encryptor state (initialized lazily on first payload byte
/// or at `finish_entry` for encrypted entries).
enum EntryEncryptor {
    None,
    Traditional(ZipCrypto),
    WinZipAes {
        cipher: Box<AesCtr>,
        hmac: Box<HmacSha1>,
    },
}

impl EntryEncryptor {
    #[inline]
    const fn is_none(&self) -> bool {
        matches!(self, Self::None)
    }

    #[inline]
    const fn is_winzip_aes(&self) -> bool {
        matches!(self, Self::WinZipAes { .. })
    }
}

// ---------------------------------------------------------------------------
// Helper functions
// ---------------------------------------------------------------------------

#[inline]
fn is_all_ascii(bytes: &[u8]) -> bool {
    bytes.iter().all(|&b| b <= 127)
}

#[inline]
fn min_version_needed(current: &mut u16, required: u16) {
    if *current < required {
        *current = required;
    }
}

#[inline]
fn checked_add_u64(a: u64, b: u64) -> ArchiveResult<u64> {
    a.checked_add(b)
        .ok_or_else(|| ArchiveError::fatal(ARCHIVE_ERRNO_MISC, "ZIP archive size overflow"))
}

fn parse_u32_decimal(val: &str) -> Option<u32> {
    if val.is_empty() || !val.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    val.parse::<u32>().ok()
}

// ---------------------------------------------------------------------------
// ZipWriteFormat
// ---------------------------------------------------------------------------

/// Streaming ZIP and ZIP64 [`WriteFormat`] implementation.
pub struct ZipWriteFormat {
    // Per-entry state
    entry_offset: u64,
    entry_compressed_size: u64,
    entry_uncompressed_size: u64,
    entry_compressed_written: u64,
    entry_uncompressed_written: u64,
    entry_uncompressed_limit: u64,
    entry: Option<ArchiveEntry>,
    entry_crc32: u32,
    entry_compression: ZipCompression,
    entry_encryption: ZipEncryption,
    entry_flags: u16,
    trad_chkdat: u8,
    aes_vendor: u16,
    encoder: EntryEncoder,
    encryptor: EntryEncryptor,

    // Central directory accumulation
    central_directory: Vec<u8>,
    central_directory_entries: u64,
    current_cd_header_offset: Option<usize>,
    current_cd_extra_offset: usize,

    // Overall stream position
    written_bytes: u64,

    // Options
    opt_sconv: Option<StringConv>,
    requested_compression: ZipCompression,
    compression_level: u8,
    encryption_type: ZipEncryption,
    threads: u16,
    flags: u32,
    fake_crc32: bool,

    // Reusable O(1) working buffers
    work_buf: Vec<u8>,
    drain_buf: Vec<u8>,
}

impl std::fmt::Debug for ZipWriteFormat {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ZipWriteFormat")
            .field("requested_compression", &self.requested_compression)
            .field("compression_level", &self.compression_level)
            .field("encryption_type", &self.encryption_type)
            .field("threads", &self.threads)
            .field("flags", &self.flags)
            .field("written_bytes", &self.written_bytes)
            .field("central_directory_entries", &self.central_directory_entries)
            .finish_non_exhaustive()
    }
}

impl Default for ZipWriteFormat {
    fn default() -> Self {
        Self::new()
    }
}

impl ZipWriteFormat {
    /// Construct a new ZIP / ZIP64 writer with libarchive defaults
    /// (`compression = deflate`, `compression-level = 6`, `threads = 1`).
    #[must_use]
    pub fn new() -> Self {
        Self {
            entry_offset: 0,
            entry_compressed_size: 0,
            entry_uncompressed_size: 0,
            entry_compressed_written: 0,
            entry_uncompressed_written: 0,
            entry_uncompressed_limit: 0,
            entry: None,
            entry_crc32: 0,
            entry_compression: ZipCompression::Unspecified,
            entry_encryption: ZipEncryption::None,
            entry_flags: 0,
            trad_chkdat: 0,
            aes_vendor: 0,
            encoder: EntryEncoder::None,
            encryptor: EntryEncryptor::None,
            central_directory: Vec::new(),
            central_directory_entries: 0,
            current_cd_header_offset: None,
            current_cd_extra_offset: 0,
            written_bytes: 0,
            opt_sconv: None,
            requested_compression: ZipCompression::Unspecified,
            compression_level: 6,
            encryption_type: ZipEncryption::None,
            threads: 1,
            flags: 0,
            fake_crc32: false,
            work_buf: vec![0u8; WORK_BUF_SIZE],
            drain_buf: Vec::new(),
        }
    }

    /// Select the compression method for subsequent regular-file entries.
    pub fn set_compression(&mut self, compression: ZipCompression) {
        self.requested_compression = compression;
    }

    /// Select the compression level (`0..=9`; `0` switches to `Store`).
    pub fn set_compression_level(&mut self, level: u8) {
        let lvl = level.min(9);
        self.compression_level = lvl;
        if lvl == 0 {
            self.requested_compression = ZipCompression::Store;
        } else if self.requested_compression == ZipCompression::Unspecified {
            self.requested_compression = ZipCompression::Deflate;
        }
    }

    /// Select the encryption scheme for subsequent regular-file entries.
    pub fn set_encryption(&mut self, encryption: ZipEncryption) {
        self.encryption_type = encryption;
    }

    /// Compute CRC-32 respecting the `fakecrc32` test option.
    #[inline]
    fn compute_crc32(&self, crc: u32, data: &[u8]) -> u32 {
        if self.fake_crc32 {
            0
        } else {
            crc32_update(crc, data)
        }
    }

    /// Write raw bytes to the output pipeline and advance `written_bytes`.
    fn write_raw(&mut self, ctx: &mut WriteContext<'_>, data: &[u8]) -> ArchiveResult<()> {
        if data.is_empty() {
            return Ok(());
        }
        ctx.write_output(data)?;
        self.written_bytes = checked_add_u64(self.written_bytes, data.len() as u64)?;
        Ok(())
    }

    /// Lazily initialize the active entry's encryptor and emit its encryption
    /// header (12-byte ZipCrypto header or WinZip AES salt + 2-byte verifier).
    fn ensure_encryption_initialized(&mut self, ctx: &mut WriteContext<'_>) -> ArchiveResult<()> {
        if (self.entry_flags & ZIP_ENTRY_FLAG_ENCRYPTED) == 0 || !self.encryptor.is_none() {
            return Ok(());
        }

        match self.entry_encryption {
            ZipEncryption::None => Ok(()),
            ZipEncryption::Traditional => self.init_traditional_encryption(ctx),
            ZipEncryption::WinZipAes128 | ZipEncryption::WinZipAes256 => {
                self.init_winzip_aes_encryption(ctx)
            }
        }
    }

    fn init_traditional_encryption(&mut self, ctx: &mut WriteContext<'_>) -> ArchiveResult<()> {
        let passphrase = ctx
            .passphrase()
            .ok_or_else(|| ArchiveError::failed(ARCHIVE_ERRNO_MISC, "Encryption needs passphrase"))?
            .as_bytes()
            .to_vec();

        let mut prefix = [0u8; ZIPCRYPTO_HEADER_SIZE - 1];
        archive_random(&mut prefix).map_err(|_| {
            ArchiveError::fatal(
                ARCHIVE_ERRNO_MISC,
                "Can't generate random number for encryption",
            )
        })?;

        let mut cipher = ZipCrypto::new(&passphrase);
        let encrypted_hdr = cipher.encrypt_header(prefix, self.trad_chkdat);
        self.write_raw(ctx, &encrypted_hdr)?;
        self.entry_compressed_written =
            checked_add_u64(self.entry_compressed_written, encrypted_hdr.len() as u64)?;
        self.encryptor = EntryEncryptor::Traditional(cipher);
        Ok(())
    }

    fn init_winzip_aes_encryption(&mut self, ctx: &mut WriteContext<'_>) -> ArchiveResult<()> {
        let strength = self.entry_encryption.winzip_strength().ok_or_else(|| {
            ArchiveError::fatal(ARCHIVE_ERRNO_MISC, "Invalid WinZip AES encryption mode")
        })?;

        let passphrase = ctx
            .passphrase()
            .ok_or_else(|| ArchiveError::failed(ARCHIVE_ERRNO_MISC, "Encryption needs passphrase"))?
            .as_bytes()
            .to_vec();

        let salt_len = strength.salt_len();
        let mut header_buf = [0u8; 16 + 2];
        archive_random(&mut header_buf[..salt_len]).map_err(|_| {
            ArchiveError::fatal(
                ARCHIVE_ERRNO_MISC,
                "Can't generate random number for encryption",
            )
        })?;

        let keys = WinZipAesKeys::derive(&passphrase, &header_buf[..salt_len], strength).map_err(
            |_| ArchiveError::failed(ARCHIVE_ERRNO_MISC, "Failed to process passphrase"),
        )?;

        let cipher = AesCtr::new(keys.encryption_key()).map_err(|_| {
            ArchiveError::failed(ARCHIVE_ERRNO_MISC, "Failed to initialize AES CTR mode")
        })?;
        let hmac = HmacSha1::new(keys.authentication_key());

        let verifier = keys.password_verifier();
        header_buf[salt_len] = verifier[0];
        header_buf[salt_len + 1] = verifier[1];
        let header_len = salt_len + 2;

        self.write_raw(ctx, &header_buf[..header_len])?;
        self.entry_compressed_written =
            checked_add_u64(self.entry_compressed_written, header_len as u64)?;
        self.encryptor = EntryEncryptor::WinZipAes {
            cipher: Box::new(cipher),
            hmac: Box::new(hmac),
        };
        Ok(())
    }

    /// Encrypt `chunk` in place (if encryption is active), update HMAC-SHA1
    /// (for WinZip AES), write it out, and update compressed/overall byte counts.
    fn emit_compressed_in_place(
        &mut self,
        ctx: &mut WriteContext<'_>,
        chunk: &mut [u8],
    ) -> ArchiveResult<()> {
        if chunk.is_empty() {
            return Ok(());
        }

        match &mut self.encryptor {
            EntryEncryptor::None => {}
            EntryEncryptor::Traditional(cipher) => {
                cipher.encrypt_in_place(chunk);
            }
            EntryEncryptor::WinZipAes { cipher, hmac } => {
                cipher.apply_keystream(chunk).map_err(|_| {
                    ArchiveError::failed(ARCHIVE_ERRNO_MISC, "Failed to encrypt file")
                })?;
                hmac.update(chunk);
            }
        }

        ctx.write_output(chunk)?;
        let len = chunk.len() as u64;
        self.entry_compressed_written = checked_add_u64(self.entry_compressed_written, len)?;
        self.written_bytes = checked_add_u64(self.written_bytes, len)?;
        Ok(())
    }

    /// Encrypt and emit immutable `src` bytes in bounded 64 KiB chunks.
    fn emit_compressed_slice(
        &mut self,
        ctx: &mut WriteContext<'_>,
        src: &[u8],
    ) -> ArchiveResult<()> {
        if src.is_empty() {
            return Ok(());
        }

        if self.encryptor.is_none() {
            ctx.write_output(src)?;
            let len = src.len() as u64;
            self.entry_compressed_written = checked_add_u64(self.entry_compressed_written, len)?;
            self.written_bytes = checked_add_u64(self.written_bytes, len)?;
            return Ok(());
        }

        let mut offset = 0usize;
        while offset < src.len() {
            let chunk_len = (src.len() - offset).min(self.work_buf.len());
            let mut work = std::mem::take(&mut self.work_buf);
            work[..chunk_len].copy_from_slice(&src[offset..offset + chunk_len]);
            let res = self.emit_compressed_in_place(ctx, &mut work[..chunk_len]);
            self.work_buf = work;
            res?;
            offset += chunk_len;
        }
        Ok(())
    }

    /// Drain bytes staged in `sink` and emit them through the active encryptor.
    fn drain_and_emit(
        &mut self,
        ctx: &mut WriteContext<'_>,
        sink: &SharedSinkBuf,
    ) -> ArchiveResult<()> {
        let mut drain = std::mem::take(&mut self.drain_buf);
        let drain_res = sink.drain_into(&mut drain);
        let emit_res = if drain_res.is_ok() && !drain.is_empty() {
            self.emit_compressed_in_place(ctx, &mut drain)
        } else {
            Ok(())
        };
        drain.clear();
        self.drain_buf = drain;
        drain_res?;
        emit_res
    }

    /// Convert and validate pathname (and symlink target if applicable) using
    /// `opt_sconv` if configured.
    fn convert_entry_strings(
        &self,
        ctx: &mut WriteContext<'_>,
        cloned: &mut ArchiveEntry,
        filetype: u32,
    ) -> ArchiveResult<(Vec<u8>, Option<Vec<u8>>, ArchiveStatus)> {
        let mut status = ArchiveStatus::Ok;

        let path_bytes = if let Some(ref sconv) = self.opt_sconv {
            let orig_mbs = cloned.pathname_bytes().map(<[u8]>::to_vec);
            let orig_display = orig_mbs
                .as_deref()
                .map(|b| String::from_utf8_lossy(b).into_owned())
                .or_else(|| cloned.pathname_lossy().map(Cow::into_owned));
            match cloned.pathname_l(Some(sconv)) {
                Ok(Some((converted, true))) => converted.to_vec(),
                Ok(Some((converted, false))) => {
                    if let Some(p_mbs) = orig_display {
                        ctx.set_error(
                            ARCHIVE_ERRNO_FILE_FORMAT,
                            format!(
                                "Can't translate pathname '{p_mbs}' to {}",
                                sconv.charset_name()
                            ),
                        );
                        status = ArchiveStatus::Warn;
                        if !converted.is_empty() {
                            converted.to_vec()
                        } else {
                            orig_mbs.unwrap_or_default()
                        }
                    } else {
                        return Err(ArchiveError::failed(
                            ARCHIVE_ERRNO_FILE_FORMAT,
                            format!("Can't translate pathname to {}", sconv.charset_name()),
                        ));
                    }
                }
                Ok(None) => Vec::new(),
                Err(err) if err.is_fatal() => return Err(err),
                Err(_) => {
                    if let Some(raw) = orig_mbs {
                        let p_mbs = String::from_utf8_lossy(&raw);
                        ctx.set_error(
                            ARCHIVE_ERRNO_FILE_FORMAT,
                            format!(
                                "Can't translate pathname '{p_mbs}' to {}",
                                sconv.charset_name()
                            ),
                        );
                        status = ArchiveStatus::Warn;
                        raw
                    } else {
                        return Err(ArchiveError::failed(
                            ARCHIVE_ERRNO_FILE_FORMAT,
                            format!("Can't translate pathname to {}", sconv.charset_name()),
                        ));
                    }
                }
            }
        } else {
            match cloned.pathname_l(None) {
                Ok(Some((bytes, _))) => bytes.to_vec(),
                Ok(None) => Vec::new(),
                Err(err) if err.is_fatal() => return Err(err),
                Err(_) => cloned
                    .pathname_bytes()
                    .map(<[u8]>::to_vec)
                    .unwrap_or_default(),
            }
        };

        let symlink_bytes = if filetype == AE_IFLNK {
            let converted = if let Some(ref sconv) = self.opt_sconv {
                match cloned.symlink_l(Some(sconv)) {
                    Ok(Some((bytes, true))) if !bytes.is_empty() => Some(bytes.to_vec()),
                    Ok(Some((bytes, false))) if !bytes.is_empty() => Some(bytes.to_vec()),
                    Err(err) if err.is_fatal() => return Err(err),
                    _ => cloned.symlink_bytes().map(<[u8]>::to_vec),
                }
            } else {
                match cloned.symlink_l(None) {
                    Ok(Some((bytes, _))) => Some(bytes.to_vec()),
                    Ok(None) => None,
                    Err(err) if err.is_fatal() => return Err(err),
                    Err(_) => cloned.symlink_bytes().map(<[u8]>::to_vec),
                }
            };
            converted
        } else {
            None
        };

        Ok((path_bytes, symlink_bytes, status))
    }

    /// Initialize the compressor for `self.entry_compression`.
    fn init_entry_encoder(&mut self) -> ArchiveResult<()> {
        self.encoder = match self.entry_compression {
            ZipCompression::Store => EntryEncoder::Store,
            ZipCompression::Deflate => {
                EntryEncoder::Deflate(DeflateState::new_raw(u32::from(self.compression_level)))
            }
            ZipCompression::Bzip2 => {
                let sink = SharedSinkBuf::with_capacity(WORK_BUF_SIZE);
                let encoder = Bzip2Encoder::new(sink.clone(), self.compression_level.max(1));
                EntryEncoder::Bzip2 {
                    encoder: Box::new(encoder),
                    sink,
                }
            }
            ZipCompression::Lzma => {
                let sink = SharedSinkBuf::with_capacity(WORK_BUF_SIZE);
                let encoder =
                    RawLzma1Encoder::new(sink.clone(), u32::from(self.compression_level), true)?;
                let props = encoder.props_bytes();
                // 9-byte ZIP LZMA header: [major, minor, props_len_lo, props_len_hi, props[0..5]]
                let header = [5, 6, 5, 0, props[0], props[1], props[2], props[3], props[4]];
                EntryEncoder::Lzma {
                    encoder: Box::new(encoder),
                    sink,
                    header,
                    header_written: false,
                }
            }
            ZipCompression::Xz => {
                let sink = SharedSinkBuf::with_capacity(WORK_BUF_SIZE);
                let mut opts = XzOptions::with_preset(u32::from(self.compression_level));
                // ZIP already carries CRC-32; match C libarchive's LZMA_CHECK_NONE.
                opts.set_check_sum_type(CheckType::None);
                let encoder = XzWriter::new(sink.clone(), opts).map_err(|err| {
                    ArchiveError::fatal(
                        ARCHIVE_ERRNO_MISC,
                        format!("Can't init xz compressor: {err}"),
                    )
                })?;
                EntryEncoder::Xz {
                    encoder: Box::new(encoder),
                    sink,
                }
            }
            ZipCompression::Zstd => EntryEncoder::Zstd(Box::new(SingleFrameZstdEncoder::new())),
            ZipCompression::Unspecified => {
                return Err(ArchiveError::fatal(
                    ARCHIVE_ERRNO_MISC,
                    "Invalid ZIP compression type",
                ));
            }
        };
        Ok(())
    }

    /// Returns `true` if WinZip AES-2 (no CRC-32) is active for the current entry.
    #[inline]
    fn omit_crc32(&self) -> bool {
        self.encryptor.is_winzip_aes() && self.aes_vendor == AES_VENDOR_AE_2
    }
}

impl WriteFormat for ZipWriteFormat {
    fn name(&self) -> &str {
        "zip"
    }

    fn format_code(&self) -> FormatCode {
        FormatCode::ZIP
    }

    fn format_display_name(&self) -> Cow<'static, str> {
        Cow::Borrowed("ZIP")
    }

    fn set_option(&mut self, key: &str, value: Option<&str>) -> ArchiveResult<OptionOutcome> {
        match key {
            "compression" => {
                let Some(val) = value.filter(|v| !v.is_empty()) else {
                    return Err(ArchiveError::failed(
                        ARCHIVE_ERRNO_MISC,
                        "zip: compression option needs a compression name",
                    ));
                };
                match val {
                    "deflate" => {
                        self.requested_compression = ZipCompression::Deflate;
                        Ok(OptionOutcome::Ok)
                    }
                    "store" => {
                        self.requested_compression = ZipCompression::Store;
                        Ok(OptionOutcome::Ok)
                    }
                    "bzip2" => {
                        self.requested_compression = ZipCompression::Bzip2;
                        Ok(OptionOutcome::Ok)
                    }
                    "lzma" => {
                        self.requested_compression = ZipCompression::Lzma;
                        Ok(OptionOutcome::Ok)
                    }
                    "xz" => {
                        self.requested_compression = ZipCompression::Xz;
                        Ok(OptionOutcome::Ok)
                    }
                    "zstd" => {
                        self.requested_compression = ZipCompression::Zstd;
                        Ok(OptionOutcome::Ok)
                    }
                    _ => Err(ArchiveError::failed(
                        ARCHIVE_ERRNO_MISC,
                        format!("zip: unknown compression '{val}'"),
                    )),
                }
            }
            "compression-level" => {
                let Some(val) = value else {
                    return Ok(OptionOutcome::UnknownOption);
                };
                let Some(v) = parse_u32_decimal(val).filter(|&v| v <= 9) else {
                    self.compression_level = 6;
                    return Ok(OptionOutcome::UnknownOption);
                };
                self.compression_level = v as u8;
                if self.compression_level == 0 {
                    self.requested_compression = ZipCompression::Store;
                } else if self.requested_compression == ZipCompression::Unspecified {
                    self.requested_compression = ZipCompression::Deflate;
                }
                Ok(OptionOutcome::Ok)
            }
            "threads" => {
                let Some(val) = value else {
                    return Err(ArchiveError::failed(
                        ARCHIVE_ERRNO_MISC,
                        "Option 'threads' requires an argument",
                    ));
                };
                let Some(v) = parse_u32_decimal(val).filter(|&v| v <= i16::MAX as u32) else {
                    self.threads = 1;
                    return Err(ArchiveError::failed(
                        ARCHIVE_ERRNO_MISC,
                        format!("Illegal value `{val}'"),
                    ));
                };
                if v == 0 {
                    self.threads = std::thread::available_parallelism()
                        .map(|n| n.get().min(i16::MAX as usize) as u16)
                        .unwrap_or(1);
                } else {
                    self.threads = v as u16;
                }
                Ok(OptionOutcome::Ok)
            }
            "encryption" => match value {
                None => {
                    self.encryption_type = ZipEncryption::None;
                    Ok(OptionOutcome::Ok)
                }
                Some(val)
                    if val.starts_with('1')
                        || val == "traditional"
                        || val == "zipcrypt"
                        || val == "ZipCrypt" =>
                {
                    self.encryption_type = ZipEncryption::Traditional;
                    Ok(OptionOutcome::Ok)
                }
                Some("aes128") => {
                    self.encryption_type = ZipEncryption::WinZipAes128;
                    Ok(OptionOutcome::Ok)
                }
                Some("aes256") => {
                    self.encryption_type = ZipEncryption::WinZipAes256;
                    Ok(OptionOutcome::Ok)
                }
                Some(val) => Err(ArchiveError::failed(
                    ARCHIVE_ERRNO_MISC,
                    format!("zip: unknown encryption '{val}'"),
                )),
            },
            "experimental" => {
                if value.is_some_and(|v| !v.is_empty()) {
                    self.flags |= ZIP_FLAG_EXPERIMENT_XL;
                } else {
                    self.flags &= !ZIP_FLAG_EXPERIMENT_XL;
                }
                Ok(OptionOutcome::Ok)
            }
            "fakecrc32" => {
                self.fake_crc32 = value.is_some_and(|v| !v.is_empty());
                Ok(OptionOutcome::Ok)
            }
            "zip64" => {
                if value.is_some_and(|v| !v.is_empty()) {
                    self.flags |= ZIP_FLAG_FORCE_ZIP64;
                    self.flags &= !ZIP_FLAG_AVOID_ZIP64;
                } else {
                    self.flags &= !ZIP_FLAG_FORCE_ZIP64;
                    self.flags |= ZIP_FLAG_AVOID_ZIP64;
                }
                Ok(OptionOutcome::Ok)
            }
            _ => option_header_charset("zip", key, value, &mut self.opt_sconv),
        }
    }

    fn write_header(
        &mut self,
        ctx: &mut WriteContext<'_>,
        entry: &ArchiveEntry,
    ) -> ArchiveResult<ArchiveStatus> {
        // 1. Validate pathname presence before mutating archive state.
        if !entry.pathname_mstring().is_set() {
            return Err(ArchiveError::failed(
                ARCHIVE_ERRNO_MISC,
                "Can't record entry in zip file without pathname",
            ));
        }

        // 2. Validate entry filetype (regular files, directories, symlinks only).
        let filetype = entry.filetype();
        if filetype != AE_IFREG && filetype != AE_IFDIR && filetype != AE_IFLNK {
            return Err(ctx.entry_filetype_unsupported(entry, "zip"));
        }

        // 3. Enforce avoid-Zip64 limits before committing the entry.
        if (self.flags & ZIP_FLAG_AVOID_ZIP64) != 0 {
            if entry.size_is_set() && entry.size().max(0) as u64 > ZIP_4GB_MAX {
                return Err(ArchiveError::failed(
                    ARCHIVE_ERRNO_MISC,
                    "Files > 4GB require Zip64 extensions",
                ));
            }
            if self.written_bytes > ZIP_4GB_MAX {
                return Err(ArchiveError::failed(
                    ARCHIVE_ERRNO_MISC,
                    "Archives > 4GB require Zip64 extensions",
                ));
            }
        }

        // 4. Clone entry and convert pathname / symlink into target header charset.
        let mut cloned = entry.clone();
        if filetype != AE_IFREG {
            cloned.set_size(0);
        }

        let (path_bytes, symlink_bytes, ret_status) =
            self.convert_entry_strings(ctx, &mut cloned, filetype)?;

        if path_bytes.is_empty() {
            return Err(ArchiveError::failed(
                ARCHIVE_ERRNO_MISC,
                "ZIP format requires a non-empty pathname",
            ));
        }

        // Append trailing '/' for directories if absent.
        let mut wire_path = path_bytes;
        if filetype == AE_IFDIR && wire_path.last() != Some(&b'/') {
            wire_path.push(b'/');
        }
        if wire_path.len() > 0xffff {
            return Err(ArchiveError::failed(
                ERRNO_NAMETOOLONG,
                "Pathname too long for ZIP format",
            ));
        }

        // 5. Compute entry flags, compression, encryption, sizes, and version_needed.
        let mut entry_flags: u16 = 0;
        let mut entry_encryption = ZipEncryption::None;

        if filetype == AE_IFREG && (!cloned.size_is_set() || cloned.size() > 0) {
            match self.encryption_type {
                ZipEncryption::Traditional
                | ZipEncryption::WinZipAes128
                | ZipEncryption::WinZipAes256 => {
                    entry_flags |= ZIP_ENTRY_FLAG_ENCRYPTED;
                    entry_encryption = self.encryption_type;
                }
                ZipEncryption::None => {}
            }
        }

        // Set UTF-8 filename flag when pathname contains non-ASCII bytes and
        // output charset is UTF-8.
        if !is_all_ascii(&wire_path) {
            let is_utf8 = match &self.opt_sconv {
                Some(sconv) => sconv.charset_name().eq_ignore_ascii_case("UTF-8"),
                None => default_locale_charset().eq_ignore_ascii_case("UTF-8"),
            };
            if is_utf8 {
                entry_flags |= ZIP_ENTRY_FLAG_UTF8_NAME;
            }
        }

        let mut version_needed: u16 = 10;
        let mut entry_uncompressed_limit: u64 = i64::MAX as u64;
        let mut entry_compressed_size: u64 = 0;
        let mut entry_uncompressed_size: u64 = 0;
        let mut entry_crc32: u32 = self.compute_crc32(0, &[]);
        let entry_compression: ZipCompression;

        if filetype == AE_IFLNK {
            let slink = symlink_bytes.as_deref().unwrap_or(&[]);
            let slink_size = slink.len() as u64;
            entry_uncompressed_limit = 0;
            entry_compressed_size = slink_size;
            entry_uncompressed_size = slink_size;
            entry_crc32 = self.compute_crc32(entry_crc32, slink);
            entry_compression = ZipCompression::Store;
            min_version_needed(&mut version_needed, 20);
        } else if filetype != AE_IFREG {
            entry_compression = ZipCompression::Store;
            entry_uncompressed_limit = 0;
            min_version_needed(&mut version_needed, 20);
        } else if cloned.size_is_set() {
            let size = cloned.size().max(0) as u64;
            let mut additional_size: u64 = 0;

            entry_uncompressed_limit = size;
            entry_compression = self.requested_compression.resolve();
            match entry_compression {
                ZipCompression::Store => {
                    entry_compressed_size = size;
                    entry_uncompressed_size = size;
                    min_version_needed(&mut version_needed, 10);
                }
                ZipCompression::Zstd => {
                    entry_uncompressed_size = size;
                    min_version_needed(&mut version_needed, 63);
                }
                ZipCompression::Lzma => {
                    entry_uncompressed_size = size;
                    entry_flags |= ZIP_ENTRY_FLAG_LZMA_EOPM;
                    min_version_needed(&mut version_needed, 63);
                }
                ZipCompression::Xz => {
                    entry_uncompressed_size = size;
                    min_version_needed(&mut version_needed, 63);
                }
                ZipCompression::Bzip2 => {
                    entry_uncompressed_size = size;
                    min_version_needed(&mut version_needed, 46);
                }
                ZipCompression::Deflate | ZipCompression::Unspecified => {
                    entry_uncompressed_size = size;
                    match self.compression_level {
                        1 | 2 => entry_flags |= ZIP_ENTRY_FLAG_DEFLATE_SUPER_FAST,
                        3 | 4 => entry_flags |= ZIP_ENTRY_FLAG_DEFLATE_FAST,
                        8 | 9 => entry_flags |= ZIP_ENTRY_FLAG_DEFLATE_MAX,
                        _ => {}
                    }
                    min_version_needed(&mut version_needed, 20);
                }
            }

            if (entry_flags & ZIP_ENTRY_FLAG_ENCRYPTED) != 0 {
                match entry_encryption {
                    ZipEncryption::Traditional => {
                        additional_size = ZIPCRYPTO_HEADER_SIZE as u64;
                        min_version_needed(&mut version_needed, 20);
                    }
                    ZipEncryption::WinZipAes128 => {
                        additional_size = WINZIP_AES128_HEADER_SIZE + WINZIP_AUTH_CODE_LEN as u64;
                        min_version_needed(&mut version_needed, 20);
                    }
                    ZipEncryption::WinZipAes256 => {
                        additional_size = WINZIP_AES256_HEADER_SIZE + WINZIP_AUTH_CODE_LEN as u64;
                        min_version_needed(&mut version_needed, 20);
                    }
                    ZipEncryption::None => {}
                }
                if entry_compression == ZipCompression::Store {
                    match entry_compressed_size
                        .checked_add(additional_size)
                        .filter(|&sum| sum <= i64::MAX as u64)
                    {
                        Some(sum) => entry_compressed_size = sum,
                        None => {
                            return Err(ArchiveError::failed(
                                ARCHIVE_ERRNO_MISC,
                                "File size too large for encrypted ZIP entry",
                            ));
                        }
                    }
                }
            }

            if (self.flags & ZIP_FLAG_FORCE_ZIP64) != 0
                || entry_uncompressed_size > ZIP_4GB_MAX.saturating_sub(additional_size)
                || (entry_uncompressed_size > ZIP_4GB_MAX_UNCOMPRESSED
                    && entry_compression != ZipCompression::Store)
            {
                min_version_needed(&mut version_needed, 45);
            }

            // Streaming writer never knows CRC-32 at local header time.
            entry_flags |= ZIP_ENTRY_FLAG_LENGTH_AT_END;
        } else {
            // Streaming regular file with unknown size.
            entry_compression = self.requested_compression.resolve();
            entry_flags |= ZIP_ENTRY_FLAG_LENGTH_AT_END;
            if (self.flags & ZIP_FLAG_AVOID_ZIP64) == 0 {
                min_version_needed(&mut version_needed, 45);
            }
            match entry_compression {
                ZipCompression::Store => min_version_needed(&mut version_needed, 10),
                ZipCompression::Zstd => min_version_needed(&mut version_needed, 63),
                ZipCompression::Lzma => {
                    entry_flags |= ZIP_ENTRY_FLAG_LZMA_EOPM;
                    min_version_needed(&mut version_needed, 63);
                }
                ZipCompression::Xz => min_version_needed(&mut version_needed, 63),
                ZipCompression::Bzip2 => min_version_needed(&mut version_needed, 46),
                ZipCompression::Deflate | ZipCompression::Unspecified => {
                    match self.compression_level {
                        1 | 2 => entry_flags |= ZIP_ENTRY_FLAG_DEFLATE_SUPER_FAST,
                        3 | 4 => entry_flags |= ZIP_ENTRY_FLAG_DEFLATE_FAST,
                        8 | 9 => entry_flags |= ZIP_ENTRY_FLAG_DEFLATE_MAX,
                        _ => {}
                    }
                    min_version_needed(&mut version_needed, 20);
                }
            }
            if (entry_flags & ZIP_ENTRY_FLAG_ENCRYPTED) != 0
                && entry_encryption != ZipEncryption::None
            {
                min_version_needed(&mut version_needed, 20);
            }
        }

        // 6. Commit per-entry state now that all fallible pre-checks succeeded.
        self.entry_offset = self.written_bytes;
        self.entry_uncompressed_limit = entry_uncompressed_limit;
        self.entry_compressed_size = entry_compressed_size;
        self.entry_uncompressed_size = entry_uncompressed_size;
        self.entry_compressed_written = 0;
        self.entry_uncompressed_written = 0;
        self.entry_flags = entry_flags;
        self.entry_crc32 = entry_crc32;
        self.entry_compression = entry_compression;
        self.entry_encryption = entry_encryption;
        self.trad_chkdat = 0;
        self.aes_vendor = 0;
        self.encoder = EntryEncoder::None;
        self.encryptor = EntryEncryptor::None;

        let dos_time = unix_to_dos(cloned.mtime());
        let wire_method = if entry_encryption.is_winzip_aes() {
            WINZIP_AES_ENCRYPTION
        } else {
            entry_compression.method_code()
        };

        // 7. Format local file header (30 bytes).
        let mut local_header = [0u8; 30];
        local_header[0..4].copy_from_slice(SIG_LOCAL_HEADER);
        le16enc(&mut local_header[4..6], version_needed);
        le16enc(&mut local_header[6..8], entry_flags);
        le16enc(&mut local_header[8..10], wire_method);
        le32enc(&mut local_header[10..14], dos_time);
        if (entry_flags & ZIP_ENTRY_FLAG_LENGTH_AT_END) == 0 {
            le32enc(&mut local_header[14..18], entry_crc32);
            le32enc(&mut local_header[18..22], entry_compressed_size as u32);
            le32enc(&mut local_header[22..26], entry_uncompressed_size as u32);
        }
        le16enc(&mut local_header[26..28], wire_path.len() as u16);

        if entry_encryption == ZipEncryption::Traditional {
            self.trad_chkdat = if (entry_flags & ZIP_ENTRY_FLAG_LENGTH_AT_END) != 0 {
                local_header[11]
            } else {
                local_header[17]
            };
        }

        // 8. Format shared extra fields (ux + WinZip AES).
        let mut local_extra = Vec::with_capacity(64);

        // Info-ZIP Unix extra field "ux" (0x7875), version 1, 4-byte UID & GID.
        if entry.uid_is_set() || entry.gid_is_set() {
            local_extra.extend_from_slice(b"ux\x0b\x00\x01");
            local_extra.push(4);
            local_extra.extend_from_slice(&(entry.uid() as u32).to_le_bytes());
            local_extra.push(4);
            local_extra.extend_from_slice(&(entry.gid() as u32).to_le_bytes());
        }

        // WinZip AES extra field (0x9901).
        if (entry_flags & ZIP_ENTRY_FLAG_ENCRYPTED) != 0 && entry_encryption.is_winzip_aes() {
            let vendor = if cloned.size_is_set() && cloned.size() < 20 {
                AES_VENDOR_AE_2
            } else {
                AES_VENDOR_AE_1
            };
            self.aes_vendor = vendor;
            local_extra.extend_from_slice(&[0x01, 0x99, 0x07, 0x00]);
            local_extra.extend_from_slice(&vendor.to_le_bytes());
            local_extra.extend_from_slice(b"AE");
            let strength_byte = match entry_encryption {
                ZipEncryption::WinZipAes128 => 1u8,
                ZipEncryption::WinZipAes256 => 3u8,
                _ => 0u8,
            };
            local_extra.push(strength_byte);
            local_extra.extend_from_slice(&entry_compression.method_code().to_le_bytes());
        }

        // 9. Append central directory file header (46 bytes) + filename + shared extra.
        let cd_hdr_offset = self.central_directory.len();
        self.current_cd_header_offset = Some(cd_hdr_offset);
        self.central_directory_entries = checked_add_u64(self.central_directory_entries, 1)?;

        let mut cd_hdr = [0u8; 46];
        cd_hdr[0..4].copy_from_slice(SIG_CENTRAL_DIR);
        le16enc(&mut cd_hdr[4..6], (3u16 << 8) | version_needed);
        le16enc(&mut cd_hdr[6..8], version_needed);
        le16enc(&mut cd_hdr[8..10], entry_flags);
        le16enc(&mut cd_hdr[10..12], wire_method);
        le32enc(&mut cd_hdr[12..16], dos_time);
        le16enc(&mut cd_hdr[28..30], wire_path.len() as u16);
        le32enc(&mut cd_hdr[38..42], cloned.mode() << 16);

        self.central_directory.extend_from_slice(&cd_hdr);
        self.central_directory.extend_from_slice(&wire_path);
        self.current_cd_extra_offset = self.central_directory.len();
        self.central_directory.extend_from_slice(&local_extra);

        // 10. Append local-header-only extra fields (UT, empty ZIP64 hint, xl).
        if entry.mtime_is_set() || entry.atime_is_set() || entry.ctime_is_set() {
            let ut_start = local_extra.len();
            local_extra.extend_from_slice(b"UT\x00\x00");
            let mut flags_byte = 0u8;
            if entry.mtime_is_set() {
                flags_byte |= 1;
            }
            if entry.atime_is_set() {
                flags_byte |= 2;
            }
            if entry.ctime_is_set() {
                flags_byte |= 4;
            }
            local_extra.push(flags_byte);
            if entry.mtime_is_set() {
                local_extra.extend_from_slice(&(entry.mtime() as u32).to_le_bytes());
            }
            if entry.atime_is_set() {
                local_extra.extend_from_slice(&(entry.atime() as u32).to_le_bytes());
            }
            if entry.ctime_is_set() {
                local_extra.extend_from_slice(&(entry.ctime() as u32).to_le_bytes());
            }
            let ut_data_len = (local_extra.len() - ut_start - 4) as u16;
            le16enc(&mut local_extra[ut_start + 2..ut_start + 4], ut_data_len);
        }

        // Empty Zip64 extra field hint when declared size > 4 GiB.
        if cloned.size_is_set()
            && (entry_uncompressed_size > ZIP_4GB_MAX || entry_compressed_size > ZIP_4GB_MAX)
        {
            local_extra.extend_from_slice(&[0x01, 0x00, 0x00, 0x00]);
        }

        // Experimental 'xl' extra field (0x6c78) carrying Unix external attributes.
        if (self.flags & ZIP_FLAG_EXPERIMENT_XL) != 0 {
            let xl_start = local_extra.len();
            local_extra.extend_from_slice(b"xl\x00\x00");
            local_extra.push(7); // bitmap: version made by | internal attrs | external attrs
            local_extra.extend_from_slice(&((3u16 << 8) | version_needed).to_le_bytes());
            local_extra.extend_from_slice(&0u16.to_le_bytes());
            local_extra.extend_from_slice(&(cloned.mode() << 16).to_le_bytes());
            let xl_data_len = (local_extra.len() - xl_start - 4) as u16;
            le16enc(&mut local_extra[xl_start + 2..xl_start + 4], xl_data_len);
        }

        le16enc(&mut local_header[28..30], local_extra.len() as u16);

        // 11. Emit local header, filename, local extra, and (for symlinks) link body.
        self.write_raw(ctx, &local_header)?;
        self.write_raw(ctx, &wire_path)?;
        self.write_raw(ctx, &local_extra)?;

        if filetype == AE_IFLNK {
            if let Some(ref slink) = symlink_bytes {
                if !slink.is_empty() {
                    self.write_raw(ctx, slink)?;
                    let slink_len = slink.len() as u64;
                    self.entry_compressed_written =
                        checked_add_u64(self.entry_compressed_written, slink_len)?;
                    self.entry_uncompressed_written =
                        checked_add_u64(self.entry_uncompressed_written, slink_len)?;
                }
            }
        }

        self.entry = Some(cloned);

        // 12. Initialize compressor for regular files (Store is a no-op for non-regular).
        if filetype == AE_IFREG {
            self.init_entry_encoder()?;
        } else {
            self.encoder = EntryEncoder::Store;
        }

        Ok(ret_status)
    }

    fn write_data(&mut self, ctx: &mut WriteContext<'_>, data: &[u8]) -> ArchiveResult<usize> {
        let clamped_len = (data.len() as u64).min(self.entry_uncompressed_limit) as usize;
        if clamped_len == 0 {
            return Ok(0);
        }
        let slice = &data[..clamped_len];

        // Lazily initialize encryption before emitting any compressed payload bytes.
        self.ensure_encryption_initialized(ctx)?;

        let mut encoder = std::mem::replace(&mut self.encoder, EntryEncoder::None);
        let write_res = match &mut encoder {
            EntryEncoder::Store => self.emit_compressed_slice(ctx, slice),
            EntryEncoder::Deflate(deflate) => {
                let mut offset = 0usize;
                let mut work = std::mem::take(&mut self.work_buf);
                let mut res = Ok(());
                while offset < slice.len() {
                    match deflate.compress(&slice[offset..], &mut work, false) {
                        Ok(step) => {
                            offset += step.consumed;
                            if step.produced > 0 {
                                if let Err(err) =
                                    self.emit_compressed_in_place(ctx, &mut work[..step.produced])
                                {
                                    res = Err(err);
                                    break;
                                }
                            }
                            if step.consumed == 0 && step.produced == 0 {
                                break;
                            }
                        }
                        Err(err) => {
                            res = Err(err);
                            break;
                        }
                    }
                }
                self.work_buf = work;
                res
            }
            EntryEncoder::Bzip2 { encoder: enc, sink } => {
                if let Err(err) = enc.write_all(slice) {
                    Err(ArchiveError::fatal(
                        ARCHIVE_ERRNO_MISC,
                        format!("Bzip2 compression failed: {err}"),
                    ))
                } else {
                    self.drain_and_emit(ctx, sink)
                }
            }
            EntryEncoder::Lzma {
                encoder: enc,
                sink,
                header,
                header_written,
            } => {
                let mut res = Ok(());
                if !*header_written {
                    let hdr = *header;
                    res = self.emit_compressed_slice(ctx, &hdr);
                    if res.is_ok() {
                        *header_written = true;
                    }
                }
                if res.is_ok() {
                    if let Err(err) = enc.write_all(slice) {
                        res = Err(ArchiveError::fatal(
                            ARCHIVE_ERRNO_MISC,
                            format!("LZMA compression failed: {err}"),
                        ));
                    } else {
                        res = self.drain_and_emit(ctx, sink);
                    }
                }
                res
            }
            EntryEncoder::Xz { encoder: enc, sink } => {
                if let Err(err) = enc.write_all(slice) {
                    Err(ArchiveError::fatal(
                        ARCHIVE_ERRNO_MISC,
                        format!("XZ compression failed: {err}"),
                    ))
                } else {
                    self.drain_and_emit(ctx, sink)
                }
            }
            EntryEncoder::Zstd(zstd) => {
                zstd.write_slice(slice, |block| self.emit_compressed_in_place(ctx, block))
            }
            EntryEncoder::None => Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_MISC,
                "Invalid ZIP compression type",
            )),
        };
        self.encoder = encoder;
        write_res?;

        self.entry_uncompressed_written =
            checked_add_u64(self.entry_uncompressed_written, clamped_len as u64)?;
        self.entry_uncompressed_limit -= clamped_len as u64;
        if !self.omit_crc32() {
            self.entry_crc32 = self.compute_crc32(self.entry_crc32, slice);
        }

        Ok(clamped_len)
    }

    fn finish_entry(&mut self, ctx: &mut WriteContext<'_>) -> ArchiveResult<ArchiveStatus> {
        let Some(cd_hdr_offset) = self.current_cd_header_offset.take() else {
            return Ok(ArchiveStatus::Ok);
        };

        // Ensure encryption header is written even for 0-byte unknown-size encrypted entries.
        self.ensure_encryption_initialized(ctx)?;

        // 1. Finish active compressor and emit remaining compressed + encrypted bytes.
        let encoder = std::mem::replace(&mut self.encoder, EntryEncoder::None);
        match encoder {
            EntryEncoder::None | EntryEncoder::Store => {}
            EntryEncoder::Deflate(mut deflate) => {
                let mut work = std::mem::take(&mut self.work_buf);
                let mut res = Ok(());
                loop {
                    match deflate.compress(&[], &mut work, true) {
                        Ok(step) => {
                            if step.produced > 0 {
                                if let Err(err) =
                                    self.emit_compressed_in_place(ctx, &mut work[..step.produced])
                                {
                                    res = Err(err);
                                    break;
                                }
                            }
                            if step.finished || step.produced == 0 {
                                break;
                            }
                        }
                        Err(err) => {
                            res = Err(err);
                            break;
                        }
                    }
                }
                self.work_buf = work;
                res?;
            }
            EntryEncoder::Bzip2 { encoder: enc, sink } => {
                let _ = enc.finish()?;
                self.drain_and_emit(ctx, &sink)?;
            }
            EntryEncoder::Lzma {
                encoder: enc,
                sink,
                header,
                header_written,
            } => {
                if !header_written {
                    self.emit_compressed_slice(ctx, &header)?;
                }
                let _ = enc.finish()?;
                self.drain_and_emit(ctx, &sink)?;
            }
            EntryEncoder::Xz { encoder: enc, sink } => {
                let _ = enc.finish().map_err(|err| {
                    ArchiveError::fatal(ARCHIVE_ERRNO_MISC, format!("XZ finish failed: {err}"))
                })?;
                self.drain_and_emit(ctx, &sink)?;
            }
            EntryEncoder::Zstd(mut zstd) => {
                zstd.finish(|block| self.emit_compressed_in_place(ctx, block))?;
            }
        }

        // 2. Emit 10-byte WinZip AES HMAC-SHA1 authentication tag if active.
        let omit_crc = self.omit_crc32();
        let encryptor = std::mem::replace(&mut self.encryptor, EntryEncryptor::None);
        if let EntryEncryptor::WinZipAes { hmac, .. } = encryptor {
            let auth_code = hmac.finalize_winzip_auth_code();
            self.write_raw(ctx, &auth_code)?;
            self.entry_compressed_written =
                checked_add_u64(self.entry_compressed_written, WINZIP_AUTH_CODE_LEN as u64)?;
        }

        // 3. Emit trailing data descriptor if length-at-end flag is set.
        let recorded_crc = if omit_crc { 0 } else { self.entry_crc32 };
        if (self.entry_flags & ZIP_ENTRY_FLAG_LENGTH_AT_END) != 0 {
            let mut desc = [0u8; 24];
            desc[0..4].copy_from_slice(SIG_DATA_DESC);
            le32enc(&mut desc[4..8], recorded_crc);
            if self.entry_compressed_written > ZIP_4GB_MAX
                || self.entry_uncompressed_written > ZIP_4GB_MAX
                || (self.flags & ZIP_FLAG_FORCE_ZIP64) != 0
            {
                le64enc(&mut desc[8..16], self.entry_compressed_written);
                le64enc(&mut desc[16..24], self.entry_uncompressed_written);
                self.write_raw(ctx, &desc)?;
            } else {
                le32enc(&mut desc[8..12], self.entry_compressed_written as u32);
                le32enc(&mut desc[12..16], self.entry_uncompressed_written as u32);
                self.write_raw(ctx, &desc[..16])?;
            }
        }

        // 4. Append Central Directory 'UT' timestamp extra field (mtime only per Info-ZIP spec).
        if let Some(ref entry) = self.entry {
            if entry.mtime_is_set() {
                self.central_directory.extend_from_slice(b"UT\x05\x00\x01");
                self.central_directory
                    .extend_from_slice(&(entry.mtime() as u32).to_le_bytes());
            }
        }

        // 5. Append Central Directory Zip64 extra field if any size/offset reaches 0xffffffff.
        let need_zip64_uncomp = self.entry_uncompressed_written >= ZIP_4GB_MAX;
        let need_zip64_comp = self.entry_compressed_written >= ZIP_4GB_MAX;
        let need_zip64_off = self.entry_offset >= ZIP_4GB_MAX;
        if need_zip64_uncomp || need_zip64_comp || need_zip64_off {
            let mut z64 = [0u8; 28];
            z64[0..2].copy_from_slice(&[0x01, 0x00]);
            let mut zlen = 4usize;
            if need_zip64_uncomp {
                le64enc(&mut z64[zlen..zlen + 8], self.entry_uncompressed_written);
                zlen += 8;
            }
            if need_zip64_comp {
                le64enc(&mut z64[zlen..zlen + 8], self.entry_compressed_written);
                zlen += 8;
            }
            if need_zip64_off {
                le64enc(&mut z64[zlen..zlen + 8], self.entry_offset);
                zlen += 8;
            }
            le16enc(&mut z64[2..4], (zlen - 4) as u16);
            self.central_directory.extend_from_slice(&z64[..zlen]);

            let ver_needed =
                le16dec(&self.central_directory[cd_hdr_offset + 6..cd_hdr_offset + 8]).unwrap_or(0);
            if ver_needed < 45 {
                le16enc(
                    &mut self.central_directory[cd_hdr_offset + 6..cd_hdr_offset + 8],
                    45,
                );
            }
        }

        // 6. Patch Central Directory header CRC, sizes, extra length, and local offset.
        let cd_extra_len = self
            .central_directory
            .len()
            .saturating_sub(self.current_cd_extra_offset);
        let cd_extra_len_u16 = u16::try_from(cd_extra_len).map_err(|_| {
            ArchiveError::fatal(ARCHIVE_ERRNO_MISC, "ZIP central directory extra overflow")
        })?;

        let hdr = &mut self.central_directory[cd_hdr_offset..cd_hdr_offset + 46];
        le32enc(&mut hdr[16..20], recorded_crc);
        le32enc(
            &mut hdr[20..24],
            self.entry_compressed_written.min(ZIP_4GB_MAX) as u32,
        );
        le32enc(
            &mut hdr[24..28],
            self.entry_uncompressed_written.min(ZIP_4GB_MAX) as u32,
        );
        le16enc(&mut hdr[30..32], cd_extra_len_u16);
        le32enc(&mut hdr[42..46], self.entry_offset.min(ZIP_4GB_MAX) as u32);

        Ok(ArchiveStatus::Ok)
    }

    fn close(&mut self, ctx: &mut WriteContext<'_>) -> ArchiveResult<ArchiveStatus> {
        let offset_start = self.written_bytes;

        if !self.central_directory.is_empty() {
            ctx.write_output(&self.central_directory)?;
            self.written_bytes =
                checked_add_u64(self.written_bytes, self.central_directory.len() as u64)?;
        }

        let offset_end = self.written_bytes;
        let cd_size = offset_end - offset_start;

        // Write Zip64 End of Central Directory + Locator when required or forced.
        if cd_size > ZIP_4GB_MAX
            || offset_start > ZIP_4GB_MAX
            || self.central_directory_entries > 0xffff
            || (self.flags & ZIP_FLAG_FORCE_ZIP64) != 0
        {
            let mut z64_eocd = [0u8; 56];
            z64_eocd[0..4].copy_from_slice(SIG_ZIP64_EOCD);
            le64enc(&mut z64_eocd[4..12], 44);
            le16enc(&mut z64_eocd[12..14], 45);
            le16enc(&mut z64_eocd[14..16], 45);
            // Disk 0 of 0.
            le64enc(&mut z64_eocd[24..32], self.central_directory_entries);
            le64enc(&mut z64_eocd[32..40], self.central_directory_entries);
            le64enc(&mut z64_eocd[40..48], cd_size);
            le64enc(&mut z64_eocd[48..56], offset_start);
            self.write_raw(ctx, &z64_eocd)?;

            let mut z64_loc = [0u8; 20];
            z64_loc[0..4].copy_from_slice(SIG_ZIP64_LOCATOR);
            le32enc(&mut z64_loc[4..8], 0);
            le64enc(&mut z64_loc[8..16], offset_end);
            le32enc(&mut z64_loc[16..20], 1);
            self.write_raw(ctx, &z64_loc)?;
        }

        // Write standard 22-byte End of Central Directory record.
        let mut eocd = [0u8; 22];
        eocd[0..4].copy_from_slice(SIG_EOCD);
        le16enc(
            &mut eocd[8..10],
            self.central_directory_entries.min(0xffff) as u16,
        );
        le16enc(
            &mut eocd[10..12],
            self.central_directory_entries.min(0xffff) as u16,
        );
        le32enc(&mut eocd[12..16], cd_size.min(ZIP_4GB_MAX) as u32);
        le32enc(&mut eocd[16..20], offset_start.min(ZIP_4GB_MAX) as u32);
        self.write_raw(ctx, &eocd)?;

        Ok(ArchiveStatus::Ok)
    }

    fn cleanup(&mut self) -> ArchiveResult<()> {
        self.central_directory.clear();
        self.entry = None;
        self.encoder = EntryEncoder::None;
        self.encryptor = EntryEncryptor::None;
        self.current_cd_header_offset = None;
        Ok(())
    }
}

/// Stateless factory for [`ZipWriteFormat`].
#[derive(Debug, Default, Clone, Copy)]
pub struct ZipWriteFormatFactory;

impl WriteFormatFactory for ZipWriteFormatFactory {
    fn name(&self) -> &'static str {
        "zip"
    }

    fn format_code(&self) -> FormatCode {
        FormatCode::ZIP
    }

    fn create(&self) -> Box<dyn WriteFormat> {
        Box::new(ZipWriteFormat::new())
    }
}

/// Configure `writer` to use [`ZipWriteFormat`] (`archive_write_set_format_zip`).
pub fn set_format_zip(writer: &mut ArchiveWriter<'_>) -> ArchiveResult<ArchiveStatus> {
    writer.set_format(Box::new(ZipWriteFormat::new()))
}

// ---------------------------------------------------------------------------
// Unit tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    use std::cell::Cell;
    use std::rc::Rc;

    use crate::core::endian::{le16dec, le32dec, le64dec};
    use crate::engine::read::ArchiveReader;
    use crate::engine::write::IoWriteSink;
    use crate::entry::entry::{AE_IFBLK, AE_IFCHR, AE_IFIFO, AE_IFSOCK};
    use crate::filters::none::{SeekableReadSource, SliceReadSource};

    use crate::formats::zip::read::{support_format_zip_seekable, support_format_zip_streamable};

    #[derive(Debug, Clone)]
    struct TestEntrySpec {
        path: String,
        filetype: u32,
        mode: u32,
        uid: Option<i64>,
        gid: Option<i64>,
        mtime: Option<i64>,
        atime: Option<i64>,
        ctime: Option<i64>,
        symlink: Option<String>,
        size_known: bool,
        data: Vec<u8>,
    }

    impl TestEntrySpec {
        fn file(path: &str, data: Vec<u8>) -> Self {
            Self {
                path: path.to_owned(),
                filetype: AE_IFREG,
                mode: AE_IFREG | 0o644,
                uid: Some(1000),
                gid: Some(1000),
                mtime: Some(1_700_000_000),
                atime: Some(1_700_000_100),
                ctime: Some(1_700_000_200),
                symlink: None,
                size_known: true,
                data,
            }
        }

        fn dir(path: &str) -> Self {
            Self {
                path: path.to_owned(),
                filetype: AE_IFDIR,
                mode: AE_IFDIR | 0o755,
                uid: Some(500),
                gid: Some(500),
                mtime: Some(1_700_000_050),
                atime: None,
                ctime: None,
                symlink: None,
                size_known: true,
                data: Vec::new(),
            }
        }

        fn symlink(path: &str, target: &str) -> Self {
            Self {
                path: path.to_owned(),
                filetype: AE_IFLNK,
                mode: AE_IFLNK | 0o777,
                uid: Some(0),
                gid: Some(0),
                mtime: Some(1_700_000_099),
                atime: None,
                ctime: None,
                symlink: Some(target.to_owned()),
                size_known: true,
                data: Vec::new(),
            }
        }

        fn to_entry(&self) -> ArchiveEntry {
            let mut e = ArchiveEntry::new();
            e.set_pathname(&self.path);
            e.set_mode(self.mode);
            e.set_filetype(self.filetype);
            if let Some(uid) = self.uid {
                e.set_uid(uid);
            }
            if let Some(gid) = self.gid {
                e.set_gid(gid);
            }
            if let Some(mtime) = self.mtime {
                e.set_mtime(mtime, 0);
            }
            if let Some(atime) = self.atime {
                e.set_atime(atime, 0);
            }
            if let Some(ctime) = self.ctime {
                e.set_ctime(ctime, 0);
            }
            if let Some(ref sym) = self.symlink {
                e.set_symlink(sym);
            }
            if self.size_known && self.filetype == AE_IFREG {
                e.set_size(self.data.len() as i64);
            }
            e
        }
    }

    fn write_zip_archive(
        options: Option<&str>,
        passphrase: Option<&str>,
        entries: &[TestEntrySpec],
        chunk_size: usize,
    ) -> ArchiveResult<Vec<u8>> {
        let mut out = Vec::new();
        {
            let mut writer = ArchiveWriter::new();
            writer.set_bytes_in_last_block(1)?;
            set_format_zip(&mut writer)?;
            if let Some(opts) = options {
                writer.set_options(Some(opts))?;
            }
            if let Some(pass) = passphrase {
                writer.set_passphrase(pass)?;
            }
            writer.open_sink(Box::new(IoWriteSink::new(&mut out)))?;
            for spec in entries {
                let entry = spec.to_entry();
                writer.write_header(&entry)?;
                if !spec.data.is_empty() {
                    if chunk_size == 0 {
                        let written = writer.write_data(&spec.data)?;
                        assert_eq!(written, spec.data.len());
                    } else {
                        for chunk in spec.data.chunks(chunk_size) {
                            let written = writer.write_data(chunk)?;
                            assert_eq!(written, chunk.len());
                        }
                    }
                }
                writer.finish_entry()?;
            }
            writer.close()?;
        }
        Ok(out)
    }

    fn read_all_zip(
        bytes: &[u8],
        seekable: bool,
        options: Option<&str>,
        passphrase: Option<&str>,
        read_chunk: usize,
    ) -> ArchiveResult<Vec<(ArchiveEntry, Vec<u8>)>> {
        let mut reader = ArchiveReader::new();
        if seekable {
            support_format_zip_seekable(&mut reader)?;
        } else {
            support_format_zip_streamable(&mut reader)?;
        }
        if let Some(opts) = options {
            reader.set_options(Some(opts))?;
        }
        if let Some(pass) = passphrase {
            reader.add_passphrase(pass)?;
        }

        if seekable {
            reader.open_source(Box::new(SeekableReadSource::new(io::Cursor::new(
                bytes.to_vec(),
            ))))?;
        } else {
            let src = if read_chunk > 0 {
                SliceReadSource::new(bytes).with_chunk_size(read_chunk)
            } else {
                SliceReadSource::new(bytes)
            };
            reader.open_source(Box::new(src))?;
        }

        let mut results = Vec::new();
        while let Some((entry, _status)) = reader.next_header()? {
            let mut data = Vec::new();
            let mut buf = vec![0u8; read_chunk.max(4096)];
            loop {
                let n = reader.read_data(&mut buf)?;
                if n == 0 {
                    break;
                }
                data.extend_from_slice(&buf[..n]);
            }
            results.push((entry, data));
        }
        reader.close()?;
        Ok(results)
    }

    fn deterministic_payload(len: usize) -> Vec<u8> {
        let mut out = Vec::with_capacity(len);
        let pattern = b"libarchive-rs ZIP writer streaming compression test payload! ";
        let mut rng: u64 = 0x5eed_cafe_1234_5678;
        while out.len() < len {
            match (out.len() / 256) % 3 {
                0 => {
                    let take = pattern.len().min(len - out.len());
                    out.extend_from_slice(&pattern[..take]);
                }
                1 => {
                    let take = 128usize.min(len - out.len());
                    out.resize(out.len() + take, b'Z');
                }
                _ => {
                    rng = rng
                        .wrapping_mul(6_364_136_223_846_793_005)
                        .wrapping_add(1_442_695_040_888_963_407);
                    out.push((rng >> 56) as u8);
                }
            }
        }
        out
    }

    #[test]
    fn roundtrip_store_deflate_bzip2_lzma_zstd_xz_seekable_and_streamable() {
        let large = deterministic_payload(150_000);
        let entries = vec![
            TestEntrySpec::dir("subdir"),
            TestEntrySpec::file("subdir/hello.txt", b"Hello, ZIP world!\n".to_vec()),
            TestEntrySpec::file("empty.txt", Vec::new()),
            TestEntrySpec::symlink("link.txt", "subdir/hello.txt"),
            TestEntrySpec::file("large.bin", large.clone()),
        ];

        for (opt, expected_method) in [
            ("compression=store", 0u16),
            ("compression=deflate", 8u16),
            ("compression=bzip2,compression-level=1", 12u16),
            ("compression=lzma,compression-level=1", 14u16),
            ("compression=zstd,compression-level=3", 93u16),
            ("compression=xz,compression-level=1", 95u16),
        ] {
            let zip_bytes = write_zip_archive(Some(opt), None, &entries, 4093).unwrap();

            // Verify local file header method for large.bin (last local entry).
            // First entry is subdir/ (Store), second is subdir/hello.txt (expected_method).
            assert_eq!(&zip_bytes[0..4], SIG_LOCAL_HEADER);
            let subdir_fn_len = usize::from(le16dec(&zip_bytes[26..28]).unwrap());
            let subdir_ex_len = usize::from(le16dec(&zip_bytes[28..30]).unwrap());
            let second_off = 30 + subdir_fn_len + subdir_ex_len;
            assert_eq!(&zip_bytes[second_off..second_off + 4], SIG_LOCAL_HEADER);
            assert_eq!(
                le16dec(&zip_bytes[second_off + 8..second_off + 10]).unwrap(),
                expected_method,
                "method mismatch for option {opt}"
            );

            for seekable in [true, false] {
                let read = read_all_zip(&zip_bytes, seekable, None, None, 1021)
                    .unwrap_or_else(|e| panic!("failed {opt} seekable={seekable}: {e}"));
                assert_eq!(read.len(), entries.len(), "{opt} seekable={seekable}");

                // Entry 0: directory gets trailing '/'
                assert_eq!(read[0].0.pathname(), Some("subdir/"));
                assert_eq!(read[0].0.filetype(), AE_IFDIR);
                assert_eq!(read[0].0.uid(), 500);
                assert_eq!(read[0].0.gid(), 500);
                assert_eq!(read[0].0.mtime(), 1_700_000_050);

                // Entry 1: small regular file
                assert_eq!(read[1].0.pathname(), Some("subdir/hello.txt"));
                assert_eq!(read[1].0.filetype(), AE_IFREG);
                assert_eq!(read[1].1, b"Hello, ZIP world!\n");
                assert_eq!(read[1].0.uid(), 1000);
                assert_eq!(read[1].0.gid(), 1000);
                assert_eq!(read[1].0.mtime(), 1_700_000_000);
                assert_eq!(read[1].0.atime(), 1_700_000_100);
                assert_eq!(read[1].0.ctime(), 1_700_000_200);
                if seekable {
                    assert_eq!(read[1].0.perm(), 0o644);
                }

                // Entry 2: empty file
                assert_eq!(read[2].0.pathname(), Some("empty.txt"));
                assert!(read[2].1.is_empty());

                // Entry 3: symlink
                assert_eq!(read[3].0.pathname(), Some("link.txt"));
                if seekable {
                    assert_eq!(read[3].0.filetype(), AE_IFLNK);
                    assert_eq!(read[3].0.symlink(), Some("subdir/hello.txt"));
                }

                // Entry 4: large regular file
                assert_eq!(read[4].0.pathname(), Some("large.bin"));
                assert_eq!(read[4].1, large);
            }
        }
    }

    #[test]
    fn compression_level_flags_and_level_zero_switches_to_store() {
        let data = b"The quick brown fox jumps over the lazy dog. ".repeat(32);
        let entries = vec![TestEntrySpec::file("fox.txt", data.clone())];

        for (lvl, expected_method, expected_flag_bits) in [
            ("0", 0u16, 0u16),
            ("1", 8u16, ZIP_ENTRY_FLAG_DEFLATE_SUPER_FAST),
            ("2", 8u16, ZIP_ENTRY_FLAG_DEFLATE_SUPER_FAST),
            ("3", 8u16, ZIP_ENTRY_FLAG_DEFLATE_FAST),
            ("4", 8u16, ZIP_ENTRY_FLAG_DEFLATE_FAST),
            ("6", 8u16, 0u16),
            ("8", 8u16, ZIP_ENTRY_FLAG_DEFLATE_MAX),
            ("9", 8u16, ZIP_ENTRY_FLAG_DEFLATE_MAX),
        ] {
            let opt = format!("compression-level={lvl}");
            let zip = write_zip_archive(Some(&opt), None, &entries, 0).unwrap();
            let flags = le16dec(&zip[6..8]).unwrap();
            let method = le16dec(&zip[8..10]).unwrap();
            assert_eq!(method, expected_method, "level={lvl}");
            assert_eq!(flags & 0x0006, expected_flag_bits, "level={lvl}");

            let decoded = read_all_zip(&zip, true, None, None, 0).unwrap();
            assert_eq!(decoded[0].1, data);
        }
    }

    #[test]
    fn zipcrypto_and_winzip_aes128_aes256_encryption_roundtrip() {
        let short_data = b"short <20".to_vec(); // Triggers AE-2 (no CRC-32)
        let long_data = deterministic_payload(80_000); // Triggers AE-1 (with CRC-32)
        let mut unknown_size =
            TestEntrySpec::file("streamed.bin", b"streamed unknown size!".repeat(10));
        unknown_size.size_known = false;

        let mut unknown_empty = TestEntrySpec::file("streamed_empty.bin", Vec::new());
        unknown_empty.size_known = false;

        let entries = vec![
            TestEntrySpec::file("short.txt", short_data.clone()),
            TestEntrySpec::file("long.bin", long_data.clone()),
            TestEntrySpec::file("empty.txt", Vec::new()),
            unknown_size.clone(),
            unknown_empty,
        ];

        let password = "correct-horse-battery-staple";

        for (opt, expect_aes_strength) in [
            ("encryption=traditional,compression=deflate", None),
            ("encryption=zipcrypt,compression=store", None),
            (
                "encryption=ZipCrypt,compression=bzip2,compression-level=1",
                None,
            ),
            ("encryption=1,compression=deflate", None),
            ("encryption=aes128,compression=deflate", Some(1u8)),
            ("encryption=aes128,compression=store", Some(1u8)),
            ("encryption=aes256,compression=deflate", Some(3u8)),
            ("encryption=aes256,compression=store", Some(3u8)),
        ] {
            let zip = write_zip_archive(Some(opt), Some(password), &entries, 1024).unwrap();

            // Check first local header (short.txt) encryption bit & AES extra field if AES.
            let hdr_flags = le16dec(&zip[6..8]).unwrap();
            assert_ne!(hdr_flags & ZIP_ENTRY_FLAG_ENCRYPTED, 0, "{opt}");
            let hdr_method = le16dec(&zip[8..10]).unwrap();
            if let Some(expected_strength) = expect_aes_strength {
                assert_eq!(hdr_method, WINZIP_AES_ENCRYPTION, "{opt}");
                let fn_len = usize::from(le16dec(&zip[26..28]).unwrap());
                let ex_len = usize::from(le16dec(&zip[28..30]).unwrap());
                let extra = &zip[30 + fn_len..30 + fn_len + ex_len];
                // Find 0x9901 extra field and verify AE-2 for short.txt (< 20 bytes).
                let mut pos = 0;
                let mut found = false;
                while pos + 4 <= extra.len() {
                    let id = le16dec(&extra[pos..pos + 2]).unwrap();
                    let sz = usize::from(le16dec(&extra[pos + 2..pos + 4]).unwrap());
                    if id == 0x9901 {
                        assert_eq!(sz, 7);
                        assert_eq!(le16dec(&extra[pos + 4..pos + 6]).unwrap(), AES_VENDOR_AE_2);
                        assert_eq!(&extra[pos + 6..pos + 8], b"AE");
                        assert_eq!(extra[pos + 8], expected_strength);
                        found = true;
                    }
                    pos += 4 + sz;
                }
                assert!(found, "missing 0x9901 extra field for {opt}");
            }

            // Round-trip via both seekable and streamable readers.
            for seekable in [true, false] {
                let decoded = read_all_zip(&zip, seekable, None, Some(password), 509)
                    .unwrap_or_else(|e| {
                        panic!("decrypt failed for {opt} seekable={seekable}: {e}")
                    });
                assert_eq!(decoded.len(), 5);
                assert_eq!(decoded[0].1, short_data);
                assert_eq!(decoded[1].1, long_data);
                assert!(decoded[2].1.is_empty());
                assert_eq!(decoded[3].1, unknown_size.data);
                assert!(decoded[4].1.is_empty());
                assert!(decoded[0].0.is_data_encrypted());
                assert!(decoded[1].0.is_data_encrypted());
                // Empty known-size entry is not encrypted (matches libarchive).
                assert!(!decoded[2].0.is_data_encrypted());
                assert!(decoded[3].0.is_data_encrypted());
                assert!(decoded[4].0.is_data_encrypted());
            }

            // Wrong passphrase must fail decryption.
            let bad = read_all_zip(&zip, true, None, Some("wrong-password"), 0);
            assert!(
                bad.is_err(),
                "wrong password unexpectedly succeeded for {opt}"
            );
        }
    }

    #[test]
    fn encryption_missing_passphrase_fails_and_callback_works() {
        let entries = vec![TestEntrySpec::file("secret.txt", b"top secret".to_vec())];

        // Missing passphrase fails cleanly.
        let err = write_zip_archive(Some("encryption=aes256"), None, &entries, 0).unwrap_err();
        assert_eq!(err.status(), ArchiveStatus::Failed);
        assert!(err.message().contains("passphrase"));

        // Lazy passphrase callback invoked once across multiple entries.
        let calls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let calls_cb = std::sync::Arc::clone(&calls);
        let mut out = Vec::new();
        {
            let mut writer = ArchiveWriter::new();
            writer.set_bytes_in_last_block(1).unwrap();
            set_format_zip(&mut writer).unwrap();
            writer.set_options(Some("encryption=aes128")).unwrap();
            writer
                .set_passphrase_callback(move || {
                    calls_cb.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    Some("cb-secret".to_owned())
                })
                .unwrap();
            writer
                .open_sink(Box::new(IoWriteSink::new(&mut out)))
                .unwrap();

            for name in ["a.txt", "b.txt"] {
                let spec = TestEntrySpec::file(name, format!("payload for {name}").into_bytes());
                writer.write_header(&spec.to_entry()).unwrap();
                writer.write_data(&spec.data).unwrap();
                writer.finish_entry().unwrap();
            }
            writer.close().unwrap();
        }
        assert_eq!(calls.load(std::sync::atomic::Ordering::Relaxed), 1);

        let decoded = read_all_zip(&out, true, None, Some("cb-secret"), 0).unwrap();
        assert_eq!(decoded.len(), 2);
        assert_eq!(decoded[0].1, b"payload for a.txt");
        assert_eq!(decoded[1].1, b"payload for b.txt");
    }

    #[test]
    fn zip64_forced_avoided_and_threshold_records() {
        let entries = vec![TestEntrySpec::file("z64.txt", b"zip64 payload".to_vec())];

        // Forced ZIP64 emits version_needed >= 45, 24-byte data descriptor,
        // Zip64 EOCD (PK\x06\x06), and Zip64 Locator (PK\x06\x07).
        let z64 = write_zip_archive(Some("zip64"), None, &entries, 0).unwrap();
        assert!(le16dec(&z64[4..6]).unwrap() >= 45);
        assert!(z64.windows(4).any(|w| w == SIG_ZIP64_EOCD));
        assert!(z64.windows(4).any(|w| w == SIG_ZIP64_LOCATOR));

        for seekable in [true, false] {
            let decoded = read_all_zip(&z64, seekable, None, None, 37).unwrap();
            assert_eq!(decoded.len(), 1);
            assert_eq!(decoded[0].1, b"zip64 payload");
        }

        // !zip64 omits Zip64 EOCD for normal archives and rejects >4 GiB entries.
        let no_z64 = write_zip_archive(Some("!zip64"), None, &entries, 0).unwrap();
        assert!(!no_z64.windows(4).any(|w| w == SIG_ZIP64_EOCD));
        assert!(!no_z64.windows(4).any(|w| w == SIG_ZIP64_LOCATOR));

        let mut sink = Vec::new();
        {
            let mut writer = ArchiveWriter::new();
            writer.set_bytes_in_last_block(1).unwrap();
            set_format_zip(&mut writer).unwrap();
            writer.set_options(Some("!zip64")).unwrap();
            writer
                .open_sink(Box::new(IoWriteSink::new(&mut sink)))
                .unwrap();

            let mut huge = ArchiveEntry::new();
            huge.set_pathname("huge.bin");
            huge.set_filetype(AE_IFREG);
            huge.set_mode(AE_IFREG | 0o644);
            huge.set_size((ZIP_4GB_MAX + 1) as i64);
            let err = writer.write_header(&huge).unwrap_err();
            assert_eq!(err.status(), ArchiveStatus::Failed);
            assert!(err.message().contains("Zip64"));

            // Writer remains usable after Failed entry.
            let small = TestEntrySpec::file("ok.txt", b"ok".to_vec());
            writer.write_header(&small.to_entry()).unwrap();
            writer.write_data(&small.data).unwrap();
            writer.finish_entry().unwrap();
            writer.close().unwrap();
        }
        let decoded = read_all_zip(&sink, true, None, None, 0).unwrap();
        assert_eq!(decoded.len(), 1);
        assert_eq!(decoded[0].0.pathname(), Some("ok.txt"));
        assert_eq!(decoded[0].1, b"ok");
    }

    #[test]
    fn zip64_central_directory_extra_and_eocd_at_64bit_offsets() {
        // Directly verify ZIP64 CD extra field & EOCD generation at >4 GiB
        // simulated offsets without allocating 4 GiB of memory.
        let mut fmt = ZipWriteFormat::new();
        fmt.written_bytes = ZIP_4GB_MAX + 100;

        let mut out = Vec::new();
        {
            let mut chain = crate::filters::chain::WriteFilterChain::from_writer(&mut out)
                .with_block_config(crate::filters::traits::BlockConfig::unbuffered());
            chain.open().unwrap();
            let mut base =
                crate::core::state::ArchiveBase::new(crate::core::state::ArchiveMagic::Write);
            let mut pass = crate::engine::write::WritePassphraseStore::new();
            let mut ctx = WriteContext::new(&mut base, &mut chain, &mut pass);

            let entry = TestEntrySpec::file("far.txt", b"abc".to_vec()).to_entry();
            fmt.write_header(&mut ctx, &entry).unwrap();
            fmt.write_data(&mut ctx, b"abc").unwrap();
            fmt.finish_entry(&mut ctx).unwrap();
            fmt.close(&mut ctx).unwrap();
            chain.close().unwrap();
        }

        // Central directory header must have 0xffffffff offset sentinel and 0x0001 Zip64 extra.
        let cd_pos = out.windows(4).position(|w| w == SIG_CENTRAL_DIR).unwrap();
        assert_eq!(
            le32dec(&out[cd_pos + 42..cd_pos + 46]).unwrap(),
            0xffff_ffff
        );
        assert!(le16dec(&out[cd_pos + 6..cd_pos + 8]).unwrap() >= 45);

        // Zip64 EOCD must record exact 64-bit central directory start offset.
        let z64_pos = out.windows(4).position(|w| w == SIG_ZIP64_EOCD).unwrap();
        assert_eq!(le64dec(&out[z64_pos + 24..z64_pos + 32]).unwrap(), 1);
        assert!(le64dec(&out[z64_pos + 48..z64_pos + 56]).unwrap() > ZIP_4GB_MAX);

        // Standard EOCD must clamp start offset to 0xffffffff.
        let eocd_pos = out.len() - 22;
        assert_eq!(&out[eocd_pos..eocd_pos + 4], SIG_EOCD);
        assert_eq!(
            le32dec(&out[eocd_pos + 16..eocd_pos + 20]).unwrap(),
            0xffff_ffff
        );
    }

    #[test]
    fn extra_fields_ut_cd_mtime_only_and_experimental_xl() {
        let entries = vec![TestEntrySpec::file("meta.txt", b"metadata".to_vec())];
        let zip = write_zip_archive(Some("experimental=1"), None, &entries, 0).unwrap();

        // Inspect local extra fields: ux, UT (flags=7: mtime+atime+ctime), xl.
        let lfn_len = usize::from(le16dec(&zip[26..28]).unwrap());
        let lex_len = usize::from(le16dec(&zip[28..30]).unwrap());
        let local_extra = &zip[30 + lfn_len..30 + lfn_len + lex_len];
        let mut saw_ux = false;
        let mut saw_ut_local = false;
        let mut saw_xl = false;
        let mut pos = 0;
        while pos + 4 <= local_extra.len() {
            let id = le16dec(&local_extra[pos..pos + 2]).unwrap();
            let sz = usize::from(le16dec(&local_extra[pos + 2..pos + 4]).unwrap());
            let body = &local_extra[pos + 4..pos + 4 + sz];
            match id {
                0x7875 => {
                    saw_ux = true;
                    assert_eq!(sz, 11);
                    assert_eq!(body[0], 1);
                    assert_eq!(le32dec(&body[2..6]).unwrap(), 1000);
                    assert_eq!(le32dec(&body[7..11]).unwrap(), 1000);
                }
                0x5455 => {
                    saw_ut_local = true;
                    assert_eq!(sz, 13); // 1 flag + 3 timestamps
                    assert_eq!(body[0], 0x07);
                    assert_eq!(le32dec(&body[1..5]).unwrap(), 1_700_000_000);
                    assert_eq!(le32dec(&body[5..9]).unwrap(), 1_700_000_100);
                    assert_eq!(le32dec(&body[9..13]).unwrap(), 1_700_000_200);
                }
                0x6c78 => {
                    saw_xl = true;
                    assert_eq!(sz, 9);
                    assert_eq!(body[0], 7);
                }
                _ => {}
            }
            pos += 4 + sz;
        }
        assert!(saw_ux && saw_ut_local && saw_xl);

        // Inspect central directory extra fields: UT must contain ONLY mtime (5 bytes).
        let cd_pos = zip.windows(4).position(|w| w == SIG_CENTRAL_DIR).unwrap();
        let cfn_len = usize::from(le16dec(&zip[cd_pos + 28..cd_pos + 30]).unwrap());
        let cex_len = usize::from(le16dec(&zip[cd_pos + 30..cd_pos + 32]).unwrap());
        let cd_extra = &zip[cd_pos + 46 + cfn_len..cd_pos + 46 + cfn_len + cex_len];
        let mut saw_ut_cd = false;
        pos = 0;
        while pos + 4 <= cd_extra.len() {
            let id = le16dec(&cd_extra[pos..pos + 2]).unwrap();
            let sz = usize::from(le16dec(&cd_extra[pos + 2..pos + 4]).unwrap());
            let body = &cd_extra[pos + 4..pos + 4 + sz];
            if id == 0x5455 {
                saw_ut_cd = true;
                assert_eq!(sz, 5);
                assert_eq!(body[0], 0x01);
                assert_eq!(le32dec(&body[1..5]).unwrap(), 1_700_000_000);
            }
            pos += 4 + sz;
        }
        assert!(saw_ut_cd);

        // Streamable reader recovers exact mode 0o644 via 'xl' extra field!
        let streamed = read_all_zip(&zip, false, None, None, 0).unwrap();
        assert_eq!(streamed[0].0.perm(), 0o644);
    }

    #[test]
    fn hdrcharset_utf8_and_cp437_encoding() {
        let entries = vec![TestEntrySpec::file("café.txt", b"espresso".to_vec())];

        // Explicit UTF-8 sets bit 11 (ZIP_ENTRY_FLAG_UTF8_NAME) and writes UTF-8 bytes.
        let utf8_zip = write_zip_archive(Some("hdrcharset=UTF-8"), None, &entries, 0).unwrap();
        let utf8_flags = le16dec(&utf8_zip[6..8]).unwrap();
        assert_ne!(utf8_flags & ZIP_ENTRY_FLAG_UTF8_NAME, 0);
        let utf8_fn_len = usize::from(le16dec(&utf8_zip[26..28]).unwrap());
        assert_eq!(&utf8_zip[30..30 + utf8_fn_len], "café.txt".as_bytes());
        let decoded_utf8 = read_all_zip(&utf8_zip, true, None, None, 0).unwrap();
        assert!(matches!(
            decoded_utf8[0].0.pathname(),
            Some("café.txt" | "cafe\u{301}.txt")
        ));
        assert_eq!(decoded_utf8[0].1, b"espresso");

        // Explicit CP437 encodes 'é' as 0x82 and leaves bit 11 cleared.
        let cp437_zip = write_zip_archive(Some("hdrcharset=CP437"), None, &entries, 0).unwrap();
        let cp437_flags = le16dec(&cp437_zip[6..8]).unwrap();
        assert_eq!(cp437_flags & ZIP_ENTRY_FLAG_UTF8_NAME, 0);
        let fn_len = usize::from(le16dec(&cp437_zip[26..28]).unwrap());
        assert_eq!(&cp437_zip[30..30 + fn_len], b"caf\x82.txt");

        let decoded_cp437 =
            read_all_zip(&cp437_zip, true, Some("hdrcharset=CP437"), None, 0).unwrap();
        assert!(matches!(
            decoded_cp437[0].0.pathname(),
            Some("café.txt" | "cafe\u{301}.txt")
        ));
        assert_eq!(decoded_cp437[0].1, b"espresso");

        // Unmappable character under CP437 produces Warn while still writing entry.
        let mut out = Vec::new();
        {
            let mut writer = ArchiveWriter::new();
            writer.set_bytes_in_last_block(1).unwrap();
            set_format_zip(&mut writer).unwrap();
            writer.set_options(Some("hdrcharset=CP437")).unwrap();
            writer
                .open_sink(Box::new(IoWriteSink::new(&mut out)))
                .unwrap();
            let entry = TestEntrySpec::file("日本語.txt", b"hi".to_vec()).to_entry();
            let st = writer.write_header(&entry).unwrap();
            assert_eq!(st, ArchiveStatus::Warn);
            writer.write_data(b"hi").unwrap();
            writer.finish_entry().unwrap();
            writer.close().unwrap();
        }
        assert!(!out.is_empty());
    }

    #[test]
    fn empty_archive_unsupported_filetypes_invalid_paths_and_options() {
        // 0-entry archive writes exact 22-byte EOCD and reads back cleanly.
        let empty = write_zip_archive(None, None, &[], 0).unwrap();
        assert_eq!(empty.len(), 22);
        assert_eq!(&empty[0..4], SIG_EOCD);
        assert!(read_all_zip(&empty, true, None, None, 0)
            .unwrap()
            .is_empty());

        // Unsupported filetypes & bad paths fail entry without poisoning archive.
        let mut out = Vec::new();
        {
            let mut writer = ArchiveWriter::new();
            writer.set_bytes_in_last_block(1).unwrap();
            set_format_zip(&mut writer).unwrap();
            writer
                .open_sink(Box::new(IoWriteSink::new(&mut out)))
                .unwrap();

            // Missing pathname
            let mut no_path = ArchiveEntry::new();
            no_path.set_filetype(AE_IFREG);
            assert_eq!(
                writer.write_header(&no_path).unwrap_err().status(),
                ArchiveStatus::Failed
            );

            // Empty pathname
            let mut empty_path = ArchiveEntry::new();
            empty_path.set_pathname("");
            empty_path.set_filetype(AE_IFREG);
            assert_eq!(
                writer.write_header(&empty_path).unwrap_err().status(),
                ArchiveStatus::Failed
            );

            // Overlong pathname (> 65535)
            let mut long_path = ArchiveEntry::new();
            long_path.set_pathname(&"a".repeat(65_536));
            long_path.set_filetype(AE_IFREG);
            assert_eq!(
                writer.write_header(&long_path).unwrap_err().status(),
                ArchiveStatus::Failed
            );

            // Unsupported filetypes: FIFO, char, block, socket
            for ft in [AE_IFIFO, AE_IFCHR, AE_IFBLK, AE_IFSOCK] {
                let mut e = ArchiveEntry::new();
                e.set_pathname("special");
                e.set_filetype(ft);
                e.set_mode(ft | 0o644);
                assert_eq!(
                    writer.write_header(&e).unwrap_err().status(),
                    ArchiveStatus::Failed
                );
            }

            // Valid entry still succeeds, and extra write_data beyond declared size is clamped.
            let mut valid = ArchiveEntry::new();
            valid.set_pathname("clamped.txt");
            valid.set_filetype(AE_IFREG);
            valid.set_mode(AE_IFREG | 0o644);
            valid.set_size(5);
            writer.write_header(&valid).unwrap();
            assert_eq!(writer.write_data(b"1234567890").unwrap(), 5);
            assert_eq!(writer.write_data(b"extra").unwrap(), 0);
            writer.finish_entry().unwrap();
            writer.close().unwrap();
        }
        let decoded = read_all_zip(&out, true, None, None, 0).unwrap();
        assert_eq!(decoded.len(), 1);
        assert_eq!(decoded[0].0.pathname(), Some("clamped.txt"));
        assert_eq!(decoded[0].1, b"12345");

        // Option validation & fakecrc32.
        let mut w = ArchiveWriter::new();
        set_format_zip(&mut w).unwrap();
        assert!(w.set_options(Some("compression=invalid")).is_err());
        assert!(w.set_options(Some("encryption=bogus")).is_err());
        assert!(w.set_options(Some("threads=notanumber")).is_err());
        assert!(w.set_options(Some("threads=0")).is_ok());
        assert!(w.set_options(Some("threads=2")).is_ok());
        assert!(w.set_options(Some("unknown-opt=1")).is_err());

        let fake_crc_zip = write_zip_archive(
            Some("fakecrc32=1,compression=store"),
            None,
            &[TestEntrySpec::file("f.txt", b"hello".to_vec())],
            0,
        )
        .unwrap();
        let cd_pos = fake_crc_zip
            .windows(4)
            .position(|w| w == SIG_CENTRAL_DIR)
            .unwrap();
        assert_eq!(le32dec(&fake_crc_zip[cd_pos + 16..cd_pos + 20]).unwrap(), 0);
    }

    #[test]
    fn zstd_large_multiblock_emits_single_frame_and_streams_cleanly() {
        // Build a > 1 MiB payload exercising all three RFC 8878 block types
        // (Compressed, RLE, and Raw incompressible) plus 0-byte and exact 128 KiB
        // boundary entries.
        let mut large_mixed = Vec::with_capacity(12 * ZSTD_MAX_BLOCK_SIZE + 137);
        // 4 compressible blocks (512 KiB)
        for i in 0..(4 * ZSTD_MAX_BLOCK_SIZE) {
            large_mixed.push(b"libarchive-zstd-single-frame-streaming-"[i % 39]);
        }
        // 3 RLE blocks (384 KiB of constant bytes)
        large_mixed.extend(std::iter::repeat_n(0xA5u8, 3 * ZSTD_MAX_BLOCK_SIZE));
        // 5 incompressible pseudo-random blocks + 137 trailing bytes (> 1.5 MiB total)
        let mut state: u64 = 0x9E37_79B9_7F4A_7C15;
        for _ in 0..(5 * ZSTD_MAX_BLOCK_SIZE + 137) {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            large_mixed.push((state >> 24) as u8);
        }
        assert!(large_mixed.len() > 1024 * 1024);

        let exact_128k: Vec<u8> = (0..ZSTD_MAX_BLOCK_SIZE)
            .map(|i| ((i.wrapping_mul(37) ^ (i >> 6)) & 0xff) as u8)
            .collect();

        let entries = vec![
            TestEntrySpec::file("empty.bin", Vec::new()),
            TestEntrySpec::file("exact_128k.bin", exact_128k.clone()),
            TestEntrySpec::file("large_mixed.bin", large_mixed.clone()),
            TestEntrySpec::file("tail.txt", b"after-large-zstd".to_vec()),
        ];

        // 1. Unencrypted: verify the > 1 MiB payload is strictly ONE RFC 8878 Zstandard frame.
        let zip = write_zip_archive(Some("compression=zstd"), None, &entries, 8191).unwrap();

        // Locate `large_mixed.bin`'s local header and central directory compressed size.
        let mut cd_pos = zip.windows(4).position(|w| w == SIG_CENTRAL_DIR).unwrap();
        let mut found_large = false;
        while cd_pos + 46 <= zip.len() && &zip[cd_pos..cd_pos + 4] == SIG_CENTRAL_DIR {
            let fn_len = usize::from(le16dec(&zip[cd_pos + 28..cd_pos + 30]).unwrap());
            let ex_len = usize::from(le16dec(&zip[cd_pos + 30..cd_pos + 32]).unwrap());
            let cm_len = usize::from(le16dec(&zip[cd_pos + 32..cd_pos + 34]).unwrap());
            let name = &zip[cd_pos + 46..cd_pos + 46 + fn_len];
            if name == b"large_mixed.bin" {
                let comp_size = le32dec(&zip[cd_pos + 20..cd_pos + 24]).unwrap() as usize;
                let loc_off = le32dec(&zip[cd_pos + 42..cd_pos + 46]).unwrap() as usize;
                let lfn_len = usize::from(le16dec(&zip[loc_off + 26..loc_off + 28]).unwrap());
                let lex_len = usize::from(le16dec(&zip[loc_off + 28..loc_off + 30]).unwrap());
                let payload_start = loc_off + 30 + lfn_len + lex_len;
                let payload = &zip[payload_start..payload_start + comp_size];

                // Decode ONLY ONE frame with ruzstd::decoding::FrameDecoder;
                // it must consume every compressed byte and produce the entire > 1 MiB file.
                let mut cursor = payload;
                let mut frame_dec = ruzstd::decoding::FrameDecoder::new();
                frame_dec.reset(&mut cursor).unwrap();
                let mut single_frame_out = Vec::with_capacity(large_mixed.len());
                let mut tmp = [0u8; 32 * 1024];
                while !frame_dec.is_finished() || frame_dec.can_collect() > 0 {
                    if frame_dec.can_collect() == 0 {
                        frame_dec
                            .decode_blocks(
                                &mut cursor,
                                ruzstd::decoding::BlockDecodingStrategy::UptoBlocks(1),
                            )
                            .unwrap();
                    }
                    let n = std::io::Read::read(&mut frame_dec, &mut tmp).unwrap();
                    single_frame_out.extend_from_slice(&tmp[..n]);
                }
                assert!(
                    cursor.is_empty(),
                    "expected a single Zstandard frame with 0 trailing bytes, found {} trailing bytes",
                    cursor.len()
                );
                assert_eq!(single_frame_out, large_mixed);
                found_large = true;
                break;
            }
            cd_pos += 46 + fn_len + ex_len + cm_len;
        }
        assert!(found_large);

        // Verify seekable and streamable (including small chunk sizes) decode cleanly.
        for (seekable, read_chunk) in [(true, 0usize), (false, 0), (false, 137)] {
            let decoded = read_all_zip(&zip, seekable, None, None, read_chunk).unwrap();
            assert_eq!(decoded.len(), 4);
            assert!(decoded[0].1.is_empty());
            assert_eq!(decoded[1].1, exact_128k);
            assert_eq!(decoded[2].1, large_mixed);
            assert_eq!(decoded[3].1, b"after-large-zstd");
        }

        // 2. Encrypted > 1 MiB Zstd entries (Traditional, WinZip AES-128, WinZip AES-256).
        for enc_opt in [
            "compression=zstd,encryption=traditional",
            "compression=zstd,encryption=aes128",
            "compression=zstd,encryption=aes256",
        ] {
            let enc_zip =
                write_zip_archive(Some(enc_opt), Some("zstd-big-secret"), &entries, 16_384)
                    .unwrap();
            for (seekable, read_chunk) in [(true, 0usize), (false, 0), (false, 251)] {
                let decoded = read_all_zip(
                    &enc_zip,
                    seekable,
                    None,
                    Some("zstd-big-secret"),
                    read_chunk,
                )
                .unwrap();
                assert_eq!(decoded.len(), 4, "opt={enc_opt} seekable={seekable}");
                assert!(decoded[0].1.is_empty());
                assert_eq!(decoded[1].1, exact_128k);
                assert_eq!(decoded[2].1, large_mixed);
                assert_eq!(decoded[3].1, b"after-large-zstd");
            }
        }
    }
}
