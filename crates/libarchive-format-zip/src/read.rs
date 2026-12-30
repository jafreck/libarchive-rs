//! Streaming and seekable ZIP / ZIP64 archive readers (`#![forbid(unsafe_code)]`).
//!
//! Mirrors `libarchive/archive_read_support_format_zip.c` in 100% safe Rust:
//! - Dual `ReadFormat` registration: [`ZipStreamableReadFormat`] (bid 29) and
//!   [`ZipSeekableReadFormat`] (bid 32), both sharing module name `"zip"`.
//! - Compression methods: Store (0), Deflate (8), Deflate64 (9), Bzip2 (12),
//!   LZMA1 (14), Zstd (93), XZ (95), and PPMd8 (98).
//! - Encryption: Traditional PKWARE ZipCrypto and WinZip AES-128/192/256
//!   (AE-1 & AE-2 with constant-time PBKDF2-SHA1 password verification and
//!   HMAC-SHA1 10-byte authentication tag verification).
//! - Extra fields: ZIP64 (`0x0001`), NTFS (`0x000a`), PKWARE Unix (`0x000d`),
//!   Extended Timestamp `UT` (`0x5455`), Info-ZIP Unix `UX`/`Ux`/`ux`
//!   (`0x5855`/`0x7855`/`0x7875`), experimental `xl` (`0x6c78`), Info-ZIP
//!   Unicode Path (`0x7075`), and WinZip AES (`0x9901`).
//! - Options: `compat-2x`, `hdrcharset`, `ignorecrc32`, `mac-ext`.
//! - Strict malformed-ZIP hardening (CVE-2025-1632): checked integer arithmetic,
//!   bounded lookahead/allocations, central directory entry cap, symlink and
//!   Mac metadata caps, and declared-size overflow enforcement during streaming.

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::io::{self, Read};

use libarchive_core::codes::{EncryptionStatus, FormatCode, ReadFormatCaps};
use libarchive_core::endian::{le16dec, le32dec, le64dec};
use libarchive_core::error::{
    ArchiveError, ArchiveResult, ArchiveStatus, ARCHIVE_ERRNO_FILE_FORMAT, ARCHIVE_ERRNO_MISC,
};
use libarchive_core::options::OptionOutcome;
use libarchive_core::string::{ArchiveString, StringConv};
use libarchive_core::time::{dos_to_unix, ntfs_to_unix};
use libarchive_crypto::crc32::crc32_update;
use libarchive_crypto::cryptor::{
    AesCtr, WinZipAesKeys, WinZipAesStrength, ZipCrypto, ZIPCRYPTO_HEADER_SIZE,
};
use libarchive_crypto::hmac::{HmacSha1, WINZIP_AUTH_CODE_LEN};
use libarchive_engine::read::{
    ArchiveReader, ReadContext, ReadDataStatus, ReadFormat, ReadFormatFactory,
};
use libarchive_entry::entry::{ArchiveEntry, AE_IFDIR, AE_IFIFO, AE_IFLNK, AE_IFMT, AE_IFREG};
use libarchive_filters::gzip::InflateState;
use libarchive_filters::traits::{ReadStream, SeekWhence};
use libarchive_filters::xz::Lzma1Props;
use libarchive_ppmd::common::{ByteIn, DEFAULT_MAX_MEM_SIZE};
use libarchive_ppmd::ppmd8::Ppmd8;
use lzma_rust2::{
    lzma_get_memory_usage_by_props, Action as LzmaAction, LzmaStream, Status as LzmaStatus,
    XzStream,
};
use ruzstd::decoding::errors::{FrameDecoderError, ReadFrameHeaderError};
use ruzstd::decoding::{BlockDecodingStrategy, FrameDecoder};

use crate::deflate64::Deflate64Decoder;

// ---------------------------------------------------------------------------
// Constants & security limits
// ---------------------------------------------------------------------------

/// Length of fixed ZIP local file header (excluding filename and extra fields).
const ZIP_LOCHDR_LEN: usize = 30;

/// Length of fixed ZIP central directory header.
const ZIP_CDHDR_LEN: usize = 46;

/// Length of fixed End of Central Directory (EOCD) record.
const ZIP_EOCD_LEN: usize = 22;

/// Length of ZIP64 EOCD locator record.
const ZIP64_LOCATOR_LEN: usize = 20;

/// Minimum length of ZIP64 EOCD record.
const ZIP64_EOCD_MIN_LEN: u64 = 56;

/// Maximum accepted ZIP64 EOCD record size (matching libarchive).
const ZIP64_EOCD_MAX_LEN: u64 = 16_384;

/// Maximum tail window scanned backwards for EOCD (64 KiB max comment + 22 bytes).
const ZIP_EOCD_SEARCH_MAX: u64 = 65_535 + 22;

/// Maximum Mac AppleDouble metadata entry size (10 MiB, matching `ZIP_MAX_METADATA`).
const ZIP_MAX_METADATA_BYTES: u64 = 10 * 1024 * 1024;

/// Maximum compressed and uncompressed symlink target length (64 KiB).
const ZIP_MAX_SYMLINK_BYTES: u64 = 64 * 1024;

/// Maximum LZMA1 decoder memory usage in KiB (576 MiB, matching `MAX_DECODER_SIZE`).
const MAX_LZMA_DECODER_KB: u32 = 576 * 1024;

/// Maximum XZ decoder memory usage in KiB (1 GiB, matching libarchive).
const MAX_XZ_DECODER_KB: u32 = 1024 * 1024;

/// Maximum Zstandard decoder window size (128 MiB).
const MAX_ZSTD_WINDOW_BYTES: u64 = 128 * 1024 * 1024;

/// Maximum number of central directory entries accepted (CVE-2025-1632 / OOM hardening).
const MAX_CENTRAL_DIR_ENTRIES: usize = 4_000_000;

/// Maximum passphrase retry attempts per encrypted entry (matching libarchive).
const MAX_PASSPHRASE_RETRIES: usize = 10_000;

/// Streaming output chunk size (64 KiB, O(1) memory).
const STREAM_CHUNK_SIZE: usize = 64 * 1024;

/// Decryption lookahead buffer size (64 KiB, O(1) memory).
const DECRYPT_BUF_SIZE: usize = 64 * 1024;

/// Maximum unconsumed input holdback kept before `ctx.consume` / HMAC update
/// while feeding `lzma_rust2::LzmaStream`, whose internal carry buffer holds
/// at most 40 bytes (`CARRY_CAP`). Keeping at least 40 bytes unconsumed until
/// `StreamEnd` guarantees bytes past the LZMA EOS are never prematurely
/// consumed from `ctx` or hashed into WinZip AES HMAC.
const LZMA_HOLDBACK_MAX: usize = 64;

/// ZIP signatures.
const SIG_LOCAL_HEADER: &[u8; 4] = b"PK\x03\x04";
const SIG_CENTRAL_DIR: &[u8; 4] = b"PK\x01\x02";
const SIG_EOCD: &[u8; 4] = b"PK\x05\x06";
const SIG_ZIP64_EOCD: &[u8; 4] = b"PK\x06\x06";
const SIG_ZIP64_LOCATOR: &[u8; 4] = b"PK\x06\x07";
const SIG_DATA_DESC: &[u8; 4] = b"PK\x07\x08";
const SIG_PK78_U32: u32 = 0x0807_4b50;

/// General purpose bit flags (`zip_flags`).
const ZIP_ENCRYPTED: u16 = 1 << 0;
const ZIP_LENGTH_AT_END: u16 = 1 << 3;
const ZIP_STRONG_ENCRYPTED: u16 = 1 << 6;
const ZIP_UTF8_NAME: u16 = 1 << 11;
const ZIP_CENTRAL_DIRECTORY_ENCRYPTED: u16 = 1 << 13;

/// Internal entry metadata flags (`flags`).
const LA_USED_ZIP64: u8 = 1 << 0;
const LA_FROM_CENTRAL_DIRECTORY: u8 = 1 << 1;
const LA_MTIME_FROM_EXTRA: u8 = 1 << 2;
const LA_ATIME_FROM_EXTRA: u8 = 1 << 3;
const LA_CTIME_FROM_EXTRA: u8 = 1 << 4;
const LA_NTFS_MTIME: u8 = 1 << 5;
const LA_NTFS_ATIME: u8 = 1 << 6;
const LA_NTFS_BTIME: u8 = 1 << 7;

/// Compression method identifiers.
const COMP_STORE: u16 = 0;
const COMP_DEFLATE: u16 = 8;
const COMP_DEFLATE64: u16 = 9;
const COMP_BZIP2: u16 = 12;
const COMP_LZMA: u16 = 14;
const COMP_ZSTD: u16 = 93;
const COMP_XZ: u16 = 95;
const COMP_PPMD8: u16 = 98;
const COMP_WINZIP_AES: u16 = 99;

/// WinZip AES vendor versions.
const AES_VENDOR_AE_1: u16 = 0x0001;
const AES_VENDOR_AE_2: u16 = 0x0002;

/// Zstandard magic numbers.
const ZSTD_MAGIC: u32 = 0xFD2F_B528;
const ZSTD_SKIPPABLE_START: u32 = 0x184D_2A50;
const ZSTD_SKIPPABLE_MASK: u32 = 0xFFFF_FFF0;

/// Maximum strong-encryption decryption header remaining size (`1 << 18`).
const MAX_STRONG_ENC_HDR_SIZE: u32 = 1 << 18;

// ---------------------------------------------------------------------------
// Compression method display names (matching archive_read_support_format_zip.c)
// ---------------------------------------------------------------------------

fn compression_name(compression: u16) -> &'static str {
    match compression {
        0 => "uncompressed",
        1 => "shrinking",
        2 => "reduced-1",
        3 => "reduced-2",
        4 => "reduced-3",
        5 => "reduced-4",
        6 => "imploded",
        7 | 11 | 13 | 15 | 16 | 17 => "reserved",
        8 => "deflation",
        9 => "deflation-64-bit",
        10 => "ibm-terse",
        12 => "bzip",
        14 => "lzma",
        18 => "ibm-terse-new",
        19 => "ibm-lz777",
        93 => "zstd",
        95 => "xz",
        96 => "jpeg",
        97 => "wav-pack",
        98 => "ppmd-1",
        99 => "aes",
        _ => "??",
    }
}

/// Interpret a raw 32-bit Unix timestamp from ZIP extra fields (`UT`/`UX`/`0x000d`),
/// matching `to_time_t()` in `archive_read_support_format_zip.c` (issue #3550).
#[inline]
fn zip_unix_time_to_i64(raw: u32) -> i64 {
    const YEAR_1960_OFFSET: i32 = (10 * 365 + 3) * 24 * 60 * 60;
    let signed = raw as i32;
    if signed >= -YEAR_1960_OFFSET {
        i64::from(signed)
    } else {
        i64::from(raw)
    }
}

/// Safely read a little-endian integer of `size` bytes (`1`, `2`, `4`, or `8`).
fn read_le_varint_i64(bytes: &[u8]) -> Option<i64> {
    match bytes.len() {
        1 => Some(i64::from(bytes[0])),
        2 => Some(i64::from(le16dec(bytes)?)),
        4 => Some(i64::from(le32dec(bytes)?)),
        8 => {
            let v = le64dec(bytes)?;
            i64::try_from(v).ok()
        }
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// Per-entry metadata structure
// ---------------------------------------------------------------------------

#[derive(Debug, Default, Clone, Copy)]
struct WinZipAesExtra {
    vendor: u16,
    strength: u8,
    compression: u16,
}

#[derive(Debug, Default, Clone, Copy)]
struct ZipEntryMeta {
    local_header_offset: i64,
    compressed_size: i64,
    uncompressed_size: i64,
    gid: i64,
    uid: i64,
    cd_name_start: u32,
    cd_name_len: u32,
    mtime: i64,
    atime: i64,
    ctime: i64,
    btime: i64,
    mtime_ns: u32,
    atime_ns: u32,
    btime_ns: u32,
    crc32: u32,
    mode: u32,
    zip_flags: u16,
    compression: u16,
    system: u8,
    flags: u8,
    decdat: u8,
    aes_extra: WinZipAesExtra,
}

impl ZipEntryMeta {
    /// True if this entry has declared a specific uncompressed size.
    #[inline]
    fn size_is_set(&self) -> bool {
        (self.zip_flags & ZIP_LENGTH_AT_END) == 0
            || (self.uncompressed_size > 0 && self.uncompressed_size != 0xffff_ffff)
    }

    #[inline]
    fn is_length_at_end(&self) -> bool {
        (self.zip_flags & ZIP_LENGTH_AT_END) != 0
    }
}

// ---------------------------------------------------------------------------
// Unified decryption + exact-consumption lookahead buffer
// ---------------------------------------------------------------------------

enum ActiveCipher {
    ZipCrypto(ZipCrypto),
    WinZipAes(Box<AesCtr>),
}

#[derive(Default)]
struct DecryptBuf {
    cipher: Option<ActiveCipher>,
    hmac: Option<HmacSha1>,
    buf: Vec<u8>,
    pos: usize,
    len: usize,
}

impl DecryptBuf {
    fn reset(&mut self) {
        self.cipher = None;
        self.hmac = None;
        self.pos = 0;
        self.len = 0;
    }

    #[inline]
    fn is_encrypted(&self) -> bool {
        self.cipher.is_some()
    }

    #[inline]
    fn has_hmac(&self) -> bool {
        self.hmac.is_some()
    }

    #[inline]
    fn buffered_len(&self) -> usize {
        self.len - self.pos
    }

    fn ensure_buf(&mut self) {
        if self.buf.len() < DECRYPT_BUF_SIZE {
            self.buf.resize(DECRYPT_BUF_SIZE, 0);
        }
    }

    /// Decrypt and consume an exact small header directly from `ctx` (for LZMA/PPMd8
    /// headers), updating HMAC if WinZip AES is active.
    fn read_header_exact(
        &mut self,
        ctx: &mut ReadContext<'_>,
        out: &mut [u8],
    ) -> ArchiveResult<()> {
        let len = out.len();
        let raw = ctx.peek(len)?;
        if raw.len() < len {
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_FILE_FORMAT,
                "Truncated ZIP file data",
            ));
        }
        let slice = &raw[..len];
        if let Some(hmac) = self.hmac.as_mut() {
            hmac.update(slice);
        }
        match self.cipher.as_mut() {
            Some(ActiveCipher::ZipCrypto(zc)) => {
                for (dst, &src) in out.iter_mut().zip(slice.iter()) {
                    *dst = zc.decrypt_byte(src);
                }
            }
            Some(ActiveCipher::WinZipAes(aes)) => {
                aes.apply_keystream_b2b(slice, out).map_err(|e| {
                    ArchiveError::fatal(ARCHIVE_ERRNO_MISC, format!("AES decryption error: {e}"))
                })?;
            }
            None => {
                out.copy_from_slice(slice);
            }
        }
        ctx.consume(len as u64)?;
        Ok(())
    }

    /// Ensure decrypted lookahead bytes are available (at least `min_avail`
    /// when possible, bounded by `max_avail`).
    ///
    /// Populates `self.buf[pos..len]` and returns the number of decrypted
    /// bytes available (capped at `max_avail`). Compaction via `copy_within`
    /// only runs when `self.pos >= self.buf.len() / 2` or the remaining tail
    /// space cannot satisfy `min_avail`.
    fn fill_encrypted_lookahead(
        &mut self,
        ctx: &mut ReadContext<'_>,
        min_avail: usize,
        max_avail: usize,
    ) -> ArchiveResult<usize> {
        if max_avail == 0 {
            return Ok(0);
        }
        self.ensure_buf();
        let cap = self.buf.len();
        let want = max_avail.min(cap);
        let min_needed = min_avail.max(1).min(want);
        let already = self.len - self.pos;
        if already >= want {
            return Ok(want);
        }

        let tail_space = cap - self.len;
        let need_for_min = min_needed.saturating_sub(already);
        if self.pos > 0 && (self.pos >= cap / 2 || tail_space < need_for_min) {
            self.buf.copy_within(self.pos..self.len, 0);
            self.len -= self.pos;
            self.pos = 0;
        }

        let space = cap - self.len;
        if space == 0 {
            return Ok(already.min(max_avail));
        }

        let peek_req = min_needed.max(already.saturating_add(1));
        let raw = ctx.peek(peek_req)?;
        let raw_avail = raw.len().min(want);
        if raw_avail > already {
            let to_decrypt = (raw_avail - already).min(space);
            if to_decrypt > 0 {
                let src = &raw[already..already + to_decrypt];
                let dst = &mut self.buf[self.len..self.len + to_decrypt];
                match self.cipher.as_mut() {
                    Some(ActiveCipher::ZipCrypto(zc)) => {
                        for (d, &s) in dst.iter_mut().zip(src.iter()) {
                            *d = zc.decrypt_byte(s);
                        }
                    }
                    Some(ActiveCipher::WinZipAes(aes)) => {
                        aes.apply_keystream_b2b(src, dst).map_err(|e| {
                            ArchiveError::fatal(
                                ARCHIVE_ERRNO_MISC,
                                format!("AES decryption error: {e}"),
                            )
                        })?;
                    }
                    None => {}
                }
                self.len += to_decrypt;
            }
        }
        Ok((self.len - self.pos).min(max_avail))
    }

    #[inline]
    fn decrypted_slice(&self, max_len: usize) -> &[u8] {
        let avail = (self.len - self.pos).min(max_len);
        &self.buf[self.pos..self.pos + avail]
    }

    /// Consume `n` previously-peeked bytes from `ctx`, updating HMAC with the
    /// raw ciphertext bytes first.
    fn consume_bytes(&mut self, ctx: &mut ReadContext<'_>, n: usize) -> ArchiveResult<()> {
        if n == 0 {
            return Ok(());
        }
        if let Some(hmac) = self.hmac.as_mut() {
            let raw = ctx.peek(n)?;
            if raw.len() < n {
                return Err(ArchiveError::fatal(
                    ARCHIVE_ERRNO_FILE_FORMAT,
                    "Truncated ZIP file data",
                ));
            }
            hmac.update(&raw[..n]);
        }
        ctx.consume(n as u64)?;
        if self.is_encrypted() {
            let avail = self.len - self.pos;
            let drop = n.min(avail);
            self.pos += drop;
            if self.pos == self.len {
                self.pos = 0;
                self.len = 0;
            }
        }
        Ok(())
    }

    /// Discard any unconsumed decrypted lookahead bytes at end-of-entry without
    /// consuming them from `ctx` (leaving HMAC auth code / data descriptor intact).
    #[inline]
    fn discard_lookahead(&mut self) {
        self.pos = 0;
        self.len = 0;
    }
}

/// Ephemeral per-`read_data` adapter providing decrypted exact-consumption reads
/// to pull-based decoders (`ZipBzip2Decoder`, `FrameDecoder`, `Ppmd8`).
struct DecryptReadAdapter<'a, 'b> {
    ctx: &'a mut ReadContext<'b>,
    decrypt: &'a mut DecryptBuf,
    entry_bytes_remaining: &'a mut i64,
    entry_compressed_bytes_read: &'a mut i64,
    length_at_end: bool,
    eof_hit: bool,
}

impl<'a, 'b> DecryptReadAdapter<'a, 'b> {
    #[inline]
    fn max_readable(&self) -> usize {
        if self.length_at_end {
            STREAM_CHUNK_SIZE
        } else if *self.entry_bytes_remaining <= 0 {
            0
        } else {
            usize::try_from(*self.entry_bytes_remaining)
                .unwrap_or(STREAM_CHUNK_SIZE)
                .min(STREAM_CHUNK_SIZE)
        }
    }

    /// Peek at least `min` decrypted bytes (or fewer at EOF) without consuming.
    fn peek_decrypted(&mut self, min: usize) -> ArchiveResult<&[u8]> {
        let limit = if self.length_at_end {
            min.max(1).max(STREAM_CHUNK_SIZE)
        } else if *self.entry_bytes_remaining <= 0 {
            return Ok(&[]);
        } else {
            usize::try_from(*self.entry_bytes_remaining).unwrap_or(usize::MAX)
        };
        let req = min.max(1).min(limit);
        if self.decrypt.is_encrypted() {
            let want = req.min(DECRYPT_BUF_SIZE);
            if self.decrypt.buffered_len() < want {
                let _ = self
                    .decrypt
                    .fill_encrypted_lookahead(self.ctx, want, limit)?;
            }
            Ok(self.decrypt.decrypted_slice(limit))
        } else {
            let raw = self.ctx.peek(req)?;
            let take = raw.len().min(limit);
            Ok(&raw[..take])
        }
    }

    fn consume_decrypted(&mut self, n: usize) -> ArchiveResult<()> {
        if n == 0 {
            return Ok(());
        }
        self.decrypt.consume_bytes(self.ctx, n)?;
        let n_i64 = i64::try_from(n).unwrap_or(i64::MAX);
        *self.entry_compressed_bytes_read = self.entry_compressed_bytes_read.saturating_add(n_i64);
        if !self.length_at_end {
            *self.entry_bytes_remaining = self.entry_bytes_remaining.saturating_sub(n_i64);
        }
        Ok(())
    }
}

impl Read for DecryptReadAdapter<'_, '_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let max = self.max_readable().min(buf.len());
        if max == 0 {
            return Ok(0);
        }
        let slice = self.peek_decrypted(1).map_err(io::Error::from)?;
        if slice.is_empty() {
            return Ok(0);
        }
        let take = slice.len().min(max);
        buf[..take].copy_from_slice(&slice[..take]);
        self.consume_decrypted(take).map_err(io::Error::from)?;
        Ok(take)
    }
}

impl ByteIn for DecryptReadAdapter<'_, '_> {
    fn read_byte(&mut self) -> u8 {
        if !self.length_at_end && *self.entry_bytes_remaining <= 0 {
            self.eof_hit = true;
            return 0;
        }
        let byte = match self.peek_decrypted(1) {
            Ok(s) if !s.is_empty() => s[0],
            _ => {
                self.eof_hit = true;
                return 0;
            }
        };
        if self.consume_decrypted(1).is_err() {
            self.eof_hit = true;
            return 0;
        }
        byte
    }
}

// ---------------------------------------------------------------------------
// Exact-consumption pure-Rust single-stream Bzip2 decoder (ZIP method 12)
// ---------------------------------------------------------------------------
//
// Operates directly on `DecryptReadAdapter` per call while keeping `nbits < 8`,
// guaranteeing zero over-consumption past the bzip2 EOS marker + stream CRC
// (critical for WinZip AES auth tags and streaming data descriptors).

const BZ2_BLOCK_MAGIC: u64 = 0x3141_5926_5359;
const BZ2_EOS_MAGIC: u64 = 0x1772_4538_5090;
const BZ2_MAX_SELECTORS: usize = 18_002;
const BZ2_MAX_ALPHA: usize = 258;
const BZ2_MAX_CODE_LEN: usize = 20;
const BZ2_GROUP_SIZE: usize = 50;

const fn build_bz2_crc_table() -> [u32; 256] {
    let mut table = [0u32; 256];
    let mut i = 0usize;
    while i < 256 {
        let mut c = (i as u32) << 24;
        let mut j = 0;
        while j < 8 {
            if (c & 0x8000_0000) != 0 {
                c = (c << 1) ^ 0x04C1_1DB7;
            } else {
                c <<= 1;
            }
            j += 1;
        }
        table[i] = c;
        i += 1;
    }
    table
}

static BZ2_CRC_TABLE: [u32; 256] = build_bz2_crc_table();

#[derive(Debug, Clone, Copy)]
struct Bz2Crc {
    state: u32,
}

impl Bz2Crc {
    #[inline]
    const fn new() -> Self {
        Self { state: 0xFFFF_FFFF }
    }

    #[inline]
    fn update_byte(&mut self, b: u8) {
        let idx = ((self.state >> 24) as u8 ^ b) as usize;
        self.state = (self.state << 8) ^ BZ2_CRC_TABLE[idx];
    }

    #[inline]
    fn update(&mut self, data: &[u8]) {
        let mut s = self.state;
        for &b in data {
            let idx = ((s >> 24) as u8 ^ b) as usize;
            s = (s << 8) ^ BZ2_CRC_TABLE[idx];
        }
        self.state = s;
    }

    #[inline]
    const fn finalize(self) -> u32 {
        !self.state
    }
}

struct Bz2Huff {
    min_len: usize,
    max_len: usize,
    first_code: [u32; BZ2_MAX_CODE_LEN + 1],
    limit_excl: [u32; BZ2_MAX_CODE_LEN + 1],
    first_sym: [u16; BZ2_MAX_CODE_LEN + 1],
    perm: Vec<u16>,
}

impl Bz2Huff {
    fn build(lens: &[u8]) -> ArchiveResult<Self> {
        let mut count = [0u32; BZ2_MAX_CODE_LEN + 1];
        let mut min_len = BZ2_MAX_CODE_LEN;
        let mut max_len = 0usize;
        for &len in lens {
            let l = usize::from(len);
            if !(1..=BZ2_MAX_CODE_LEN).contains(&l) {
                return Err(ArchiveError::file_format(
                    "Invalid bzip2 Huffman code length",
                ));
            }
            count[l] += 1;
            min_len = min_len.min(l);
            max_len = max_len.max(l);
        }
        if max_len == 0 {
            return Err(ArchiveError::file_format("Empty bzip2 Huffman table"));
        }
        let mut perm = Vec::with_capacity(lens.len());
        let mut first_sym = [0u16; BZ2_MAX_CODE_LEN + 1];
        for (len, slot) in first_sym
            .iter_mut()
            .enumerate()
            .take(max_len + 1)
            .skip(min_len)
        {
            *slot = perm.len() as u16;
            for (sym, &l) in lens.iter().enumerate() {
                if usize::from(l) == len {
                    perm.push(sym as u16);
                }
            }
        }
        let mut first_code = [0u32; BZ2_MAX_CODE_LEN + 1];
        let mut limit_excl = [0u32; BZ2_MAX_CODE_LEN + 1];
        let mut code = 0u32;
        for len in min_len..=max_len {
            let cnt = count[len];
            first_code[len] = code;
            let max_possible = 1u32 << len;
            let next_code = code
                .checked_add(cnt)
                .ok_or_else(|| ArchiveError::file_format("bzip2 Huffman table overflow"))?;
            if next_code > max_possible {
                return Err(ArchiveError::file_format(
                    "Oversubscribed bzip2 Huffman table",
                ));
            }
            limit_excl[len] = next_code;
            code = next_code << 1;
        }
        Ok(Self {
            min_len,
            max_len,
            first_code,
            limit_excl,
            first_sym,
            perm,
        })
    }
}

#[derive(Debug, Default, Clone, Copy)]
struct Bz2Bits {
    buf: u64,
    nbits: u32,
}

impl Bz2Bits {
    #[inline]
    fn align_to_byte(&mut self) {
        let drop = self.nbits % 8;
        self.nbits -= drop;
        if self.nbits == 0 {
            self.buf = 0;
        } else {
            self.buf &= (1u64 << self.nbits) - 1;
        }
    }

    #[inline]
    fn read_bits(&mut self, src: &mut DecryptReadAdapter<'_, '_>, n: u32) -> ArchiveResult<u32> {
        if self.nbits < n {
            let need = (n - self.nbits).div_ceil(8) as usize;
            let slice = src.peek_decrypted(need)?;
            if slice.len() < need {
                return Err(ArchiveError::fatal(
                    ARCHIVE_ERRNO_FILE_FORMAT,
                    "Truncated bzip2 file body",
                ));
            }
            for &b in &slice[..need] {
                self.buf = (self.buf << 8) | u64::from(b);
                self.nbits += 8;
            }
            src.consume_decrypted(need)?;
        }
        self.nbits -= n;
        let mask = if n == 32 {
            u64::from(u32::MAX)
        } else {
            (1u64 << n) - 1
        };
        Ok(((self.buf >> self.nbits) & mask) as u32)
    }

    #[inline]
    fn read_magic48(&mut self, src: &mut DecryptReadAdapter<'_, '_>) -> ArchiveResult<u64> {
        let hi = u64::from(self.read_bits(src, 24)?);
        let lo = u64::from(self.read_bits(src, 24)?);
        Ok((hi << 24) | lo)
    }

    fn decode_huff_exact(
        &mut self,
        src: &mut DecryptReadAdapter<'_, '_>,
        table: &Bz2Huff,
    ) -> ArchiveResult<usize> {
        let mut len = table.min_len;
        let mut code = self.read_bits(src, len as u32)?;
        loop {
            if code < table.limit_excl[len] {
                let idx =
                    usize::from(table.first_sym[len]) + (code - table.first_code[len]) as usize;
                return Ok(usize::from(table.perm[idx]));
            }
            len += 1;
            if len > table.max_len {
                return Err(ArchiveError::file_format("Invalid bzip2 Huffman code"));
            }
            code = (code << 1) | self.read_bits(src, 1)?;
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Bz2Phase {
    StreamStart,
    BlockHeader,
    StreamingBlock,
    Eof,
}

struct ZipBzip2Decoder {
    phase: Bz2Phase,
    bits: Bz2Bits,
    block_size: usize,
    combined_crc: u32,
    expected_block_crc: u32,
    block_crc: Bz2Crc,
    tt: Vec<u32>,
    t_pos: u32,
    bwt_used: usize,
    last_byte: u8,
    same_count: u8,
    repeat_byte: u8,
    repeat_pending: u16,
}

impl ZipBzip2Decoder {
    fn new() -> Self {
        Self {
            phase: Bz2Phase::StreamStart,
            bits: Bz2Bits::default(),
            block_size: 0,
            combined_crc: 0,
            expected_block_crc: 0,
            block_crc: Bz2Crc::new(),
            tt: Vec::new(),
            t_pos: 0,
            bwt_used: 0,
            last_byte: 0,
            same_count: 0,
            repeat_byte: 0,
            repeat_pending: 0,
        }
    }

    #[inline]
    fn is_eof(&self) -> bool {
        self.phase == Bz2Phase::Eof
    }

    fn start_stream(&mut self, src: &mut DecryptReadAdapter<'_, '_>) -> ArchiveResult<()> {
        let mut hdr = [0u8; 4];
        for slot in &mut hdr {
            *slot = self.bits.read_bits(src, 8)? as u8;
        }
        if &hdr[..3] != b"BZh" || !(b'1'..=b'9').contains(&hdr[3]) {
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_MISC,
                "bzip2 decompression failed: invalid stream header",
            ));
        }
        self.block_size = usize::from(hdr[3] - b'0') * 100_000;
        self.combined_crc = 0;
        self.phase = Bz2Phase::BlockHeader;
        Ok(())
    }

    fn read_block_or_eos(&mut self, src: &mut DecryptReadAdapter<'_, '_>) -> ArchiveResult<()> {
        let magic = self.bits.read_magic48(src)?;
        if magic == BZ2_EOS_MAGIC {
            let expected_combined = self.bits.read_bits(src, 32)?;
            self.bits.align_to_byte();
            if expected_combined != self.combined_crc {
                return Err(ArchiveError::fatal(
                    ARCHIVE_ERRNO_MISC,
                    "bzip2 combined CRC mismatch",
                ));
            }
            self.phase = Bz2Phase::Eof;
            return Ok(());
        }
        if magic != BZ2_BLOCK_MAGIC {
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_MISC,
                "bzip2 decompression failed: invalid block magic",
            ));
        }

        self.expected_block_crc = self.bits.read_bits(src, 32)?;
        let randomized = self.bits.read_bits(src, 1)?;
        if randomized != 0 {
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_MISC,
                "bzip2 randomized blocks are unsupported",
            ));
        }
        let orig_ptr = self.bits.read_bits(src, 24)? as usize;

        // Symbol bitmap
        let in_use_16 = self.bits.read_bits(src, 16)?;
        let mut seq_to_unseq = [0u8; 256];
        let mut n_in_use = 0usize;
        for i in 0..16usize {
            if (in_use_16 & (1 << (15 - i))) != 0 {
                let bits = self.bits.read_bits(src, 16)?;
                for j in 0..16usize {
                    if (bits & (1 << (15 - j))) != 0 {
                        seq_to_unseq[n_in_use] = (i * 16 + j) as u8;
                        n_in_use += 1;
                    }
                }
            }
        }
        if n_in_use == 0 {
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_MISC,
                "bzip2 block has no symbols in use",
            ));
        }
        let alpha_size = n_in_use + 2;
        if alpha_size > BZ2_MAX_ALPHA {
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_MISC,
                "bzip2 alphabet size out of range",
            ));
        }
        let eob = n_in_use + 1;

        let n_groups = self.bits.read_bits(src, 3)? as usize;
        if !(2..=6).contains(&n_groups) {
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_MISC,
                "bzip2 invalid Huffman group count",
            ));
        }
        let n_selectors = self.bits.read_bits(src, 15)? as usize;
        if n_selectors == 0 || n_selectors > BZ2_MAX_SELECTORS {
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_MISC,
                "bzip2 invalid selector count",
            ));
        }

        let mut selector_mtf = vec![0u8; n_selectors];
        for slot in &mut selector_mtf {
            let mut j = 0usize;
            while self.bits.read_bits(src, 1)? != 0 {
                j += 1;
                if j >= n_groups {
                    return Err(ArchiveError::fatal(
                        ARCHIVE_ERRNO_MISC,
                        "bzip2 invalid selector MTF value",
                    ));
                }
            }
            *slot = j as u8;
        }
        let mut pos = [0u8; 6];
        for (i, p) in pos.iter_mut().enumerate().take(n_groups) {
            *p = i as u8;
        }
        let mut selectors = vec![0u8; n_selectors];
        for (i, &idx_u8) in selector_mtf.iter().enumerate() {
            let idx = usize::from(idx_u8);
            let tmp = pos[idx];
            pos.copy_within(0..idx, 1);
            pos[0] = tmp;
            selectors[i] = tmp;
        }

        let mut tables = Vec::with_capacity(n_groups);
        let mut lens = vec![0u8; alpha_size];
        for _ in 0..n_groups {
            let mut curr = self.bits.read_bits(src, 5)? as i32;
            for slot in &mut lens {
                loop {
                    if !(1..=BZ2_MAX_CODE_LEN as i32).contains(&curr) {
                        return Err(ArchiveError::fatal(
                            ARCHIVE_ERRNO_MISC,
                            "bzip2 Huffman code length out of range",
                        ));
                    }
                    if self.bits.read_bits(src, 1)? == 0 {
                        break;
                    }
                    if self.bits.read_bits(src, 1)? == 0 {
                        curr += 1;
                    } else {
                        curr -= 1;
                    }
                }
                *slot = curr as u8;
            }
            tables.push(Bz2Huff::build(&lens)?);
        }

        // Decode MTF + RLE2 into `self.tt`
        self.tt.clear();
        let mut mtf_list = seq_to_unseq;
        let mut unzftab = [0u32; 256];
        let mut group_no = 0usize;
        let mut group_pos = 0usize;
        let mut cur_table = 0usize;
        let mut run_len = 0usize;
        let mut run_shift = 0u32;

        loop {
            if group_pos == 0 {
                if group_no >= selectors.len() {
                    return Err(ArchiveError::fatal(
                        ARCHIVE_ERRNO_MISC,
                        "bzip2 selector index out of range",
                    ));
                }
                cur_table = usize::from(selectors[group_no]);
                group_no += 1;
                group_pos = BZ2_GROUP_SIZE;
            }

            let sym = self.bits.decode_huff_exact(src, &tables[cur_table])?;
            group_pos -= 1;

            if sym == 0 || sym == 1 {
                if run_shift >= 24 {
                    return Err(ArchiveError::fatal(
                        ARCHIVE_ERRNO_MISC,
                        "bzip2 RLE2 run length overflow",
                    ));
                }
                let inc = (sym + 1) << run_shift;
                run_len = run_len.saturating_add(inc);
                run_shift += 1;
                continue;
            }

            if run_len > 0 {
                let ch = mtf_list[0];
                if self.tt.len().saturating_add(run_len) > self.block_size {
                    return Err(ArchiveError::fatal(
                        ARCHIVE_ERRNO_MISC,
                        "bzip2 block exceeds declared block size",
                    ));
                }
                unzftab[usize::from(ch)] = unzftab[usize::from(ch)]
                    .checked_add(run_len as u32)
                    .ok_or_else(|| {
                        ArchiveError::fatal(ARCHIVE_ERRNO_MISC, "bzip2 count overflow")
                    })?;
                self.tt.resize(self.tt.len() + run_len, u32::from(ch));
                run_len = 0;
                run_shift = 0;
            }

            if sym == eob {
                break;
            }

            let idx = sym - 1;
            if idx >= n_in_use {
                return Err(ArchiveError::fatal(
                    ARCHIVE_ERRNO_MISC,
                    "bzip2 MTF index out of range",
                ));
            }
            if self.tt.len() >= self.block_size {
                return Err(ArchiveError::fatal(
                    ARCHIVE_ERRNO_MISC,
                    "bzip2 block exceeds declared block size",
                ));
            }
            let ch = mtf_list[idx];
            mtf_list.copy_within(0..idx, 1);
            mtf_list[0] = ch;
            unzftab[usize::from(ch)] += 1;
            self.tt.push(u32::from(ch));
        }

        if orig_ptr >= self.tt.len() {
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_MISC,
                "bzip2 orig_ptr out of range",
            ));
        }

        let mut cftab = [0u32; 256];
        let mut sum = 0u32;
        for i in 0..256 {
            cftab[i] = sum;
            sum += unzftab[i];
        }
        for i in 0..self.tt.len() {
            let ch = (self.tt[i] & 0xff) as usize;
            let p = cftab[ch] as usize;
            cftab[ch] += 1;
            self.tt[p] |= (i as u32) << 8;
        }

        self.t_pos = self.tt[orig_ptr] >> 8;
        self.bwt_used = 0;
        self.block_crc = Bz2Crc::new();
        self.last_byte = 0;
        self.same_count = 0;
        self.repeat_byte = 0;
        self.repeat_pending = 0;
        self.phase = Bz2Phase::StreamingBlock;
        Ok(())
    }

    fn drain_block(&mut self, dst: &mut [u8]) -> ArchiveResult<usize> {
        let mut written = 0usize;
        while written < dst.len() {
            if self.repeat_pending > 0 {
                let take = (dst.len() - written).min(usize::from(self.repeat_pending));
                let slice = &mut dst[written..written + take];
                slice.fill(self.repeat_byte);
                self.block_crc.update(slice);
                written += take;
                self.repeat_pending -= take as u16;
                continue;
            }
            if self.bwt_used >= self.tt.len() {
                let computed = self.block_crc.finalize();
                if computed != self.expected_block_crc {
                    return Err(ArchiveError::fatal(
                        ARCHIVE_ERRNO_MISC,
                        "bzip2 block CRC mismatch",
                    ));
                }
                self.combined_crc = self.combined_crc.rotate_left(1) ^ computed;
                self.phase = Bz2Phase::BlockHeader;
                return Ok(written);
            }
            let entry = self.tt[self.t_pos as usize];
            let b = (entry & 0xff) as u8;
            self.t_pos = entry >> 8;
            self.bwt_used += 1;

            if self.same_count == 4 {
                self.repeat_byte = self.last_byte;
                self.repeat_pending = u16::from(b);
                self.same_count = 0;
                continue;
            }
            if self.same_count > 0 && b == self.last_byte {
                self.same_count += 1;
            } else {
                self.last_byte = b;
                self.same_count = 1;
            }
            dst[written] = b;
            self.block_crc.update_byte(b);
            written += 1;
        }
        Ok(written)
    }

    fn read(
        &mut self,
        src: &mut DecryptReadAdapter<'_, '_>,
        dst: &mut [u8],
    ) -> ArchiveResult<usize> {
        if dst.is_empty() || self.phase == Bz2Phase::Eof {
            return Ok(0);
        }
        let mut total = 0usize;
        while total < dst.len() {
            match self.phase {
                Bz2Phase::Eof => break,
                Bz2Phase::StreamStart => self.start_stream(src)?,
                Bz2Phase::BlockHeader => self.read_block_or_eos(src)?,
                Bz2Phase::StreamingBlock => {
                    let n = self.drain_block(&mut dst[total..])?;
                    total += n;
                }
            }
        }
        Ok(total)
    }
}

// ---------------------------------------------------------------------------
// Zstandard streaming state (ZIP method 93)
// ---------------------------------------------------------------------------

struct ZipZstdDecoder {
    decoder: FrameDecoder,
    in_frame: bool,
    frame_has_fcs: bool,
    frame_decoded_bytes: u64,
}

impl ZipZstdDecoder {
    fn new() -> Self {
        let mut decoder = FrameDecoder::new();
        decoder.set_max_window_size(MAX_ZSTD_WINDOW_BYTES);
        Self {
            decoder,
            in_frame: false,
            frame_has_fcs: false,
            frame_decoded_bytes: 0,
        }
    }

    fn map_err(err: FrameDecoderError) -> ArchiveError {
        let is_eof = match &err {
            FrameDecoderError::ReadFrameHeaderError(
                ReadFrameHeaderError::MagicNumberReadError(e)
                | ReadFrameHeaderError::FrameDescriptorReadError(e)
                | ReadFrameHeaderError::WindowDescriptorReadError(e)
                | ReadFrameHeaderError::DictionaryIdReadError(e)
                | ReadFrameHeaderError::FrameContentSizeReadError(e),
            )
            | FrameDecoderError::FailedToReadChecksum(e)
            | FrameDecoderError::FailedToDrainDecodebuffer(e) => {
                e.kind() == io::ErrorKind::UnexpectedEof
            }
            FrameDecoderError::FailedToReadBlockHeader(e) => matches!(
                e,
                ruzstd::decoding::errors::BlockHeaderReadError::ReadError(ioe)
                    if ioe.kind() == io::ErrorKind::UnexpectedEof
            ),
            FrameDecoderError::FailedToReadBlockBody(e) => matches!(
                e,
                ruzstd::decoding::errors::DecodeBlockContentError::ReadError { source, .. }
                    if source.kind() == io::ErrorKind::UnexpectedEof
            ),
            _ => false,
        };
        if is_eof {
            ArchiveError::fatal(ARCHIVE_ERRNO_FILE_FORMAT, "Truncated zstd file body")
        } else {
            ArchiveError::fatal(
                ARCHIVE_ERRNO_MISC,
                format!("Error during zstd decompression: {err}"),
            )
        }
    }

    fn read_exact_strict(
        src: &mut DecryptReadAdapter<'_, '_>,
        buf: &mut [u8],
    ) -> ArchiveResult<()> {
        let mut filled = 0usize;
        while filled < buf.len() {
            let n = src.read(&mut buf[filled..]).map_err(|e| {
                ArchiveError::fatal(ARCHIVE_ERRNO_MISC, format!("zstd read error: {e}"))
            })?;
            if n == 0 {
                return Err(ArchiveError::fatal(
                    ARCHIVE_ERRNO_FILE_FORMAT,
                    "Truncated zstd file body",
                ));
            }
            filled += n;
        }
        Ok(())
    }

    fn begin_frame(&mut self, src: &mut DecryptReadAdapter<'_, '_>) -> ArchiveResult<()> {
        loop {
            let mut magic_buf = [0u8; 4];
            Self::read_exact_strict(src, &mut magic_buf)?;
            let magic = u32::from_le_bytes(magic_buf);
            if (magic & ZSTD_SKIPPABLE_MASK) == ZSTD_SKIPPABLE_START {
                let mut len_buf = [0u8; 4];
                Self::read_exact_strict(src, &mut len_buf)?;
                let mut skip_rem = u64::from(u32::from_le_bytes(len_buf));
                let mut scratch = [0u8; 4096];
                while skip_rem > 0 {
                    let take = (skip_rem as usize).min(scratch.len());
                    Self::read_exact_strict(src, &mut scratch[..take])?;
                    skip_rem -= take as u64;
                }
                continue;
            }
            if magic != ZSTD_MAGIC {
                return Err(ArchiveError::fatal(
                    ARCHIVE_ERRNO_MISC,
                    format!("Error during zstd decompression: unknown frame magic {magic:#010x}"),
                ));
            }
            let mut fhd_buf = [0u8; 1];
            Self::read_exact_strict(src, &mut fhd_buf)?;
            let fhd = fhd_buf[0];
            if (fhd & 0x08) != 0 {
                return Err(ArchiveError::fatal(
                    ARCHIVE_ERRNO_MISC,
                    "Error during zstd decompression: reserved bit set in frame header",
                ));
            }
            let prefix = [magic_buf[0], magic_buf[1], magic_buf[2], magic_buf[3], fhd];
            let mut chained = (&prefix[..]).chain(&mut *src);
            self.decoder.reset(&mut chained).map_err(Self::map_err)?;
            self.frame_has_fcs = (fhd >> 6) != 0 || ((fhd >> 5) & 0x01) != 0;
            self.frame_decoded_bytes = 0;
            self.in_frame = true;
            return Ok(());
        }
    }

    fn verify_completed_frame(&self) -> ArchiveResult<()> {
        if self.frame_has_fcs {
            let expected = self.decoder.content_size();
            if self.frame_decoded_bytes != expected {
                return Err(ArchiveError::fatal(
                    ARCHIVE_ERRNO_MISC,
                    format!(
                        "Zstd frame content size mismatch (expected {expected}, got {})",
                        self.frame_decoded_bytes
                    ),
                ));
            }
        }
        if let Some(expected_csum) = self.decoder.get_checksum_from_data() {
            if let Some(actual_csum) = self.decoder.get_calculated_checksum() {
                if expected_csum != actual_csum {
                    return Err(ArchiveError::fatal(
                        ARCHIVE_ERRNO_MISC,
                        "Zstd frame checksum mismatch",
                    ));
                }
            }
        }
        Ok(())
    }

    /// Decode a chunk into `dst`, returning `(produced, frame_finished)`.
    fn read_chunk(
        &mut self,
        src: &mut DecryptReadAdapter<'_, '_>,
        dst: &mut [u8],
    ) -> ArchiveResult<(usize, bool)> {
        if dst.is_empty() {
            return Ok((0, false));
        }
        loop {
            if !self.in_frame {
                self.begin_frame(src)?;
            }
            while self.decoder.can_collect() == 0 && !self.decoder.is_finished() {
                self.decoder
                    .decode_blocks(&mut *src, BlockDecodingStrategy::UptoBlocks(1))
                    .map_err(Self::map_err)?;
            }
            if self.decoder.can_collect() > 0 {
                let n = self.decoder.read(dst).map_err(|e| {
                    ArchiveError::fatal(
                        ARCHIVE_ERRNO_MISC,
                        format!("Error during zstd decompression: {e}"),
                    )
                })?;
                self.frame_decoded_bytes = self.frame_decoded_bytes.saturating_add(n as u64);
                let finished = if self.decoder.is_finished() && self.decoder.can_collect() == 0 {
                    self.verify_completed_frame()?;
                    self.in_frame = false;
                    true
                } else {
                    false
                };
                return Ok((n, finished));
            } else if self.decoder.is_finished() {
                self.verify_completed_frame()?;
                self.in_frame = false;
                return Ok((0, true));
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Active per-entry decompressor state
// ---------------------------------------------------------------------------

enum ActiveDecoder {
    None,
    Deflate(InflateState),
    Deflate64(Box<Deflate64Decoder>),
    Bzip2(Box<ZipBzip2Decoder>),
    Lzma(Box<LzmaStream>),
    Zstd(Box<ZipZstdDecoder>),
    Xz(Box<XzStream>),
    Ppmd8(Box<Ppmd8>),
}

// ---------------------------------------------------------------------------
// Shared ZIP reader core (used by both Streamable and Seekable formats)
// ---------------------------------------------------------------------------

struct ZipCore {
    // Structural info (seekable mode)
    central_directory_offset: i64,
    central_directory_offset_adjusted: i64,
    cd_entries: Vec<ZipEntryMeta>,
    cd_index: usize,
    cd_loaded: bool,
    cd_name_arena: Vec<u8>,
    rsrc_map: BTreeMap<Vec<u8>, ZipEntryMeta>,

    // Reusable per-entry scratch buffers to avoid per-entry heap allocations
    filename_buf: Vec<u8>,
    extra_buf: Vec<u8>,

    // Encryption status
    has_encrypted_entries: EncryptionStatus,

    // Unconsumed bytes deferred until next read_data / read_header
    unconsumed: usize,

    // Bytes already handed to `LzmaStream` that remain unconsumed in `ctx`
    // (and unhashed by WinZip AES HMAC) until verified past LZMA carry / EOS.
    lzma_holdback: usize,

    // Active entry state
    entry: ZipEntryMeta,
    has_active_entry: bool,
    entry_bytes_remaining: i64,
    entry_compressed_bytes_read: i64,
    entry_uncompressed_bytes_read: i64,

    // CRC32
    computed_crc32: u32,
    ignore_crc32: bool,

    // Decompression / decryption state
    decoder: ActiveDecoder,
    decompress_init: bool,
    end_of_entry: bool,
    init_decryption: bool,
    decrypt: DecryptBuf,

    // Charset conversion options
    sconv: Option<StringConv>,
    sconv_utf8: Option<StringConv>,
    compat_2x: bool,

    // Mac OS AppleDouble extension handling
    process_mac_extensions: bool,
}

impl ZipCore {
    fn new(process_mac_extensions: bool) -> Self {
        Self {
            central_directory_offset: 0,
            central_directory_offset_adjusted: 0,
            cd_entries: Vec::new(),
            cd_index: 0,
            cd_loaded: false,
            cd_name_arena: Vec::new(),
            rsrc_map: BTreeMap::new(),
            filename_buf: Vec::new(),
            extra_buf: Vec::new(),
            has_encrypted_entries: EncryptionStatus::DontKnow,
            unconsumed: 0,
            lzma_holdback: 0,
            entry: ZipEntryMeta::default(),
            has_active_entry: false,
            entry_bytes_remaining: 0,
            entry_compressed_bytes_read: 0,
            entry_uncompressed_bytes_read: 0,
            computed_crc32: 0,
            ignore_crc32: false,
            decoder: ActiveDecoder::None,
            decompress_init: false,
            end_of_entry: false,
            init_decryption: false,
            decrypt: DecryptBuf::default(),
            sconv: None,
            sconv_utf8: None,
            compat_2x: false,
            process_mac_extensions,
        }
    }

    fn reset_entry_decoders(&mut self) {
        self.decoder = ActiveDecoder::None;
        self.decompress_init = false;
        self.end_of_entry = false;
        self.init_decryption = false;
        self.decrypt.reset();
        self.lzma_holdback = 0;
        self.entry_compressed_bytes_read = 0;
        self.entry_uncompressed_bytes_read = 0;
        self.computed_crc32 = 0;
    }

    fn cleanup(&mut self) {
        self.reset_entry_decoders();
        self.cd_entries.clear();
        self.cd_name_arena.clear();
        self.rsrc_map.clear();
        self.filename_buf.clear();
        self.extra_buf.clear();
        self.decrypt.buf.clear();
    }

    #[inline]
    fn update_crc(&mut self, data: &[u8]) {
        if !self.ignore_crc32 && !data.is_empty() {
            self.computed_crc32 = crc32_update(self.computed_crc32, data);
        }
    }

    fn ensure_sconv_utf8(&mut self) -> ArchiveResult<&StringConv> {
        if self.sconv_utf8.is_none() {
            self.sconv_utf8 = Some(StringConv::from_charset("UTF-8", true)?);
        }
        Ok(self.sconv_utf8.as_ref().expect("sconv_utf8 initialized"))
    }

    fn set_option(&mut self, key: &str, value: Option<&str>) -> ArchiveResult<OptionOutcome> {
        match key {
            "compat-2x" => {
                self.compat_2x = value.is_some();
                Ok(OptionOutcome::Ok)
            }
            "hdrcharset" => {
                let Some(val) = value.filter(|v| !v.is_empty()) else {
                    return Err(ArchiveError::failed(
                        ARCHIVE_ERRNO_MISC,
                        "zip: hdrcharset option needs a character-set name",
                    ));
                };
                let conv = StringConv::from_charset(val, false)
                    .map_err(|e| e.with_status(ArchiveStatus::Fatal))?;
                if val.eq_ignore_ascii_case("UTF-8") {
                    self.sconv_utf8 = Some(conv.clone());
                }
                self.sconv = Some(conv);
                Ok(OptionOutcome::Ok)
            }
            "ignorecrc32" => {
                self.ignore_crc32 = value.is_some_and(|v| !v.is_empty());
                Ok(OptionOutcome::Ok)
            }
            "mac-ext" => {
                self.process_mac_extensions = value.is_some_and(|v| !v.is_empty());
                Ok(OptionOutcome::Ok)
            }
            _ => Ok(OptionOutcome::UnknownOption),
        }
    }

    // -----------------------------------------------------------------------
    // Extra-field parser (`process_extra`)
    // -----------------------------------------------------------------------

    fn process_extra(
        &mut self,
        entry: Option<&mut ArchiveEntry>,
        raw_filename: Option<&[u8]>,
        extra: &[u8],
        zip_entry: &mut ZipEntryMeta,
    ) -> ArchiveResult<()> {
        let extra_length = extra.len();
        if extra_length == 0 {
            return Ok(());
        }
        if extra_length < 4 {
            // Some ZIP writers emit trailing zero padding bytes; ignore if all zero.
            if extra.iter().all(|&b| b == 0) {
                return Ok(());
            }
            return Err(ArchiveError::failed(
                ARCHIVE_ERRNO_FILE_FORMAT,
                format!(
                    "Too-small extra data: Need at least 4 bytes, but only found {extra_length} bytes"
                ),
            ));
        }

        let mut entry = entry;
        let mut offset = 0usize;
        while offset + 4 <= extra_length {
            let header_id = le16dec(&extra[offset..offset + 2]).unwrap_or(0);
            let mut datasize = usize::from(le16dec(&extra[offset + 2..offset + 4]).unwrap_or(0));
            offset += 4;
            if datasize > extra_length - offset {
                return Err(ArchiveError::failed(
                    ARCHIVE_ERRNO_FILE_FORMAT,
                    format!(
                        "Extra data overflow: Need {datasize} bytes but only found {} bytes",
                        extra_length - offset
                    ),
                ));
            }
            let field_end = offset + datasize;
            let mut cur = offset;

            match header_id {
                0x0001 => {
                    // ZIP64 extended information extra field.
                    zip_entry.flags |= LA_USED_ZIP64;
                    if zip_entry.uncompressed_size == 0xffff_ffff {
                        if datasize < 8 {
                            return Err(ArchiveError::failed(
                                ARCHIVE_ERRNO_FILE_FORMAT,
                                "Malformed 64-bit uncompressed size",
                            ));
                        }
                        let t = le64dec(&extra[cur..cur + 8]).unwrap_or(u64::MAX);
                        let Ok(val) = i64::try_from(t) else {
                            return Err(ArchiveError::failed(
                                ARCHIVE_ERRNO_FILE_FORMAT,
                                "Malformed 64-bit uncompressed size",
                            ));
                        };
                        zip_entry.uncompressed_size = val;
                        cur += 8;
                        datasize -= 8;
                    }
                    if zip_entry.compressed_size == 0xffff_ffff {
                        if datasize < 8 {
                            return Err(ArchiveError::failed(
                                ARCHIVE_ERRNO_FILE_FORMAT,
                                "Malformed 64-bit compressed size",
                            ));
                        }
                        let t = le64dec(&extra[cur..cur + 8]).unwrap_or(u64::MAX);
                        let Ok(val) = i64::try_from(t) else {
                            return Err(ArchiveError::failed(
                                ARCHIVE_ERRNO_FILE_FORMAT,
                                "Malformed 64-bit compressed size",
                            ));
                        };
                        zip_entry.compressed_size = val;
                        cur += 8;
                        datasize -= 8;
                    }
                    if zip_entry.local_header_offset == 0xffff_ffff {
                        if datasize < 8 {
                            return Err(ArchiveError::failed(
                                ARCHIVE_ERRNO_FILE_FORMAT,
                                "Malformed 64-bit local header offset",
                            ));
                        }
                        let t = le64dec(&extra[cur..cur + 8]).unwrap_or(u64::MAX);
                        let Ok(val) = i64::try_from(t) else {
                            return Err(ArchiveError::failed(
                                ARCHIVE_ERRNO_FILE_FORMAT,
                                "Malformed 64-bit local header offset",
                            ));
                        };
                        zip_entry.local_header_offset = val;
                    }
                }
                0x000a => {
                    // NTFS Extra Field: 4 reserved bytes, then Tag(2)/Size(2)/Data(Size) blocks.
                    let mut sub_off = cur;
                    let mut sub_rem = datasize;
                    if sub_rem >= 4 {
                        sub_off += 4;
                        sub_rem -= 4;
                        while sub_rem >= 4 {
                            let tag = le16dec(&extra[sub_off..sub_off + 2]).unwrap_or(0);
                            let size =
                                usize::from(le16dec(&extra[sub_off + 2..sub_off + 4]).unwrap_or(0));
                            sub_off += 4;
                            sub_rem -= 4;
                            if size > sub_rem {
                                break;
                            }
                            if tag == 1 && size == 24 {
                                let raw_m = le64dec(&extra[sub_off..sub_off + 8]).unwrap_or(0);
                                if raw_m != 0 {
                                    let (secs, nsecs) = ntfs_to_unix(raw_m);
                                    zip_entry.mtime = secs;
                                    zip_entry.mtime_ns = nsecs;
                                    zip_entry.flags |= LA_NTFS_MTIME | LA_MTIME_FROM_EXTRA;
                                }
                                let raw_a = le64dec(&extra[sub_off + 8..sub_off + 16]).unwrap_or(0);
                                if raw_a != 0 {
                                    let (secs, nsecs) = ntfs_to_unix(raw_a);
                                    zip_entry.atime = secs;
                                    zip_entry.atime_ns = nsecs;
                                    zip_entry.flags |= LA_NTFS_ATIME | LA_ATIME_FROM_EXTRA;
                                }
                                let raw_b =
                                    le64dec(&extra[sub_off + 16..sub_off + 24]).unwrap_or(0);
                                if raw_b != 0 {
                                    let (secs, nsecs) = ntfs_to_unix(raw_b);
                                    zip_entry.btime = secs;
                                    zip_entry.btime_ns = nsecs;
                                    zip_entry.flags |= LA_NTFS_BTIME;
                                }
                            }
                            sub_off += size;
                            sub_rem -= size;
                        }
                    }
                }
                0x000d => {
                    // PKWARE Unix Extra Field fixed metadata.
                    if datasize >= 12 {
                        if (zip_entry.flags & LA_NTFS_ATIME) == 0 {
                            zip_entry.atime =
                                zip_unix_time_to_i64(le32dec(&extra[cur..cur + 4]).unwrap_or(0));
                            zip_entry.atime_ns = 0;
                            zip_entry.flags |= LA_ATIME_FROM_EXTRA;
                        }
                        if (zip_entry.flags & LA_NTFS_MTIME) == 0 {
                            zip_entry.mtime = zip_unix_time_to_i64(
                                le32dec(&extra[cur + 4..cur + 8]).unwrap_or(0),
                            );
                            zip_entry.mtime_ns = 0;
                            zip_entry.flags |= LA_MTIME_FROM_EXTRA;
                        }
                        zip_entry.uid = i64::from(le16dec(&extra[cur + 8..cur + 10]).unwrap_or(0));
                        zip_entry.gid = i64::from(le16dec(&extra[cur + 10..cur + 12]).unwrap_or(0));
                    }
                }
                0x5455 => {
                    // Extended Timestamp field "UT".
                    if datasize == 0 {
                        return Err(ArchiveError::failed(
                            ARCHIVE_ERRNO_FILE_FORMAT,
                            "Incomplete extended time field",
                        ));
                    }
                    let flags = extra[cur];
                    cur += 1;
                    datasize -= 1;
                    if (flags & 0x01) != 0 && datasize >= 4 {
                        if (zip_entry.flags & LA_NTFS_MTIME) == 0 {
                            zip_entry.mtime =
                                zip_unix_time_to_i64(le32dec(&extra[cur..cur + 4]).unwrap_or(0));
                            zip_entry.mtime_ns = 0;
                            zip_entry.flags |= LA_MTIME_FROM_EXTRA;
                        }
                        cur += 4;
                        datasize -= 4;
                    }
                    if (flags & 0x02) != 0 && datasize >= 4 {
                        if (zip_entry.flags & LA_NTFS_ATIME) == 0 {
                            zip_entry.atime =
                                zip_unix_time_to_i64(le32dec(&extra[cur..cur + 4]).unwrap_or(0));
                            zip_entry.atime_ns = 0;
                            zip_entry.flags |= LA_ATIME_FROM_EXTRA;
                        }
                        cur += 4;
                        datasize -= 4;
                    }
                    if (flags & 0x04) != 0 && datasize >= 4 {
                        zip_entry.ctime =
                            zip_unix_time_to_i64(le32dec(&extra[cur..cur + 4]).unwrap_or(0));
                        zip_entry.flags |= LA_CTIME_FROM_EXTRA;
                    }
                }
                0x5855 => {
                    // Info-ZIP Unix Extra Field (old version) "UX".
                    if datasize >= 8 {
                        if (zip_entry.flags & LA_NTFS_ATIME) == 0 {
                            zip_entry.atime =
                                zip_unix_time_to_i64(le32dec(&extra[cur..cur + 4]).unwrap_or(0));
                            zip_entry.atime_ns = 0;
                            zip_entry.flags |= LA_ATIME_FROM_EXTRA;
                        }
                        if (zip_entry.flags & LA_NTFS_MTIME) == 0 {
                            zip_entry.mtime = zip_unix_time_to_i64(
                                le32dec(&extra[cur + 4..cur + 8]).unwrap_or(0),
                            );
                            zip_entry.mtime_ns = 0;
                            zip_entry.flags |= LA_MTIME_FROM_EXTRA;
                        }
                    }
                    if datasize >= 12 {
                        zip_entry.uid = i64::from(le16dec(&extra[cur + 8..cur + 10]).unwrap_or(0));
                        zip_entry.gid = i64::from(le16dec(&extra[cur + 10..cur + 12]).unwrap_or(0));
                    }
                }
                0x6c78 => {
                    // Experimental 'xl' field carrying external attributes in local header.
                    if datasize >= 1 {
                        let bitmap = extra[cur];
                        let mut bitmap_last = bitmap;
                        cur += 1;
                        datasize -= 1;
                        while (bitmap_last & 0x80) != 0 && datasize >= 1 {
                            bitmap_last = extra[cur];
                            cur += 1;
                            datasize -= 1;
                        }
                        if (bitmap & 1) != 0 && datasize >= 2 {
                            zip_entry.system =
                                (le16dec(&extra[cur..cur + 2]).unwrap_or(0) >> 8) as u8;
                            cur += 2;
                            datasize -= 2;
                        }
                        if (bitmap & 2) != 0 && datasize >= 2 {
                            cur += 2;
                            datasize -= 2;
                        }
                        if (bitmap & 4) != 0 && datasize >= 4 {
                            let ext_attr = le32dec(&extra[cur..cur + 4]).unwrap_or(0);
                            zip_entry.mode = mode_from_external_attrs(zip_entry.system, ext_attr);
                        }
                    }
                }
                0x7075 => {
                    // Info-ZIP Unicode Path Extra Field.
                    if datasize >= 5 && extra[cur] == 1 {
                        if let Some(ent) = entry.as_deref_mut() {
                            let utf_crc = le32dec(&extra[cur + 1..cur + 5]).unwrap_or(0);
                            let name_bytes = &extra[cur + 5..field_end];
                            let crc_ok = if self.ignore_crc32 {
                                true
                            } else if let Some(raw_fn) = raw_filename {
                                let raw_crc = crc32_update(0, raw_fn);
                                if raw_crc == utf_crc {
                                    true
                                } else if let Some(cur_pn) = ent.pathname_bytes() {
                                    crc32_update(0, cur_pn) == utf_crc
                                } else {
                                    false
                                }
                            } else if let Some(cur_pn) = ent.pathname_bytes() {
                                crc32_update(0, cur_pn) == utf_crc
                            } else {
                                true
                            };
                            if crc_ok {
                                if let Ok(sconv_utf8) = self.ensure_sconv_utf8() {
                                    let mut converted = ArchiveString::new();
                                    if matches!(
                                        converted.copy_l(name_bytes, Some(sconv_utf8)),
                                        Ok(true)
                                    ) {
                                        ent.set_pathname_bytes(converted.as_bytes());
                                    }
                                }
                            }
                        }
                    }
                }
                0x7855 => {
                    // Info-ZIP Unix Extra Field (type 2) "Ux".
                    if datasize >= 2 {
                        zip_entry.uid = i64::from(le16dec(&extra[cur..cur + 2]).unwrap_or(0));
                    }
                    if datasize >= 4 {
                        zip_entry.gid = i64::from(le16dec(&extra[cur + 2..cur + 4]).unwrap_or(0));
                    }
                }
                0x7875 => {
                    // Info-ZIP Unix Extra Field (type 3) "ux" (version 1).
                    if datasize >= 2 && extra[cur] == 1 {
                        let uid_size = usize::from(extra[cur + 1]);
                        let uid_end = 2usize.saturating_add(uid_size);
                        if uid_end <= datasize {
                            if let Some(uid) = read_le_varint_i64(&extra[cur + 2..cur + uid_end]) {
                                zip_entry.uid = uid;
                            }
                            if uid_end < datasize {
                                let gid_size = usize::from(extra[cur + uid_end]);
                                let gid_start = uid_end + 1;
                                let gid_end = gid_start.saturating_add(gid_size);
                                if gid_end <= datasize {
                                    if let Some(gid) =
                                        read_le_varint_i64(&extra[cur + gid_start..cur + gid_end])
                                    {
                                        zip_entry.gid = gid;
                                    }
                                }
                            }
                        }
                    }
                }
                0x9901 => {
                    // WinZip AES extra data field.
                    if datasize < 6 {
                        return Err(ArchiveError::failed(
                            ARCHIVE_ERRNO_FILE_FORMAT,
                            "Incomplete AES field",
                        ));
                    }
                    if extra[cur + 2] == b'A' && extra[cur + 3] == b'E' {
                        zip_entry.aes_extra.vendor = le16dec(&extra[cur..cur + 2]).unwrap_or(0);
                        zip_entry.aes_extra.strength = extra[cur + 4];
                        zip_entry.aes_extra.compression = if datasize >= 7 {
                            le16dec(&extra[cur + 5..cur + 7]).unwrap_or(0)
                        } else {
                            u16::from(extra[cur + 5])
                        };
                    }
                }
                _ => {}
            }

            offset = field_end;
        }
        Ok(())
    }

    // -----------------------------------------------------------------------
    // Local file header reader (`zip_read_local_file_header`)
    // -----------------------------------------------------------------------

    fn read_local_file_header(
        &mut self,
        ctx: &mut ReadContext<'_>,
        entry: &mut ArchiveEntry,
        mut zip_entry: ZipEntryMeta,
    ) -> ArchiveResult<ArchiveStatus> {
        let zip_entry_central_dir = zip_entry;
        self.reset_entry_decoders();

        let mut ret = ArchiveStatus::Ok;

        let hdr_peek = ctx.peek(ZIP_LOCHDR_LEN)?;
        if hdr_peek.len() < ZIP_LOCHDR_LEN {
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_FILE_FORMAT,
                "Truncated ZIP file header",
            ));
        }
        if &hdr_peek[0..4] != SIG_LOCAL_HEADER {
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_MISC,
                "Damaged Zip archive",
            ));
        }

        let version = hdr_peek[4];
        zip_entry.system = hdr_peek[5];
        zip_entry.zip_flags = le16dec(&hdr_peek[6..8]).unwrap_or(0);
        if (zip_entry.zip_flags & (ZIP_ENCRYPTED | ZIP_STRONG_ENCRYPTED)) != 0 {
            self.has_encrypted_entries = EncryptionStatus::Encrypted;
            entry.set_is_data_encrypted(true);
            if (zip_entry.zip_flags & ZIP_CENTRAL_DIRECTORY_ENCRYPTED) != 0
                && (zip_entry.zip_flags & ZIP_ENCRYPTED) != 0
                && (zip_entry.zip_flags & ZIP_STRONG_ENCRYPTED) != 0
            {
                entry.set_is_metadata_encrypted(true);
                return Err(ArchiveError::fatal(
                    ARCHIVE_ERRNO_FILE_FORMAT,
                    "Encrypted central directory is unsupported",
                ));
            }
        }
        self.init_decryption = (zip_entry.zip_flags & ZIP_ENCRYPTED) != 0;
        zip_entry.compression = le16dec(&hdr_peek[8..10]).unwrap_or(0);
        if (zip_entry.flags & LA_MTIME_FROM_EXTRA) == 0 {
            zip_entry.mtime = dos_to_unix(le32dec(&hdr_peek[10..14]).unwrap_or(0));
            zip_entry.mtime_ns = 0;
        }
        zip_entry.crc32 = le32dec(&hdr_peek[14..18]).unwrap_or(0);
        if (zip_entry.zip_flags & ZIP_LENGTH_AT_END) != 0 {
            zip_entry.decdat = hdr_peek[11];
        } else {
            zip_entry.decdat = hdr_peek[17];
        }
        zip_entry.compressed_size = i64::from(le32dec(&hdr_peek[18..22]).unwrap_or(0));
        zip_entry.uncompressed_size = i64::from(le32dec(&hdr_peek[22..26]).unwrap_or(0));
        let filename_length = usize::from(le16dec(&hdr_peek[26..28]).unwrap_or(0));
        let extra_length = usize::from(le16dec(&hdr_peek[28..30]).unwrap_or(0));

        ctx.consume(ZIP_LOCHDR_LEN as u64)?;

        // Read filename bytes into reusable scratch buffer.
        let mut raw_filename = std::mem::take(&mut self.filename_buf);
        raw_filename.clear();
        if filename_length > 0 {
            let fn_peek = ctx.peek(filename_length)?;
            if fn_peek.len() < filename_length {
                self.filename_buf = raw_filename;
                return Err(ArchiveError::fatal(
                    ARCHIVE_ERRNO_FILE_FORMAT,
                    "Truncated ZIP file header",
                ));
            }
            raw_filename.extend_from_slice(&fn_peek[..filename_length]);
            ctx.consume(filename_length as u64)?;
        }

        // Decode filename using UTF-8 flag or hdrcharset option.
        let conv_ok = if (zip_entry.zip_flags & ZIP_UTF8_NAME) != 0 {
            if self.sconv_utf8.is_none() {
                if let Err(err) = self.ensure_sconv_utf8() {
                    self.filename_buf = raw_filename;
                    return Err(err);
                }
            }
            let sconv_utf8 = self.sconv_utf8.as_ref().expect("sconv_utf8 initialized");
            let ok = match entry
                .pathname_mstring_mut()
                .copy_mbs_len_l_lossy(&raw_filename, Some(sconv_utf8))
            {
                Ok(ok) => ok,
                Err(err) => {
                    self.filename_buf = raw_filename;
                    return Err(err);
                }
            };
            if !ok {
                ctx.set_error(
                    ARCHIVE_ERRNO_FILE_FORMAT,
                    format!(
                        "Pathname cannot be converted from {} to current locale",
                        sconv_utf8.charset_name()
                    ),
                );
            }
            ok
        } else if let Some(ref sconv) = self.sconv {
            let ok = match entry
                .pathname_mstring_mut()
                .copy_mbs_len_l_lossy(&raw_filename, Some(sconv))
            {
                Ok(ok) => ok,
                Err(err) => {
                    self.filename_buf = raw_filename;
                    return Err(err);
                }
            };
            if !ok {
                ctx.set_error(
                    ARCHIVE_ERRNO_FILE_FORMAT,
                    format!(
                        "Pathname cannot be converted from {} to current locale",
                        sconv.charset_name()
                    ),
                );
            }
            ok
        } else {
            entry.set_pathname_bytes(&raw_filename);
            true
        };
        if !conv_ok {
            ret = ArchiveStatus::Warn;
        }

        // Read extra data into reusable scratch buffer.
        if extra_length > 0 {
            let mut extra_owned = std::mem::take(&mut self.extra_buf);
            extra_owned.clear();
            let ex_peek = ctx.peek(extra_length)?;
            if ex_peek.len() < extra_length {
                self.filename_buf = raw_filename;
                self.extra_buf = extra_owned;
                return Err(ArchiveError::fatal(
                    ARCHIVE_ERRNO_FILE_FORMAT,
                    "Truncated ZIP file header",
                ));
            }
            extra_owned.extend_from_slice(&ex_peek[..extra_length]);
            ctx.consume(extra_length as u64)?;
            let extra_res = self
                .process_extra(
                    Some(entry),
                    Some(&raw_filename),
                    &extra_owned,
                    &mut zip_entry,
                )
                .map_err(|e| e.with_status(ArchiveStatus::Fatal));
            self.extra_buf = extra_owned;
            if let Err(err) = extra_res {
                self.filename_buf = raw_filename;
                return Err(err);
            }
        }
        self.filename_buf = raw_filename;

        // Work around Info-ZIP pipe bug.
        if (zip_entry.mode & AE_IFMT) == AE_IFIFO {
            zip_entry.mode = (zip_entry.mode & !AE_IFMT) | AE_IFREG;
        }

        // Default permissions when mode is completely empty.
        if zip_entry.mode == 0 {
            zip_entry.mode |= 0o664;
        }

        // Normalize Windows backslashes when system == MS-DOS (0).
        if zip_entry.system == 0 {
            if let Some(bytes) = entry.pathname_bytes() {
                if !bytes.contains(&b'/') && bytes.contains(&b'\\') {
                    let normalized: Vec<u8> = bytes
                        .iter()
                        .map(|&b| if b == b'\\' { b'/' } else { b })
                        .collect();
                    entry.set_pathname_bytes(&normalized);
                }
            }
        }

        // Ensure trailing '/' entries are directories and unset filetypes default to regular.
        if (zip_entry.mode & AE_IFMT) != AE_IFDIR {
            let has_slash = entry
                .pathname_bytes()
                .is_some_and(|b| b.last() == Some(&b'/'));
            if has_slash {
                zip_entry.mode = (zip_entry.mode & !AE_IFMT) | AE_IFDIR | 0o111;
            } else if (zip_entry.mode & AE_IFMT) == 0 {
                zip_entry.mode |= AE_IFREG;
            }
        }

        // Ensure directories end with '/'.
        if (zip_entry.mode & AE_IFMT) == AE_IFDIR {
            if let Some(bytes) = entry.pathname_bytes() {
                if !bytes.is_empty() && bytes.last() != Some(&b'/') {
                    let mut with_slash = Vec::with_capacity(bytes.len() + 1);
                    with_slash.extend_from_slice(bytes);
                    with_slash.push(b'/');
                    entry.set_pathname_bytes(&with_slash);
                }
            }
        }

        // Central-directory consistency checks (seekable mode).
        if (zip_entry.flags & LA_FROM_CENTRAL_DIRECTORY) != 0 {
            // Central directory sizes are authoritative; clear streaming bit.
            zip_entry.zip_flags &= !ZIP_LENGTH_AT_END;

            if zip_entry.crc32 == 0 {
                zip_entry.crc32 = zip_entry_central_dir.crc32;
            } else if !self.ignore_crc32 && zip_entry.crc32 != zip_entry_central_dir.crc32 {
                ctx.set_error(ARCHIVE_ERRNO_FILE_FORMAT, "Inconsistent CRC32 values");
                ret = ArchiveStatus::Warn;
            }

            if zip_entry.compressed_size == 0 || zip_entry.compressed_size == 0xffff_ffff {
                zip_entry.compressed_size = zip_entry_central_dir.compressed_size;
            } else if zip_entry.compressed_size != zip_entry_central_dir.compressed_size {
                ctx.set_error(
                    ARCHIVE_ERRNO_FILE_FORMAT,
                    format!(
                        "Inconsistent compressed size: {} in central directory, {} in local header",
                        zip_entry_central_dir.compressed_size, zip_entry.compressed_size
                    ),
                );
                ret = ArchiveStatus::Warn;
            }

            if zip_entry.uncompressed_size == 0 || zip_entry.uncompressed_size == 0xffff_ffff {
                zip_entry.uncompressed_size = zip_entry_central_dir.uncompressed_size;
            } else if zip_entry.uncompressed_size != zip_entry_central_dir.uncompressed_size {
                ctx.set_error(
                    ARCHIVE_ERRNO_FILE_FORMAT,
                    format!(
                        "Inconsistent uncompressed size: {} in central directory, {} in local header",
                        zip_entry_central_dir.uncompressed_size, zip_entry.uncompressed_size
                    ),
                );
                ret = ArchiveStatus::Warn;
            }

            // Preserve AES extra from central directory if local header omitted it.
            if zip_entry.aes_extra.strength == 0 && zip_entry_central_dir.aes_extra.strength != 0 {
                zip_entry.aes_extra = zip_entry_central_dir.aes_extra;
            }
        }

        // Populate metadata fields on ArchiveEntry.
        entry.set_mode(zip_entry.mode);
        entry.set_uid(zip_entry.uid);
        entry.set_gid(zip_entry.gid);
        entry.set_mtime(zip_entry.mtime, i64::from(zip_entry.mtime_ns));
        if (zip_entry.flags & LA_CTIME_FROM_EXTRA) != 0 {
            entry.set_ctime(zip_entry.ctime, 0);
        }
        if (zip_entry.flags & LA_ATIME_FROM_EXTRA) != 0 {
            entry.set_atime(zip_entry.atime, i64::from(zip_entry.atime_ns));
        }
        if (zip_entry.flags & LA_NTFS_BTIME) != 0 {
            entry.set_birthtime(zip_entry.btime, i64::from(zip_entry.btime_ns));
        }

        let comp_for_name = zip_entry.compression;
        self.entry = zip_entry;
        self.has_active_entry = true;

        // Handle symbolic links (target stored in payload).
        if (self.entry.mode & AE_IFMT) == AE_IFLNK {
            if self.entry.compressed_size < 0
                || (self.entry.compressed_size as u64) > ZIP_MAX_SYMLINK_BYTES
            {
                return Err(ArchiveError::fatal(
                    ARCHIVE_ERRNO_MISC,
                    "Zip file with oversized link entry",
                ));
            }
            entry.set_size(0);
            let link_target = self.read_symlink_target(ctx)?;

            let sconv_opt = if let Some(sc) = self.sconv.clone() {
                Some((sc, false))
            } else if (self.entry.zip_flags & ZIP_UTF8_NAME) != 0 {
                Some((self.ensure_sconv_utf8()?.clone(), true))
            } else {
                None
            };

            if let Some((sc, is_auto_utf8)) = sconv_opt {
                let ok = entry.copy_symlink_l(Some(&link_target), Some(&sc))?;
                if !ok {
                    if is_auto_utf8 {
                        entry.set_symlink_bytes(&link_target);
                    } else {
                        entry.set_symlink_bytes(&link_target);
                        ctx.set_error(
                            ARCHIVE_ERRNO_FILE_FORMAT,
                            format!(
                                "Symlink cannot be converted from {} to current locale",
                                sc.charset_name()
                            ),
                        );
                        ret = ArchiveStatus::Warn;
                    }
                }
            } else {
                entry.set_symlink_bytes(&link_target);
            }

            self.entry.uncompressed_size = 0;
            self.entry.compressed_size = 0;
            self.entry_bytes_remaining = 0;
            self.end_of_entry = true;
            self.reset_entry_decoders();
            self.end_of_entry = true;
        } else {
            if self.entry.size_is_set() {
                entry.set_size(self.entry.uncompressed_size);
            }
            self.entry_bytes_remaining = self.entry.compressed_size;
            if !self.entry.is_length_at_end() && self.entry_bytes_remaining < 1 {
                self.end_of_entry = true;
            }
        }

        // Format name: "ZIP X.Y (<method>)" matching libarchive.
        ctx.set_format(
            FormatCode::ZIP,
            format!(
                "ZIP {}.{} ({})",
                version / 10,
                version % 10,
                compression_name(comp_for_name)
            ),
        );

        Ok(ret)
    }

    /// Read (and optionally decompress) a symlink entry's payload, bounded to
    /// [`ZIP_MAX_SYMLINK_BYTES`].
    fn read_symlink_target(&mut self, ctx: &mut ReadContext<'_>) -> ArchiveResult<Vec<u8>> {
        let comp_len = self.entry.compressed_size as usize;
        if self.entry.compression == COMP_STORE {
            if comp_len == 0 {
                return Ok(Vec::new());
            }
            let p = ctx.peek(comp_len)?;
            if p.len() < comp_len {
                return Err(ArchiveError::fatal(
                    ARCHIVE_ERRNO_MISC,
                    "Truncated Zip file",
                ));
            }
            let target = p[..comp_len].to_vec();
            ctx.consume(comp_len as u64)?;
            return Ok(target);
        }

        // Decompress compressed symlink target (supports Deflate, Deflate64, Bzip2,
        // LZMA, Zstd, XZ, PPMd8) capped at ZIP_MAX_SYMLINK_BYTES.
        self.entry_bytes_remaining = self.entry.compressed_size;
        let mut target = Vec::new();
        let mut chunk = Vec::new();
        while !self.end_of_entry {
            chunk.clear();
            let produced = match self.entry.compression {
                COMP_DEFLATE => self.read_data_deflate(ctx, &mut chunk)?,
                COMP_DEFLATE64 => self.read_data_deflate64(ctx, &mut chunk)?,
                COMP_BZIP2 => self.read_data_bzip2(ctx, &mut chunk)?,
                COMP_LZMA => self.read_data_lzma(ctx, &mut chunk)?,
                COMP_ZSTD => self.read_data_zstd(ctx, &mut chunk)?,
                COMP_XZ => self.read_data_xz(ctx, &mut chunk)?,
                COMP_PPMD8 => self.read_data_ppmd8(ctx, &mut chunk)?,
                other => {
                    return Err(ArchiveError::failed(
                        ARCHIVE_ERRNO_FILE_FORMAT,
                        format!(
                            "Unsupported ZIP compression method during decompression of link entry ({other}: {})",
                            compression_name(other)
                        ),
                    ));
                }
            };
            if target.len().saturating_add(produced) > ZIP_MAX_SYMLINK_BYTES as usize {
                return Err(ArchiveError::fatal(
                    ARCHIVE_ERRNO_MISC,
                    "Zip file with oversized link entry",
                ));
            }
            target.extend_from_slice(&chunk[..produced]);
            if produced == 0 && !self.end_of_entry {
                break;
            }
        }
        if self.entry_bytes_remaining > 0 {
            ctx.consume(self.entry_bytes_remaining as u64)?;
            self.entry_bytes_remaining = 0;
        }
        Ok(target)
    }

    // -----------------------------------------------------------------------
    // Decryption initialization (Strong, ZipCrypto, WinZip AES)
    // -----------------------------------------------------------------------

    fn read_strong_decryption_header(&mut self, ctx: &mut ReadContext<'_>) -> ArchiveResult<()> {
        let p = ctx.peek(2)?;
        if p.len() < 2 {
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_FILE_FORMAT,
                "Truncated ZIP file data",
            ));
        }
        let iv_size = usize::from(le16dec(&p[0..2]).unwrap_or(0));
        ctx.consume(2)?;
        if iv_size > 0 {
            let iv_peek = ctx.peek(iv_size)?;
            if iv_peek.len() < iv_size {
                return Err(ArchiveError::fatal(
                    ARCHIVE_ERRNO_FILE_FORMAT,
                    "Truncated ZIP file data",
                ));
            }
            ctx.consume(iv_size as u64)?;
        }

        let hdr = ctx.peek(14)?;
        if hdr.len() < 14 {
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_FILE_FORMAT,
                "Truncated ZIP file data",
            ));
        }
        let remaining_size = le32dec(&hdr[0..4]).unwrap_or(0);
        if !(16..=MAX_STRONG_ENC_HDR_SIZE).contains(&remaining_size) {
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_FILE_FORMAT,
                "Corrupted ZIP file data",
            ));
        }
        let fmt_ver = le16dec(&hdr[4..6]).unwrap_or(0);
        if fmt_ver != 3 {
            return Err(ArchiveError::failed(
                ARCHIVE_ERRNO_FILE_FORMAT,
                format!("Unsupported encryption format version: {fmt_ver}"),
            ));
        }
        let alg_id = le16dec(&hdr[6..8]).unwrap_or(0);
        match alg_id {
            0x6601 | 0x6602 | 0x6603 | 0x6609 | 0x660E | 0x660F | 0x6610 | 0x6702 | 0x6720
            | 0x6721 | 0x6801 => {}
            _ => {
                return Err(ArchiveError::failed(
                    ARCHIVE_ERRNO_FILE_FORMAT,
                    format!("Unknown encryption algorithm: {alg_id}"),
                ));
            }
        }
        let flags = le16dec(&hdr[10..12]).unwrap_or(0);
        let top_flags = flags & 0xf000;
        if top_flags == 0 || top_flags == 0x4000 {
            return Err(ArchiveError::failed(
                ARCHIVE_ERRNO_FILE_FORMAT,
                format!("Unknown encryption flag: {flags}"),
            ));
        }
        let erd_size = u32::from(le16dec(&hdr[12..14]).unwrap_or(0));
        ctx.consume(14)?;

        if (erd_size & 0x0f) != 0 || erd_size.checked_add(16).is_none_or(|v| v > remaining_size) {
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_FILE_FORMAT,
                "Corrupted ZIP file data",
            ));
        }
        if erd_size > 0 {
            let p = ctx.peek(erd_size as usize)?;
            if p.len() < erd_size as usize {
                return Err(ArchiveError::fatal(
                    ARCHIVE_ERRNO_FILE_FORMAT,
                    "Truncated ZIP file data",
                ));
            }
            ctx.consume(u64::from(erd_size))?;
        }

        // Reserved data field (must be 0).
        let res_peek = ctx.peek(4)?;
        if res_peek.len() < 4 {
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_FILE_FORMAT,
                "Truncated ZIP file data",
            ));
        }
        if le32dec(&res_peek[0..4]).unwrap_or(1) != 0 {
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_FILE_FORMAT,
                "Corrupted ZIP file data",
            ));
        }
        ctx.consume(4)?;

        // Password validation data field.
        let vlen_peek = ctx.peek(2)?;
        if vlen_peek.len() < 2 {
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_FILE_FORMAT,
                "Truncated ZIP file data",
            ));
        }
        let v_size = u32::from(le16dec(&vlen_peek[0..2]).unwrap_or(0));
        ctx.consume(2)?;
        let total_check = erd_size.checked_add(v_size).and_then(|s| s.checked_add(16));
        if (v_size & 0x0f) != 0 || total_check.is_none_or(|v| v > remaining_size) {
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_FILE_FORMAT,
                "Corrupted ZIP file data",
            ));
        }
        let need_tail = (v_size as usize).saturating_add(4);
        let tail = ctx.peek(need_tail)?;
        if tail.len() < need_tail {
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_FILE_FORMAT,
                "Truncated ZIP file data",
            ));
        }
        ctx.consume(need_tail as u64)?;

        Err(ArchiveError::failed(
            ARCHIVE_ERRNO_FILE_FORMAT,
            "Encrypted file is unsupported",
        ))
    }

    fn init_traditional_decryption(&mut self, ctx: &mut ReadContext<'_>) -> ArchiveResult<()> {
        if self.decrypt.is_encrypted() {
            return Ok(());
        }
        if !self.entry.is_length_at_end()
            && self.entry_bytes_remaining < ZIPCRYPTO_HEADER_SIZE as i64
        {
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_FILE_FORMAT,
                format!(
                    "Truncated Zip encrypted body: only {} bytes available",
                    self.entry_bytes_remaining
                ),
            ));
        }
        let hdr_peek = ctx.peek(ZIPCRYPTO_HEADER_SIZE)?;
        if hdr_peek.len() < ZIPCRYPTO_HEADER_SIZE {
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_FILE_FORMAT,
                "Truncated ZIP file data",
            ));
        }
        let mut enc_hdr = [0u8; ZIPCRYPTO_HEADER_SIZE];
        enc_hdr.copy_from_slice(&hdr_peek[..ZIPCRYPTO_HEADER_SIZE]);

        let expected_chk = self.entry.decdat;
        let mut matched_cipher = None;
        for retry in 0usize.. {
            let Some(passphrase) = ctx.next_passphrase() else {
                return Err(ArchiveError::failed(
                    ARCHIVE_ERRNO_MISC,
                    if retry > 0 {
                        "Incorrect passphrase"
                    } else {
                        "Passphrase required for this entry"
                    },
                ));
            };
            let mut zc = ZipCrypto::new(passphrase.as_bytes());
            let mut dec_hdr = enc_hdr;
            zc.decrypt_in_place(&mut dec_hdr);
            if dec_hdr[11] == expected_chk {
                matched_cipher = Some(zc);
                break;
            }
            if retry > MAX_PASSPHRASE_RETRIES {
                return Err(ArchiveError::failed(
                    ARCHIVE_ERRNO_MISC,
                    "Too many incorrect passphrases",
                ));
            }
        }

        ctx.consume(ZIPCRYPTO_HEADER_SIZE as u64)?;
        if !self.entry.is_length_at_end() {
            self.entry_bytes_remaining -= ZIPCRYPTO_HEADER_SIZE as i64;
        }
        self.entry_compressed_bytes_read += ZIPCRYPTO_HEADER_SIZE as i64;
        self.decrypt.reset();
        self.decrypt.ensure_buf();
        self.decrypt.cipher = matched_cipher.map(ActiveCipher::ZipCrypto);
        Ok(())
    }

    fn init_winzip_aes_decryption(&mut self, ctx: &mut ReadContext<'_>) -> ArchiveResult<()> {
        if self.decrypt.is_encrypted() || self.decrypt.has_hmac() {
            return Ok(());
        }
        let Some(strength) = WinZipAesStrength::from_code(self.entry.aes_extra.strength) else {
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_FILE_FORMAT,
                "Corrupted ZIP file data",
            ));
        };
        let salt_len = strength.salt_len();
        let hdr_len = salt_len + 2;
        let hdr_peek = ctx.peek(hdr_len)?;
        if hdr_peek.len() < hdr_len {
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_FILE_FORMAT,
                "Truncated ZIP file data",
            ));
        }
        let salt = hdr_peek[..salt_len].to_vec();
        let pv = [hdr_peek[salt_len], hdr_peek[salt_len + 1]];

        let mut derived_keys = None;
        for retry in 0usize.. {
            let Some(passphrase) = ctx.next_passphrase() else {
                return Err(ArchiveError::failed(
                    ARCHIVE_ERRNO_MISC,
                    if retry > 0 {
                        "Incorrect passphrase"
                    } else {
                        "Passphrase required for this entry"
                    },
                ));
            };
            let keys =
                WinZipAesKeys::derive(passphrase.as_bytes(), &salt, strength).map_err(|_| {
                    ArchiveError::failed(ARCHIVE_ERRNO_MISC, "Failed to process passphrase")
                })?;
            if keys.verify_password(pv) {
                derived_keys = Some(keys);
                break;
            }
            if retry > MAX_PASSPHRASE_RETRIES {
                return Err(ArchiveError::failed(
                    ARCHIVE_ERRNO_MISC,
                    "Too many incorrect passphrases",
                ));
            }
        }

        let keys = derived_keys.expect("matched WinZip AES keys");
        let aes = AesCtr::new(keys.encryption_key()).map_err(|_| {
            ArchiveError::failed(ARCHIVE_ERRNO_MISC, "Failed to initialize AES-CTR")
        })?;
        let hmac = HmacSha1::new(keys.authentication_key());

        ctx.consume(hdr_len as u64)?;
        let overhead = (hdr_len + WINZIP_AUTH_CODE_LEN) as i64;
        if !self.entry.is_length_at_end() {
            self.entry_bytes_remaining = self
                .entry_bytes_remaining
                .checked_sub(overhead)
                .ok_or_else(|| {
                    ArchiveError::fatal(ARCHIVE_ERRNO_FILE_FORMAT, "Corrupted ZIP file data")
                })?;
            if self.entry_bytes_remaining < 0 {
                return Err(ArchiveError::fatal(
                    ARCHIVE_ERRNO_FILE_FORMAT,
                    "Corrupted ZIP file data",
                ));
            }
        }
        self.entry_compressed_bytes_read += overhead;
        self.decrypt.reset();
        self.decrypt.ensure_buf();
        self.decrypt.cipher = Some(ActiveCipher::WinZipAes(Box::new(aes)));
        self.decrypt.hmac = Some(hmac);
        self.entry.compression = self.entry.aes_extra.compression;
        Ok(())
    }

    fn check_authentication_code(&mut self, ctx: &mut ReadContext<'_>) -> ArchiveResult<()> {
        let Some(hmac) = self.decrypt.hmac.take() else {
            return Ok(());
        };
        self.decrypt.discard_lookahead();

        let p = ctx.peek(WINZIP_AUTH_CODE_LEN)?;
        if p.len() < WINZIP_AUTH_CODE_LEN {
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_FILE_FORMAT,
                "Truncated ZIP file data",
            ));
        }
        let mut tag = [0u8; WINZIP_AUTH_CODE_LEN];
        tag.copy_from_slice(&p[..WINZIP_AUTH_CODE_LEN]);
        ctx.consume(WINZIP_AUTH_CODE_LEN as u64)?;

        hmac.verify_truncated_left(&tag)
            .map_err(|_| ArchiveError::failed(ARCHIVE_ERRNO_MISC, "ZIP bad Authentication code"))
    }

    // -----------------------------------------------------------------------
    // End-of-file data descriptor parser (`consume_end_of_file_marker`)
    // -----------------------------------------------------------------------

    fn consume_end_of_file_marker(&mut self, ctx: &mut ReadContext<'_>) -> ArchiveResult<()> {
        if !self.entry.is_length_at_end() {
            return Ok(());
        }

        let p = ctx.peek(24)?;
        if p.len() < 24 {
            return Ok(());
        }
        let mut marker = [0u8; 24];
        marker.copy_from_slice(&p[..24]);

        let crc32_ignored = self.ignore_crc32;
        let mut crc32_may_be_zero = false;
        let mut crc32_actual = self.computed_crc32;
        if self.entry.aes_extra.vendor != 0 && self.decrypt.is_encrypted() {
            match self.entry.aes_extra.vendor {
                AES_VENDOR_AE_2 => crc32_actual = 0,
                AES_VENDOR_AE_1 => crc32_may_be_zero = true,
                _ => crc32_may_be_zero = true,
            }
        }

        let compressed_actual = self.entry_compressed_bytes_read as u64;
        let uncompressed_actual = self.entry_uncompressed_bytes_read as u64;

        let crc_matches = |val: u32| -> bool {
            val == crc32_actual || (crc32_may_be_zero && val == 0) || crc32_ignored
        };

        // 1. Longest: PK78 + 64-bit sizes (24 bytes)
        if le32dec(&marker[0..4]) == Some(SIG_PK78_U32)
            && crc_matches(le32dec(&marker[4..8]).unwrap_or(0))
            && le64dec(&marker[8..16]) == Some(compressed_actual)
            && le64dec(&marker[16..24]) == Some(uncompressed_actual)
        {
            if !crc32_ignored {
                self.entry.crc32 = crc32_actual;
            }
            self.entry.compressed_size = compressed_actual as i64;
            self.entry.uncompressed_size = uncompressed_actual as i64;
            self.unconsumed += 24;
            return Ok(());
        }

        // 2. No PK78 + 64-bit sizes (20 bytes)
        if crc_matches(le32dec(&marker[0..4]).unwrap_or(0))
            && le64dec(&marker[4..12]) == Some(compressed_actual)
            && le64dec(&marker[12..20]) == Some(uncompressed_actual)
        {
            if !crc32_ignored {
                self.entry.crc32 = crc32_actual;
            }
            self.entry.compressed_size = compressed_actual as i64;
            self.entry.uncompressed_size = uncompressed_actual as i64;
            self.unconsumed += 20;
            return Ok(());
        }

        // 3. PK78 + 32-bit sizes (16 bytes)
        if le32dec(&marker[0..4]) == Some(SIG_PK78_U32)
            && crc_matches(le32dec(&marker[4..8]).unwrap_or(0))
            && u64::from(le32dec(&marker[8..12]).unwrap_or(0)) == compressed_actual
            && u64::from(le32dec(&marker[12..16]).unwrap_or(0)) == uncompressed_actual
        {
            if !crc32_ignored {
                self.entry.crc32 = crc32_actual;
            }
            self.entry.compressed_size = compressed_actual as i64;
            self.entry.uncompressed_size = uncompressed_actual as i64;
            self.unconsumed += 16;
            return Ok(());
        }

        // 4. Shortest: No PK78 + 32-bit sizes (12 bytes)
        if crc_matches(le32dec(&marker[0..4]).unwrap_or(0))
            && u64::from(le32dec(&marker[4..8]).unwrap_or(0)) == compressed_actual
            && u64::from(le32dec(&marker[8..12]).unwrap_or(0)) == uncompressed_actual
        {
            if !crc32_ignored {
                self.entry.crc32 = crc32_actual;
            }
            self.entry.compressed_size = compressed_actual as i64;
            self.entry.uncompressed_size = uncompressed_actual as i64;
            self.unconsumed += 12;
            return Ok(());
        }

        // Self-delimited format (e.g. PPMd) written with ZIP_LENGTH_AT_END and no descriptor.
        let sig = le32dec(&marker[0..4]).unwrap_or(0);
        if sig == 0x0403_4b50 || sig == 0x0201_4b50 || sig == 0x0605_4b50 {
            self.entry.compressed_size = compressed_actual as i64;
            self.entry.uncompressed_size = uncompressed_actual as i64;
            return Ok(());
        }

        // Fallback parsing for error reporting (do not consume bytes).
        let mut off = 0usize;
        if le32dec(&marker[0..4]) == Some(SIG_PK78_U32) {
            off = 4;
        }
        self.entry.crc32 = le32dec(&marker[off..off + 4]).unwrap_or(0);
        off += 4;
        let comp32 = u64::from(le32dec(&marker[off..off + 4]).unwrap_or(0));
        let uncomp32 = u64::from(le32dec(&marker[off + 4..off + 8]).unwrap_or(0));
        let comp64 = le64dec(&marker[off..off + 8]).unwrap_or(0);
        let uncomp64 = le64dec(&marker[off + 8..off + 16]).unwrap_or(0);
        if comp32 == compressed_actual && uncomp32 == uncompressed_actual {
            self.entry.compressed_size = comp32 as i64;
            self.entry.uncompressed_size = uncomp32 as i64;
        } else if comp64 == compressed_actual || uncomp64 == uncompressed_actual {
            self.entry.compressed_size = comp64 as i64;
            self.entry.uncompressed_size = uncomp64 as i64;
        } else {
            self.entry.compressed_size = comp32 as i64;
            self.entry.uncompressed_size = uncomp32 as i64;
        }
        Ok(())
    }

    // -----------------------------------------------------------------------
    // Decompression handlers for all 8 methods
    // -----------------------------------------------------------------------

    fn read_data_none(
        &mut self,
        ctx: &mut ReadContext<'_>,
        out: &mut Vec<u8>,
    ) -> ArchiveResult<usize> {
        let trailing_extra = if self.decrypt.has_hmac() {
            WINZIP_AUTH_CODE_LEN
        } else {
            0
        };

        let avail = if self.entry.is_length_at_end() {
            let grabbing = 24 + trailing_extra;
            let buff = ctx.peek(grabbing)?;
            if buff.len() < grabbing {
                return Err(ArchiveError::fatal(
                    ARCHIVE_ERRNO_FILE_FORMAT,
                    "Truncated ZIP file data",
                ));
            }
            let p = &buff[trailing_extra..];
            if &p[0..4] == SIG_DATA_DESC
                && (le32dec(&p[4..8]) == Some(self.computed_crc32)
                    || self.ignore_crc32
                    || (self.decrypt.has_hmac() && self.entry.aes_extra.vendor == AES_VENDOR_AE_2))
            {
                self.end_of_entry = true;
                return Ok(0);
            }

            // Scan forward from `trailing_extra + 1` until a potential `PK\x07\x08`.
            let mut scan = trailing_extra + 1;
            let limit = buff
                .len()
                .min(trailing_extra + STREAM_CHUNK_SIZE + 4)
                .saturating_sub(4);
            while scan < limit {
                match buff[scan + 3] {
                    b'P' => scan += 3,
                    b'K' => scan += 2,
                    0x07 => scan += 1,
                    0x08 if buff[scan + 2] == 0x07
                        && buff[scan + 1] == b'K'
                        && buff[scan] == b'P' =>
                    {
                        break;
                    }
                    _ => scan += 4,
                }
            }
            scan.saturating_sub(trailing_extra).min(STREAM_CHUNK_SIZE)
        } else {
            if self.entry_bytes_remaining <= 0 {
                self.end_of_entry = true;
                return Ok(0);
            }
            let raw = ctx.peek(1)?;
            if raw.is_empty() {
                return Err(ArchiveError::fatal(
                    ARCHIVE_ERRNO_FILE_FORMAT,
                    "Truncated ZIP file data",
                ));
            }
            let rem = usize::try_from(self.entry_bytes_remaining).unwrap_or(STREAM_CHUNK_SIZE);
            raw.len().min(rem).min(STREAM_CHUNK_SIZE)
        };

        out.clear();

        let raw = ctx.peek(avail)?;
        if raw.len() < avail {
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_FILE_FORMAT,
                "Truncated ZIP file data",
            ));
        }
        let slice = &raw[..avail];
        if let Some(hmac) = self.decrypt.hmac.as_mut() {
            hmac.update(slice);
        }
        match self.decrypt.cipher.as_mut() {
            Some(ActiveCipher::ZipCrypto(zc)) => {
                out.reserve(avail);
                for &s in slice {
                    out.push(zc.decrypt_byte(s));
                }
            }
            Some(ActiveCipher::WinZipAes(aes)) => {
                out.resize(avail, 0);
                aes.apply_keystream_b2b(slice, out).map_err(|e| {
                    ArchiveError::fatal(ARCHIVE_ERRNO_MISC, format!("AES decryption error: {e}"))
                })?;
            }
            None => {
                out.extend_from_slice(slice);
            }
        }

        ctx.consume(avail as u64)?;
        let n_i64 = avail as i64;
        if !self.entry.is_length_at_end() {
            self.entry_bytes_remaining -= n_i64;
        }
        self.entry_compressed_bytes_read += n_i64;
        self.entry_uncompressed_bytes_read += n_i64;
        Ok(avail)
    }

    fn read_data_deflate(
        &mut self,
        ctx: &mut ReadContext<'_>,
        out: &mut Vec<u8>,
    ) -> ArchiveResult<usize> {
        if !self.decompress_init {
            self.decoder = ActiveDecoder::Deflate(InflateState::new_raw());
            self.decompress_init = true;
        }
        out.resize(STREAM_CHUNK_SIZE, 0);
        let length_at_end = self.entry.is_length_at_end();

        loop {
            let max_in = if length_at_end {
                STREAM_CHUNK_SIZE
            } else if self.entry_bytes_remaining <= 0 {
                0
            } else {
                usize::try_from(self.entry_bytes_remaining)
                    .unwrap_or(STREAM_CHUNK_SIZE)
                    .min(STREAM_CHUNK_SIZE)
            };

            let step = if self.decrypt.is_encrypted() {
                let avail = self.decrypt.fill_encrypted_lookahead(ctx, 1, max_in)?;
                let in_slice = self.decrypt.decrypted_slice(avail);
                let finish = avail == 0;
                let ActiveDecoder::Deflate(ref mut inflate) = self.decoder else {
                    unreachable!("deflate decoder initialized");
                };
                inflate.decompress(in_slice, out, finish)?
            } else {
                let raw = if max_in > 0 { ctx.peek(1)? } else { &[] };
                let avail = raw.len().min(max_in);
                let finish = avail == 0;
                let ActiveDecoder::Deflate(ref mut inflate) = self.decoder else {
                    unreachable!("deflate decoder initialized");
                };
                inflate.decompress(&raw[..avail], out, finish)?
            };

            if step.consumed > 0 {
                self.decrypt.consume_bytes(ctx, step.consumed)?;
                let c_i64 = step.consumed as i64;
                self.entry_compressed_bytes_read += c_i64;
                if !length_at_end {
                    self.entry_bytes_remaining -= c_i64;
                }
            }
            self.entry_uncompressed_bytes_read += step.produced as i64;

            if step.finished {
                self.end_of_entry = true;
                return Ok(step.produced);
            }
            if step.produced > 0 {
                return Ok(step.produced);
            }
            if step.consumed == 0 {
                return Err(ArchiveError::fatal(
                    ARCHIVE_ERRNO_FILE_FORMAT,
                    "Truncated ZIP file body",
                ));
            }
        }
    }

    fn read_data_deflate64(
        &mut self,
        ctx: &mut ReadContext<'_>,
        out: &mut Vec<u8>,
    ) -> ArchiveResult<usize> {
        if !self.decompress_init {
            self.decoder = ActiveDecoder::Deflate64(Box::default());
            self.decompress_init = true;
        }
        out.resize(STREAM_CHUNK_SIZE, 0);
        let length_at_end = self.entry.is_length_at_end();

        loop {
            let max_in = if length_at_end {
                STREAM_CHUNK_SIZE
            } else if self.entry_bytes_remaining <= 0 {
                0
            } else {
                usize::try_from(self.entry_bytes_remaining)
                    .unwrap_or(STREAM_CHUNK_SIZE)
                    .min(STREAM_CHUNK_SIZE)
            };

            let step = if self.decrypt.is_encrypted() {
                let avail = self.decrypt.fill_encrypted_lookahead(ctx, 1, max_in)?;
                let in_slice = self.decrypt.decrypted_slice(avail);
                let ActiveDecoder::Deflate64(ref mut dec) = self.decoder else {
                    unreachable!("deflate64 decoder initialized");
                };
                dec.decompress(in_slice, out)
                    .map_err(|e| e.into_archive_error())?
            } else {
                let raw = if max_in > 0 { ctx.peek(1)? } else { &[] };
                let avail = raw.len().min(max_in);
                let ActiveDecoder::Deflate64(ref mut dec) = self.decoder else {
                    unreachable!("deflate64 decoder initialized");
                };
                dec.decompress(&raw[..avail], out)
                    .map_err(|e| e.into_archive_error())?
            };

            if step.consumed > 0 {
                self.decrypt.consume_bytes(ctx, step.consumed)?;
                let c_i64 = step.consumed as i64;
                self.entry_compressed_bytes_read += c_i64;
                if !length_at_end {
                    self.entry_bytes_remaining -= c_i64;
                }
            }
            self.entry_uncompressed_bytes_read += step.produced as i64;

            if step.finished {
                self.end_of_entry = true;
                return Ok(step.produced);
            }
            if step.produced > 0 {
                return Ok(step.produced);
            }
            if step.consumed == 0 {
                return Err(ArchiveError::fatal(
                    ARCHIVE_ERRNO_FILE_FORMAT,
                    "Truncated Deflate64 file body",
                ));
            }
        }
    }

    fn read_data_bzip2(
        &mut self,
        ctx: &mut ReadContext<'_>,
        out: &mut Vec<u8>,
    ) -> ArchiveResult<usize> {
        if !self.decompress_init {
            self.decoder = ActiveDecoder::Bzip2(Box::new(ZipBzip2Decoder::new()));
            self.decompress_init = true;
        }
        out.resize(STREAM_CHUNK_SIZE, 0);
        let length_at_end = self.entry.is_length_at_end();

        let ActiveDecoder::Bzip2(ref mut bz) = self.decoder else {
            unreachable!("bzip2 decoder initialized");
        };
        let mut adapter = DecryptReadAdapter {
            ctx,
            decrypt: &mut self.decrypt,
            entry_bytes_remaining: &mut self.entry_bytes_remaining,
            entry_compressed_bytes_read: &mut self.entry_compressed_bytes_read,
            length_at_end,
            eof_hit: false,
        };
        let produced = bz.read(&mut adapter, out)?;
        let eof = bz.is_eof();
        self.entry_uncompressed_bytes_read += produced as i64;
        if eof {
            self.end_of_entry = true;
        }
        Ok(produced)
    }

    fn read_data_lzma(
        &mut self,
        ctx: &mut ReadContext<'_>,
        out: &mut Vec<u8>,
    ) -> ArchiveResult<usize> {
        let length_at_end = self.entry.is_length_at_end();

        if !self.decompress_init {
            if !length_at_end && self.entry_bytes_remaining < 9 {
                return Err(ArchiveError::fatal(
                    ARCHIVE_ERRNO_FILE_FORMAT,
                    "Truncated lzma data",
                ));
            }
            let mut hdr = [0u8; 9];
            self.decrypt.read_header_exact(ctx, &mut hdr)?;
            self.entry_compressed_bytes_read += 9;
            if !length_at_end {
                self.entry_bytes_remaining -= 9;
            }

            if hdr[2] != 0x05 || hdr[3] != 0x00 {
                return Err(ArchiveError::fatal(
                    ARCHIVE_ERRNO_FILE_FORMAT,
                    "Invalid lzma data",
                ));
            }
            let props = Lzma1Props::decode(&hdr[4..9])?;
            let need_kb = lzma_get_memory_usage_by_props(props.dict_size, props.props_byte())
                .map_err(|e| {
                    ArchiveError::fatal(
                        ARCHIVE_ERRNO_FILE_FORMAT,
                        format!("Invalid lzma data: {e}"),
                    )
                })?;
            if need_kb > MAX_LZMA_DECODER_KB {
                return Err(ArchiveError::fatal(
                    ARCHIVE_ERRNO_MISC,
                    "lzma stream requires too much memory",
                ));
            }

            let uncomp_limit = if !length_at_end && self.entry.size_is_set() {
                self.entry.uncompressed_size.max(0) as u64
            } else {
                u64::MAX
            };
            let stream =
                LzmaStream::new_with_props(uncomp_limit, props.props_byte(), props.dict_size, None)
                    .map_err(|e| {
                        ArchiveError::fatal(
                            ARCHIVE_ERRNO_MISC,
                            format!("lzma stream initialization error: {e}"),
                        )
                    })?;
            self.decoder = ActiveDecoder::Lzma(Box::new(stream));
            self.decompress_init = true;
        }

        let known_size = !length_at_end && self.entry.size_is_set();
        let out_cap = if known_size {
            let rem_uncomp = self
                .entry
                .uncompressed_size
                .saturating_sub(self.entry_uncompressed_bytes_read)
                .max(0);
            usize::try_from(rem_uncomp)
                .unwrap_or(STREAM_CHUNK_SIZE)
                .min(STREAM_CHUNK_SIZE)
        } else {
            STREAM_CHUNK_SIZE
        };

        if out_cap == 0 {
            self.end_of_entry = true;
            self.drain_remaining_compressed(ctx)?;
            return Ok(0);
        }

        out.resize(out_cap, 0);

        loop {
            let (new_remaining, max_new) = if length_at_end {
                (
                    i64::MAX,
                    STREAM_CHUNK_SIZE.saturating_sub(self.lzma_holdback),
                )
            } else {
                let rem = (self.entry_bytes_remaining - self.lzma_holdback as i64).max(0);
                let cap = usize::try_from(rem)
                    .unwrap_or(STREAM_CHUNK_SIZE)
                    .min(STREAM_CHUNK_SIZE.saturating_sub(self.lzma_holdback));
                (rem, cap)
            };

            let (step, unused_len) = if self.decrypt.is_encrypted() {
                let avail = if max_new > 0 {
                    self.decrypt.fill_encrypted_lookahead(
                        ctx,
                        self.lzma_holdback + 1,
                        self.lzma_holdback + max_new,
                    )?
                } else {
                    self.lzma_holdback
                };
                let in_slice = if avail > self.lzma_holdback {
                    &self.decrypt.decrypted_slice(avail)[self.lzma_holdback..]
                } else {
                    &[]
                };
                let action = if (!length_at_end && (in_slice.len() as i64) >= new_remaining)
                    || in_slice.is_empty()
                {
                    LzmaAction::Finish
                } else {
                    LzmaAction::Run
                };
                let ActiveDecoder::Lzma(ref mut lzma) = self.decoder else {
                    unreachable!("lzma decoder initialized");
                };
                let res = lzma.process(in_slice, out, action).map_err(|e| {
                    ArchiveError::fatal(ARCHIVE_ERRNO_MISC, format!("lzma data error: {e}"))
                })?;
                let unused = if res.status == LzmaStatus::StreamEnd {
                    lzma.unused_input().len()
                } else {
                    0
                };
                (res, unused)
            } else {
                let raw = if max_new > 0 {
                    ctx.peek(self.lzma_holdback + 1)?
                } else {
                    &[]
                };
                let avail = raw.len().min(self.lzma_holdback + max_new);
                let in_slice = if avail > self.lzma_holdback {
                    &raw[self.lzma_holdback..avail]
                } else {
                    &[]
                };
                let action = if (!length_at_end && (in_slice.len() as i64) >= new_remaining)
                    || in_slice.is_empty()
                {
                    LzmaAction::Finish
                } else {
                    LzmaAction::Run
                };
                let ActiveDecoder::Lzma(ref mut lzma) = self.decoder else {
                    unreachable!("lzma decoder initialized");
                };
                let res = lzma.process(in_slice, out, action).map_err(|e| {
                    ArchiveError::fatal(ARCHIVE_ERRNO_MISC, format!("lzma data error: {e}"))
                })?;
                let unused = if res.status == LzmaStatus::StreamEnd {
                    lzma.unused_input().len()
                } else {
                    0
                };
                (res, unused)
            };

            // Defer consuming/hashing up to `LZMA_HOLDBACK_MAX` bytes (>= LzmaStream's
            // 40-byte carry capacity) until `StreamEnd`, so trailing bytes beyond EOS
            // (WinZip AES auth tag, data descriptor, or next ZIP record) are never
            // prematurely consumed from `ctx` or fed into the HMAC.
            let fed = self.lzma_holdback + step.bytes_consumed;
            let actual_consume = if step.status == LzmaStatus::StreamEnd {
                let consumed = fed.checked_sub(unused_len).ok_or_else(|| {
                    ArchiveError::fatal(ARCHIVE_ERRNO_MISC, "lzma stream accounting underflow")
                })?;
                self.lzma_holdback = 0;
                consumed
            } else {
                let commit = fed.saturating_sub(LZMA_HOLDBACK_MAX);
                self.lzma_holdback = fed - commit;
                commit
            };

            if actual_consume > 0 {
                self.decrypt.consume_bytes(ctx, actual_consume)?;
                let c_i64 = actual_consume as i64;
                self.entry_compressed_bytes_read += c_i64;
                if !length_at_end {
                    self.entry_bytes_remaining -= c_i64;
                }
            }
            self.entry_uncompressed_bytes_read += step.bytes_produced as i64;

            if step.status == LzmaStatus::StreamEnd {
                self.end_of_entry = true;
                if !length_at_end && self.entry_bytes_remaining > 0 {
                    // Some encoders emit trailing padding or EOS flush bytes; drain if known-size matched.
                    if self.entry_uncompressed_bytes_read != self.entry.uncompressed_size {
                        return Err(ArchiveError::fatal(
                            ARCHIVE_ERRNO_MISC,
                            "lzma alone premature end of stream",
                        ));
                    }
                    self.drain_remaining_compressed(ctx)?;
                }
                return Ok(step.bytes_produced);
            }

            if known_size && self.entry_uncompressed_bytes_read >= self.entry.uncompressed_size {
                self.end_of_entry = true;
                self.lzma_holdback = 0;
                self.drain_remaining_compressed(ctx)?;
                return Ok(step.bytes_produced);
            }

            if step.bytes_produced > 0 {
                return Ok(step.bytes_produced);
            }

            if step.bytes_consumed == 0 {
                return Err(ArchiveError::fatal(
                    ARCHIVE_ERRNO_FILE_FORMAT,
                    "Truncated lzma file body",
                ));
            }
        }
    }

    fn drain_remaining_compressed(&mut self, ctx: &mut ReadContext<'_>) -> ArchiveResult<()> {
        self.lzma_holdback = 0;
        if self.entry.is_length_at_end() {
            return Ok(());
        }
        while self.entry_bytes_remaining > 0 {
            let want = usize::try_from(self.entry_bytes_remaining)
                .unwrap_or(STREAM_CHUNK_SIZE)
                .min(STREAM_CHUNK_SIZE);
            let raw = ctx.peek(1)?;
            if raw.is_empty() {
                break;
            }
            let take = raw.len().min(want);
            self.decrypt.consume_bytes(ctx, take)?;
            self.entry_compressed_bytes_read += take as i64;
            self.entry_bytes_remaining -= take as i64;
        }
        Ok(())
    }

    fn read_data_zstd(
        &mut self,
        ctx: &mut ReadContext<'_>,
        out: &mut Vec<u8>,
    ) -> ArchiveResult<usize> {
        if !self.decompress_init {
            self.decoder = ActiveDecoder::Zstd(Box::new(ZipZstdDecoder::new()));
            self.decompress_init = true;
        }
        out.resize(STREAM_CHUNK_SIZE, 0);
        let length_at_end = self.entry.is_length_at_end();

        loop {
            let (produced, frame_finished, has_next_frame) = {
                let ActiveDecoder::Zstd(ref mut zstd) = self.decoder else {
                    unreachable!("zstd decoder initialized");
                };
                let mut adapter = DecryptReadAdapter {
                    ctx,
                    decrypt: &mut self.decrypt,
                    entry_bytes_remaining: &mut self.entry_bytes_remaining,
                    entry_compressed_bytes_read: &mut self.entry_compressed_bytes_read,
                    length_at_end,
                    eof_hit: false,
                };
                let (produced, frame_finished) = zstd.read_chunk(&mut adapter, out)?;
                let has_next_frame = if frame_finished && length_at_end {
                    let peek = adapter.peek_decrypted(5)?;
                    if peek.len() >= 5 {
                        let magic = u32::from_le_bytes([peek[0], peek[1], peek[2], peek[3]]);
                        magic == ZSTD_MAGIC && (peek[4] & 0x08) == 0
                    } else {
                        false
                    }
                } else {
                    false
                };
                (produced, frame_finished, has_next_frame)
            };
            self.entry_uncompressed_bytes_read += produced as i64;

            if frame_finished {
                if length_at_end {
                    if !has_next_frame {
                        self.decrypt.discard_lookahead();
                        self.end_of_entry = true;
                        return Ok(produced);
                    }
                } else if self.entry_bytes_remaining <= 0 {
                    self.decrypt.discard_lookahead();
                    self.end_of_entry = true;
                    return Ok(produced);
                }
            }
            if produced > 0 {
                return Ok(produced);
            }
        }
    }

    fn read_data_xz(
        &mut self,
        ctx: &mut ReadContext<'_>,
        out: &mut Vec<u8>,
    ) -> ArchiveResult<usize> {
        if !self.decompress_init {
            let stream = XzStream::new_mem_limit(false, MAX_XZ_DECODER_KB);
            self.decoder = ActiveDecoder::Xz(Box::new(stream));
            self.decompress_init = true;
        }
        out.resize(STREAM_CHUNK_SIZE, 0);
        let length_at_end = self.entry.is_length_at_end();

        loop {
            let max_in = if length_at_end {
                STREAM_CHUNK_SIZE
            } else if self.entry_bytes_remaining <= 0 {
                0
            } else {
                usize::try_from(self.entry_bytes_remaining)
                    .unwrap_or(STREAM_CHUNK_SIZE)
                    .min(STREAM_CHUNK_SIZE)
            };

            let step = if self.decrypt.is_encrypted() {
                let avail = self.decrypt.fill_encrypted_lookahead(ctx, 1, max_in)?;
                let in_slice = self.decrypt.decrypted_slice(avail);
                let action = if avail == 0 {
                    LzmaAction::Finish
                } else {
                    LzmaAction::Run
                };
                let ActiveDecoder::Xz(ref mut xz) = self.decoder else {
                    unreachable!("xz decoder initialized");
                };
                xz.process(in_slice, out, action).map_err(|e| {
                    ArchiveError::fatal(ARCHIVE_ERRNO_MISC, format!("xz data error: {e}"))
                })?
            } else {
                let raw = if max_in > 0 { ctx.peek(1)? } else { &[] };
                let avail = raw.len().min(max_in);
                let action = if avail == 0 {
                    LzmaAction::Finish
                } else {
                    LzmaAction::Run
                };
                let ActiveDecoder::Xz(ref mut xz) = self.decoder else {
                    unreachable!("xz decoder initialized");
                };
                xz.process(&raw[..avail], out, action).map_err(|e| {
                    ArchiveError::fatal(ARCHIVE_ERRNO_MISC, format!("xz data error: {e}"))
                })?
            };

            if step.bytes_consumed > 0 {
                self.decrypt.consume_bytes(ctx, step.bytes_consumed)?;
                let c_i64 = step.bytes_consumed as i64;
                self.entry_compressed_bytes_read += c_i64;
                if !length_at_end {
                    self.entry_bytes_remaining -= c_i64;
                }
            }
            self.entry_uncompressed_bytes_read += step.bytes_produced as i64;

            if step.status == LzmaStatus::StreamEnd {
                if !length_at_end && self.entry_bytes_remaining != 0 {
                    return Err(ArchiveError::fatal(
                        ARCHIVE_ERRNO_MISC,
                        "xz premature end of stream",
                    ));
                }
                self.end_of_entry = true;
                return Ok(step.bytes_produced);
            }
            if step.bytes_produced > 0 {
                return Ok(step.bytes_produced);
            }
            if step.bytes_consumed == 0 {
                return Err(ArchiveError::fatal(
                    ARCHIVE_ERRNO_FILE_FORMAT,
                    "Truncated xz file body",
                ));
            }
        }
    }

    fn read_data_ppmd8(
        &mut self,
        ctx: &mut ReadContext<'_>,
        out: &mut Vec<u8>,
    ) -> ArchiveResult<usize> {
        let length_at_end = self.entry.is_length_at_end();

        if !self.decompress_init {
            if !length_at_end && self.entry_bytes_remaining < 2 {
                return Err(ArchiveError::fatal(
                    ARCHIVE_ERRNO_FILE_FORMAT,
                    "Truncated file data in PPMd8 stream",
                ));
            }
            let mut hdr = [0u8; 2];
            self.decrypt.read_header_exact(ctx, &mut hdr)?;
            self.entry_compressed_bytes_read += 2;
            if !length_at_end {
                self.entry_bytes_remaining -= 2;
            }

            let mut adapter = DecryptReadAdapter {
                ctx,
                decrypt: &mut self.decrypt,
                entry_bytes_remaining: &mut self.entry_bytes_remaining,
                entry_compressed_bytes_read: &mut self.entry_compressed_bytes_read,
                length_at_end,
                eof_hit: false,
            };
            let ppmd = Ppmd8::from_zip_header_with_limit(hdr, &mut adapter, DEFAULT_MAX_MEM_SIZE)
                .map_err(|e| {
                ArchiveError::failed(
                    ARCHIVE_ERRNO_FILE_FORMAT,
                    format!("Invalid parameter set in PPMd8 stream: {e}"),
                )
            })?;
            if adapter.eof_hit {
                return Err(ArchiveError::fatal(
                    ARCHIVE_ERRNO_FILE_FORMAT,
                    "Truncated file data in PPMd8 stream",
                ));
            }
            self.decoder = ActiveDecoder::Ppmd8(Box::new(ppmd));
            self.decompress_init = true;
        }

        out.clear();
        out.reserve(STREAM_CHUNK_SIZE);

        let ActiveDecoder::Ppmd8(ref mut ppmd) = self.decoder else {
            unreachable!("ppmd8 decoder initialized");
        };
        let mut adapter = DecryptReadAdapter {
            ctx,
            decrypt: &mut self.decrypt,
            entry_bytes_remaining: &mut self.entry_bytes_remaining,
            entry_compressed_bytes_read: &mut self.entry_compressed_bytes_read,
            length_at_end,
            eof_hit: false,
        };

        while out.len() < STREAM_CHUNK_SIZE {
            match ppmd.decode_symbol(&mut adapter) {
                Ok(Some(byte)) => {
                    if adapter.eof_hit {
                        return Err(ArchiveError::fatal(
                            ARCHIVE_ERRNO_FILE_FORMAT,
                            "Truncated PPMd8 file body",
                        ));
                    }
                    out.push(byte);
                }
                Ok(None) => {
                    self.end_of_entry = true;
                    break;
                }
                Err(e) => {
                    return Err(ArchiveError::fatal(
                        ARCHIVE_ERRNO_FILE_FORMAT,
                        format!("PPMd8 decompression failed: {e}"),
                    ));
                }
            }
        }

        let produced = out.len();
        self.entry_uncompressed_bytes_read += produced as i64;
        Ok(produced)
    }

    // -----------------------------------------------------------------------
    // Main data dispatch (`archive_read_format_zip_read_data`)
    // -----------------------------------------------------------------------

    fn read_data(
        &mut self,
        ctx: &mut ReadContext<'_>,
        buf: &mut Vec<u8>,
    ) -> ArchiveResult<ReadDataStatus> {
        if self.has_encrypted_entries == EncryptionStatus::DontKnow {
            self.has_encrypted_entries = EncryptionStatus::Unencrypted;
        }

        if self.end_of_entry || !self.has_active_entry {
            return Ok(ReadDataStatus::Eof {
                offset: self.entry_uncompressed_bytes_read,
            });
        }
        if (self.entry.mode & AE_IFMT) != AE_IFREG {
            self.end_of_entry = true;
            return Ok(ReadDataStatus::Eof {
                offset: self.entry_uncompressed_bytes_read,
            });
        }

        if self.unconsumed > 0 {
            let u = self.unconsumed;
            self.unconsumed = 0;
            ctx.consume(u as u64)?;
        }

        if self.init_decryption {
            self.has_encrypted_entries = EncryptionStatus::Encrypted;
            if (self.entry.zip_flags & ZIP_STRONG_ENCRYPTED) != 0 {
                self.read_strong_decryption_header(ctx)?;
            } else if self.entry.compression == COMP_WINZIP_AES {
                self.init_winzip_aes_decryption(ctx)?;
            } else {
                self.init_traditional_decryption(ctx)?;
            }
            self.init_decryption = false;
        }

        let start_offset = self.entry_uncompressed_bytes_read;
        if self.entry.compression == COMP_STORE
            && !self.decrypt.is_encrypted()
            && !self.decrypt.has_hmac()
            && !self.entry.is_length_at_end()
            && self.entry_bytes_remaining > 0
        {
            let rem = usize::try_from(self.entry_bytes_remaining).unwrap_or(STREAM_CHUNK_SIZE);
            let want = rem.min(STREAM_CHUNK_SIZE);
            let n = ctx.take_slice(want)?;
            if n == 0 {
                return Err(ArchiveError::fatal(
                    ARCHIVE_ERRNO_FILE_FORMAT,
                    "Truncated ZIP file data",
                ));
            }
            let n_i64 = n as i64;
            self.entry_bytes_remaining -= n_i64;
            self.entry_compressed_bytes_read += n_i64;
            self.entry_uncompressed_bytes_read += n_i64;
            if self.entry.size_is_set()
                && self.entry_uncompressed_bytes_read > self.entry.uncompressed_size
            {
                return Err(ArchiveError::failed(
                    ARCHIVE_ERRNO_MISC,
                    format!(
                        "ZIP uncompressed data is larger than the declared entry size (read at least {}, expected {})",
                        self.entry_uncompressed_bytes_read, self.entry.uncompressed_size
                    ),
                ));
            }
            self.update_crc(&ctx.last_slice()[..n]);
            return Ok(ReadDataStatus::StreamSlice {
                offset: start_offset,
                len: n,
            });
        }

        let produced = match self.entry.compression {
            COMP_STORE => self.read_data_none(ctx, buf)?,
            COMP_DEFLATE => self.read_data_deflate(ctx, buf)?,
            COMP_DEFLATE64 => self.read_data_deflate64(ctx, buf)?,
            COMP_BZIP2 => self.read_data_bzip2(ctx, buf)?,
            COMP_LZMA => self.read_data_lzma(ctx, buf)?,
            COMP_ZSTD => self.read_data_zstd(ctx, buf)?,
            COMP_XZ => self.read_data_xz(ctx, buf)?,
            COMP_PPMD8 => self.read_data_ppmd8(ctx, buf)?,
            other => {
                return Err(ArchiveError::failed(
                    ARCHIVE_ERRNO_FILE_FORMAT,
                    format!(
                        "Unsupported ZIP compression method ({other}: {})",
                        compression_name(other)
                    ),
                ));
            }
        };

        // Fail immediately if uncompressed output exceeds declared entry size.
        if produced > 0
            && self.entry.size_is_set()
            && self.entry_uncompressed_bytes_read > self.entry.uncompressed_size
        {
            return Err(ArchiveError::failed(
                ARCHIVE_ERRNO_MISC,
                format!(
                    "ZIP uncompressed data is larger than the declared entry size (read at least {}, expected {})",
                    self.entry_uncompressed_bytes_read, self.entry.uncompressed_size
                ),
            ));
        }

        if produced > 0 {
            self.update_crc(&buf[..produced]);
        }

        if self.end_of_entry {
            // Verify WinZip AES authentication code before consuming data descriptor.
            if self.decrypt.has_hmac() {
                self.check_authentication_code(ctx)?;
            }

            let local_uncompressed_size =
                if self.entry.is_length_at_end() && self.entry.size_is_set() {
                    Some(self.entry.uncompressed_size)
                } else {
                    None
                };

            self.consume_end_of_file_marker(ctx)?;

            if let Some(expected_local) = local_uncompressed_size {
                if expected_local != self.entry_uncompressed_bytes_read {
                    return Err(ArchiveError::failed(
                        ARCHIVE_ERRNO_MISC,
                        format!(
                            "ZIP uncompressed data is wrong size (read {}, expected {expected_local} from local header)",
                            self.entry_uncompressed_bytes_read
                        ),
                    ));
                }
            }

            let is_ae2 =
                self.entry.aes_extra.vendor == AES_VENDOR_AE_2 && self.decrypt.is_encrypted();
            if !is_ae2 && !self.ignore_crc32 && self.entry.crc32 != self.computed_crc32 {
                return Err(ArchiveError::failed(
                    ARCHIVE_ERRNO_MISC,
                    format!(
                        "ZIP bad CRC: 0x{:x} should be 0x{:x}",
                        self.computed_crc32, self.entry.crc32
                    ),
                ));
            }

            if self.entry.compressed_size != self.entry_compressed_bytes_read {
                return Err(ArchiveError::failed(
                    ARCHIVE_ERRNO_MISC,
                    format!(
                        "ZIP compressed data is wrong size (read {}, expected {})",
                        self.entry_compressed_bytes_read, self.entry.compressed_size
                    ),
                ));
            }

            if self.entry.uncompressed_size != self.entry_uncompressed_bytes_read {
                return Err(ArchiveError::failed(
                    ARCHIVE_ERRNO_MISC,
                    format!(
                        "ZIP uncompressed data is wrong size (read {}, expected {})",
                        self.entry_uncompressed_bytes_read, self.entry.uncompressed_size
                    ),
                ));
            }

            if produced == 0 {
                return Ok(ReadDataStatus::Eof {
                    offset: self.entry_uncompressed_bytes_read,
                });
            }
        }

        Ok(ReadDataStatus::Data {
            offset: start_offset,
            len: produced,
        })
    }

    // -----------------------------------------------------------------------
    // Seekable mode: EOCD, ZIP64 EOCD, Central Directory, Mac metadata
    // -----------------------------------------------------------------------

    fn parse_eocd(&mut self, p: &[u8], current_offset: u64) -> i32 {
        if p.len() < ZIP_EOCD_LEN {
            return 0;
        }
        let disk_num = le16dec(&p[4..6]).unwrap_or(1);
        let cd_disk = le16dec(&p[6..8]).unwrap_or(1);
        let disk_entries = le16dec(&p[8..10]).unwrap_or(0);
        let total_entries = le16dec(&p[10..12]).unwrap_or(1);
        let cd_size = u64::from(le32dec(&p[12..16]).unwrap_or(0));
        let cd_offset = u64::from(le32dec(&p[16..20]).unwrap_or(0));

        if disk_num != 0 || cd_disk != 0 || disk_entries != total_entries {
            return 0;
        }
        let Some(cd_end) = cd_offset.checked_add(cd_size) else {
            return 0;
        };
        if cd_end > current_offset {
            return 0;
        }
        let Ok(cd_off_i64) = i64::try_from(cd_offset) else {
            return 0;
        };
        let Ok(adj_i64) = i64::try_from(current_offset - cd_size) else {
            return 0;
        };

        self.central_directory_offset = cd_off_i64;
        self.central_directory_offset_adjusted = adj_i64;
        32
    }

    fn parse_zip64_eocd(
        &mut self,
        ctx: &mut ReadContext<'_>,
        locator: &[u8],
        locator_offset: u64,
    ) -> ArchiveResult<i32> {
        if locator.len() < ZIP64_LOCATOR_LEN {
            return Ok(0);
        }
        // Central directory must be on disk 0 and archive must be single volume.
        if le32dec(&locator[4..8]) != Some(0) || le32dec(&locator[16..20]) != Some(1) {
            return Ok(0);
        }
        let eocd64_offset = le64dec(&locator[8..16]).unwrap_or(u64::MAX);
        if eocd64_offset > i64::MAX as u64 || eocd64_offset > locator_offset {
            return Ok(0);
        }
        if ctx.seek(eocd64_offset as i64, SeekWhence::Start).is_err() {
            return Ok(0);
        }
        let p = ctx.peek(ZIP64_EOCD_MIN_LEN as usize)?;
        if p.len() < ZIP64_EOCD_MIN_LEN as usize || &p[0..4] != SIG_ZIP64_EOCD {
            return Ok(0);
        }
        let Some(eocd64_size) = le64dec(&p[4..12]).and_then(|v| v.checked_add(12)) else {
            return Ok(0);
        };
        if !(ZIP64_EOCD_MIN_LEN..=ZIP64_EOCD_MAX_LEN).contains(&eocd64_size) {
            return Ok(0);
        }
        let Some(eocd64_end) = eocd64_offset.checked_add(eocd64_size) else {
            return Ok(0);
        };
        if eocd64_end > locator_offset {
            return Ok(0);
        }
        let full = ctx.peek(eocd64_size as usize)?;
        if full.len() < eocd64_size as usize {
            return Ok(0);
        }
        if le32dec(&full[16..20]) != Some(0) || le32dec(&full[20..24]) != Some(0) {
            return Ok(0);
        }
        if le64dec(&full[24..32]) != le64dec(&full[32..40]) {
            return Ok(0);
        }
        let cd_size = le64dec(&full[40..48]).unwrap_or(u64::MAX);
        let cd_offset = le64dec(&full[48..56]).unwrap_or(u64::MAX);
        if cd_size > i64::MAX as u64 || cd_offset > i64::MAX as u64 {
            return Ok(0);
        }
        let Some(cd_end) = cd_offset.checked_add(cd_size) else {
            return Ok(0);
        };
        if cd_end > eocd64_offset {
            return Ok(0);
        }

        self.central_directory_offset = cd_offset as i64;
        self.central_directory_offset_adjusted = cd_offset as i64;
        Ok(32)
    }

    fn slurp_central_directory(&mut self, ctx: &mut ReadContext<'_>) -> ArchiveResult<()> {
        ctx.seek(self.central_directory_offset_adjusted, SeekWhence::Start)
            .map_err(|e| e.with_status(ArchiveStatus::Fatal))?;

        // Scan forward to locate the actual central directory start (handles SFX / prepended data).
        loop {
            let p = ctx.peek(20)?;
            if p.len() < 4 {
                return Err(ArchiveError::fatal(
                    ARCHIVE_ERRNO_FILE_FORMAT,
                    "Truncated ZIP central directory",
                ));
            }
            let mut found = false;
            let mut i = 0usize;
            while i + 4 <= p.len() {
                if &p[i..i + 4] == SIG_CENTRAL_DIR
                    || &p[i..i + 4] == SIG_EOCD
                    || &p[i..i + 4] == SIG_ZIP64_EOCD
                {
                    found = true;
                    break;
                }
                i += 1;
            }
            if i > 0 {
                ctx.consume(i as u64)?;
            }
            if found {
                break;
            }
            if i == 0 {
                return Err(ArchiveError::fatal(
                    ARCHIVE_ERRNO_FILE_FORMAT,
                    "Truncated ZIP central directory",
                ));
            }
        }

        let cur_pos = i64::try_from(ctx.position())
            .map_err(|_| ArchiveError::fatal(ARCHIVE_ERRNO_FILE_FORMAT, "ZIP offset overflow"))?;
        let correction = cur_pos
            .checked_sub(self.central_directory_offset)
            .ok_or_else(|| {
                ArchiveError::fatal(ARCHIVE_ERRNO_FILE_FORMAT, "ZIP offset underflow")
            })?;

        self.cd_entries.clear();
        self.cd_name_arena.clear();
        self.rsrc_map.clear();
        let mut entries: Vec<ZipEntryMeta> = Vec::new();
        let mut cd_count: usize = 0;

        libarchive_core::parse_date::LocalTimeZone::with_local(|tz| -> ArchiveResult<()> {
            loop {
                let sig = ctx.peek(4)?;
                if sig.len() < 4 {
                    return Err(ArchiveError::fatal(
                        ARCHIVE_ERRNO_FILE_FORMAT,
                        "Truncated ZIP central directory",
                    ));
                }
                if &sig[0..4] == SIG_ZIP64_EOCD || &sig[0..4] == SIG_EOCD {
                    break;
                }
                if &sig[0..4] != SIG_CENTRAL_DIR {
                    return Err(ArchiveError::fatal(
                        ARCHIVE_ERRNO_MISC,
                        "Invalid central directory signature",
                    ));
                }

                if cd_count >= MAX_CENTRAL_DIR_ENTRIES {
                    return Err(ArchiveError::fatal(
                        ARCHIVE_ERRNO_FILE_FORMAT,
                        "Too many entries in ZIP central directory",
                    ));
                }
                cd_count += 1;

                let hdr = ctx.peek(ZIP_CDHDR_LEN)?;
                if hdr.len() < ZIP_CDHDR_LEN {
                    return Err(ArchiveError::fatal(
                        ARCHIVE_ERRNO_FILE_FORMAT,
                        "Truncated ZIP central directory",
                    ));
                }

                let mut ze = ZipEntryMeta {
                    flags: LA_FROM_CENTRAL_DIRECTORY,
                    system: hdr[5],
                    zip_flags: le16dec(&hdr[8..10]).unwrap_or(0),
                    compression: le16dec(&hdr[10..12]).unwrap_or(0),
                    mtime: libarchive_core::time::dos_to_unix_with_tz(
                        le32dec(&hdr[12..16]).unwrap_or(0),
                        tz,
                    ),
                    crc32: le32dec(&hdr[16..20]).unwrap_or(0),
                    compressed_size: i64::from(le32dec(&hdr[20..24]).unwrap_or(0)),
                    uncompressed_size: i64::from(le32dec(&hdr[24..28]).unwrap_or(0)),
                    ..ZipEntryMeta::default()
                };
                if (ze.zip_flags & (ZIP_ENCRYPTED | ZIP_STRONG_ENCRYPTED)) != 0 {
                    self.has_encrypted_entries = EncryptionStatus::Encrypted;
                }
                ze.decdat = if (ze.zip_flags & ZIP_LENGTH_AT_END) != 0 {
                    hdr[13]
                } else {
                    hdr[19]
                };

                let filename_length = usize::from(le16dec(&hdr[28..30]).unwrap_or(0));
                let extra_length = usize::from(le16dec(&hdr[30..32]).unwrap_or(0));
                let comment_length = usize::from(le16dec(&hdr[32..34]).unwrap_or(0));
                let ext_attr = le32dec(&hdr[38..42]).unwrap_or(0);
                let raw_loc_off = le32dec(&hdr[42..46]).unwrap_or(0);

                ze.mode = mode_from_external_attrs(ze.system, ext_attr);
                // Keep sentinel 0xFFFF_FFFF untouched until ZIP64 extra field resolves it.
                let loc_was_zip64 = raw_loc_off == 0xffff_ffff;
                ze.local_header_offset = if loc_was_zip64 {
                    0xffff_ffff
                } else {
                    i64::from(raw_loc_off)
                        .checked_add(correction)
                        .ok_or_else(|| {
                            ArchiveError::fatal(
                                ARCHIVE_ERRNO_FILE_FORMAT,
                                "ZIP local header offset overflow",
                            )
                        })?
                };

                ctx.consume(ZIP_CDHDR_LEN as u64)?;

                let var_len = filename_length.checked_add(extra_length).ok_or_else(|| {
                    ArchiveError::fatal(ARCHIVE_ERRNO_FILE_FORMAT, "ZIP header overflow")
                })?;
                let (name, extra) = if var_len > 0 {
                    let p = ctx.peek(var_len)?;
                    if p.len() < var_len {
                        return Err(ArchiveError::fatal(
                            ARCHIVE_ERRNO_FILE_FORMAT,
                            "Truncated ZIP file header",
                        ));
                    }
                    (&p[..filename_length], &p[filename_length..var_len])
                } else {
                    (&[][..], &[][..])
                };

                self.process_extra(None, Some(name), extra, &mut ze)
                    .map_err(|e| e.with_status(ArchiveStatus::Fatal))?;

                if loc_was_zip64 {
                    ze.local_header_offset = ze
                        .local_header_offset
                        .checked_add(correction)
                        .ok_or_else(|| {
                            ArchiveError::fatal(
                                ARCHIVE_ERRNO_FILE_FORMAT,
                                "ZIP64 local header offset overflow",
                            )
                        })?;
                }
                if ze.local_header_offset < 0 {
                    return Err(ArchiveError::fatal(
                        ARCHIVE_ERRNO_FILE_FORMAT,
                        "Negative ZIP local header offset",
                    ));
                }

                if !self.process_mac_extensions {
                    entries.push(ze);
                } else if name.starts_with(b"__MACOSX/") {
                    let base = rsrc_basename(name);
                    if name.last() != Some(&b'/') && !base.starts_with(b"._") {
                        entries.push(ze);
                        self.expose_parent_dirs(name, &mut entries);
                    } else {
                        self.rsrc_map.entry(name.to_vec()).or_insert(ze);
                    }
                } else {
                    if let (Ok(start), Ok(len)) = (
                        u32::try_from(self.cd_name_arena.len()),
                        u32::try_from(name.len()),
                    ) {
                        self.cd_name_arena.extend_from_slice(name);
                        ze.cd_name_start = start;
                        ze.cd_name_len = len;
                    }
                    entries.push(ze);
                }

                let skip_total = (var_len as u64)
                    .checked_add(comment_length as u64)
                    .ok_or_else(|| {
                        ArchiveError::fatal(ARCHIVE_ERRNO_FILE_FORMAT, "ZIP header overflow")
                    })?;
                ctx.consume(skip_total)?;
            }
            Ok(())
        })?;

        if self.rsrc_map.is_empty() {
            self.cd_name_arena.clear();
        }

        // Stable sort + dedup yields entries deduplicated (first per offset) in
        // ascending local_header_offset order, matching libarchive's RB tree semantics.
        entries.sort_by_key(|ze| ze.local_header_offset);
        entries.dedup_by_key(|ze| ze.local_header_offset);
        self.cd_entries = entries;
        self.cd_index = 0;
        self.cd_loaded = true;
        Ok(())
    }

    fn expose_parent_dirs(&mut self, name: &[u8], entries: &mut Vec<ZipEntryMeta>) {
        let mut cur = name;
        while let Some(pos) = cur.iter().rposition(|&b| b == b'/') {
            cur = &cur[..pos];
            // Check both without and with trailing slash in `rsrc_map`.
            let mut key_with_slash = Vec::with_capacity(cur.len() + 1);
            key_with_slash.extend_from_slice(cur);
            key_with_slash.push(b'/');
            if let Some(dir) = self
                .rsrc_map
                .remove(cur)
                .or_else(|| self.rsrc_map.remove(&key_with_slash))
            {
                entries.push(dir);
            } else {
                break;
            }
        }
    }

    fn read_mac_metadata(
        &mut self,
        ctx: &mut ReadContext<'_>,
        entry: &mut ArchiveEntry,
        rsrc: &ZipEntryMeta,
    ) -> ArchiveResult<ArchiveStatus> {
        let saved_offset = ctx.position() as i64;

        match rsrc.compression {
            COMP_STORE => {
                if rsrc.uncompressed_size != rsrc.compressed_size {
                    return Err(ArchiveError::fatal(
                        ARCHIVE_ERRNO_FILE_FORMAT,
                        "Malformed OS X metadata entry: inconsistent size",
                    ));
                }
            }
            COMP_DEFLATE => {}
            other => {
                ctx.set_error(
                    ARCHIVE_ERRNO_FILE_FORMAT,
                    format!(
                        "Unsupported ZIP compression method ({})",
                        compression_name(other)
                    ),
                );
                return Ok(ArchiveStatus::Warn);
            }
        }

        if rsrc.uncompressed_size < 0
            || rsrc.compressed_size < 0
            || (rsrc.uncompressed_size as u64) > ZIP_MAX_METADATA_BYTES
            || (rsrc.compressed_size as u64) > ZIP_MAX_METADATA_BYTES
        {
            ctx.set_error(
                ARCHIVE_ERRNO_FILE_FORMAT,
                format!(
                    "Mac metadata is too large: {} > {} MiB",
                    rsrc.uncompressed_size.max(rsrc.compressed_size),
                    ZIP_MAX_METADATA_BYTES / (1024 * 1024)
                ),
            );
            return Ok(ArchiveStatus::Warn);
        }

        let target_len = rsrc.uncompressed_size as usize;
        let mut metadata = vec![0u8; target_len];

        ctx.seek(rsrc.local_header_offset, SeekWhence::Start)?;
        let hdr = ctx.peek(ZIP_LOCHDR_LEN)?;
        if hdr.len() < ZIP_LOCHDR_LEN || &hdr[0..4] != SIG_LOCAL_HEADER {
            let _ = ctx.seek(saved_offset, SeekWhence::Start);
            ctx.set_error(ARCHIVE_ERRNO_FILE_FORMAT, "Truncated ZIP file header");
            return Ok(ArchiveStatus::Warn);
        }
        let fn_len = usize::from(le16dec(&hdr[26..28]).unwrap_or(0));
        let ex_len = usize::from(le16dec(&hdr[28..30]).unwrap_or(0));
        ctx.consume((ZIP_LOCHDR_LEN + fn_len + ex_len) as u64)?;

        let mut remaining_in = rsrc.compressed_size as usize;
        let mut written = 0usize;
        let mut ret = ArchiveStatus::Ok;

        if rsrc.compression == COMP_STORE {
            while written < target_len && remaining_in > 0 {
                let p = ctx.peek(1)?;
                if p.is_empty() {
                    ctx.set_error(ARCHIVE_ERRNO_FILE_FORMAT, "Truncated ZIP file header");
                    ret = ArchiveStatus::Warn;
                    break;
                }
                let take = p.len().min(remaining_in).min(target_len - written);
                metadata[written..written + take].copy_from_slice(&p[..take]);
                ctx.consume(take as u64)?;
                written += take;
                remaining_in -= take;
            }
        } else {
            let mut inflate = InflateState::new_raw();
            loop {
                let raw = if remaining_in > 0 { ctx.peek(1)? } else { &[] };
                let avail = raw.len().min(remaining_in);
                let step =
                    inflate.decompress(&raw[..avail], &mut metadata[written..], avail == 0)?;
                if step.consumed > 0 {
                    ctx.consume(step.consumed as u64)?;
                    remaining_in -= step.consumed;
                }
                written += step.produced;
                if step.finished || written >= target_len {
                    break;
                }
                if step.consumed == 0 && step.produced == 0 {
                    ctx.set_error(ARCHIVE_ERRNO_FILE_FORMAT, "Truncated ZIP file header");
                    ret = ArchiveStatus::Warn;
                    break;
                }
            }
        }

        if ret == ArchiveStatus::Ok {
            entry.copy_mac_metadata(Some(&metadata[..written]));
        }
        ctx.seek(saved_offset, SeekWhence::Start)?;
        Ok(ret)
    }
}

fn mode_from_external_attrs(system: u8, external_attributes: u32) -> u32 {
    if system == 3 {
        // Unix: upper 16 bits are POSIX st_mode.
        external_attributes >> 16
    } else if system == 0 {
        // MS-DOS: bit 4 = directory, bit 0 = read-only.
        let mut mode = if (external_attributes & 0x10) != 0 {
            AE_IFDIR | 0o775
        } else {
            AE_IFREG | 0o664
        };
        if (external_attributes & 0x01) != 0 {
            mode &= !0o222;
        }
        mode
    } else {
        0
    }
}

fn rsrc_basename_offset(name: &[u8]) -> usize {
    name.iter()
        .rposition(|&b| b == b'/')
        .map_or(0, |pos| pos + 1)
}

fn rsrc_basename(name: &[u8]) -> &[u8] {
    &name[rsrc_basename_offset(name)..]
}

// ---------------------------------------------------------------------------
// Streamable ZIP ReadFormat (`archive_read_support_format_zip_streamable`)
// ---------------------------------------------------------------------------

/// Streaming ZIP / ZIP64 [`ReadFormat`] that reads local file headers in a
/// single forward pass without seeking (bid `29`).
pub struct ZipStreamableReadFormat {
    core: ZipCore,
}

impl Default for ZipStreamableReadFormat {
    fn default() -> Self {
        Self::new()
    }
}

impl ZipStreamableReadFormat {
    /// Construct a new streaming ZIP format reader.
    #[must_use]
    pub fn new() -> Self {
        Self {
            core: ZipCore::new(false),
        }
    }
}

impl ReadFormat for ZipStreamableReadFormat {
    fn name(&self) -> &str {
        "zip"
    }

    fn registration_id(&self) -> &str {
        "zip-streamable"
    }

    fn bid(&mut self, ctx: &mut ReadContext<'_>, _best_bid: i32) -> ArchiveResult<i32> {
        let h = ctx.peek(4)?;
        if h.len() < 4 {
            return Ok(-1);
        }
        if h[0] == b'P' && h[1] == b'K' {
            match (h[2], h[3]) {
                (1, 2) | (3, 4) | (5, 6) | (6, 6) | (7, 8) | (b'0', b'0') => return Ok(29),
                _ => {}
            }
        }
        Ok(0)
    }

    fn set_option(&mut self, key: &str, value: Option<&str>) -> ArchiveResult<OptionOutcome> {
        self.core.set_option(key, value)
    }

    fn read_header(
        &mut self,
        ctx: &mut ReadContext<'_>,
        entry: &mut ArchiveEntry,
    ) -> ArchiveResult<ArchiveStatus> {
        ctx.set_format_code(FormatCode::ZIP);
        if ctx.format_name().is_none() {
            ctx.set_format_name(Some(Cow::Borrowed("ZIP")));
        }

        if self.core.has_encrypted_entries == EncryptionStatus::DontKnow {
            self.core.has_encrypted_entries = EncryptionStatus::Unencrypted;
        }

        self.core.reset_entry_decoders();
        ctx.reset_passphrase();

        if self.core.unconsumed > 0 {
            let u = self.core.unconsumed;
            self.core.unconsumed = 0;
            ctx.consume(u as u64)?;
        }

        // Scan forward for the next Local File Header or Central Directory / EOCD.
        loop {
            let p = ctx.peek(4)?;
            if p.len() < 4 {
                return Err(ArchiveError::fatal(
                    ARCHIVE_ERRNO_FILE_FORMAT,
                    "Truncated ZIP file header",
                ));
            }
            let mut skipped = 0usize;
            while skipped + 4 <= p.len() {
                if p[skipped] == b'P' && p[skipped + 1] == b'K' {
                    let b2 = p[skipped + 2];
                    let b3 = p[skipped + 3];
                    if b2 == 3 && b3 == 4 {
                        if skipped > 0 {
                            ctx.consume(skipped as u64)?;
                        }
                        return self.core.read_local_file_header(
                            ctx,
                            entry,
                            ZipEntryMeta::default(),
                        );
                    }
                    if (b2 == 1 && b3 == 2) || (b2 == 5 && b3 == 6) || (b2 == 6 && b3 == 6) {
                        return Ok(ArchiveStatus::Eof);
                    }
                }
                skipped += 1;
            }
            if skipped == 0 {
                return Err(ArchiveError::fatal(
                    ARCHIVE_ERRNO_FILE_FORMAT,
                    "Truncated ZIP file header",
                ));
            }
            ctx.consume(skipped as u64)?;
        }
    }

    fn read_data(
        &mut self,
        ctx: &mut ReadContext<'_>,
        buf: &mut Vec<u8>,
    ) -> ArchiveResult<ReadDataStatus> {
        self.core.read_data(ctx, buf)
    }

    fn read_data_skip(&mut self, ctx: &mut ReadContext<'_>) -> ArchiveResult<ArchiveStatus> {
        if self.core.unconsumed > 0 {
            let u = self.core.unconsumed;
            self.core.unconsumed = 0;
            ctx.consume(u as u64)?;
        }
        if self.core.end_of_entry || !self.core.has_active_entry {
            return Ok(ArchiveStatus::Ok);
        }
        if !self.core.entry.is_length_at_end() {
            if self.core.entry_bytes_remaining > 0 {
                let rem = self.core.entry_bytes_remaining as u64;
                self.core.entry_bytes_remaining = 0;
                ctx.skip(rem)?;
            }
            self.core.end_of_entry = true;
            return Ok(ArchiveStatus::Ok);
        }

        // Streaming entry with unknown length: decode to locate data descriptor.
        let mut scratch = Vec::new();
        while !self.core.end_of_entry {
            match self.core.read_data(ctx, &mut scratch)? {
                ReadDataStatus::Data { .. } | ReadDataStatus::StreamSlice { .. } => continue,
                ReadDataStatus::Warn { .. } => return Ok(ArchiveStatus::Warn),
                ReadDataStatus::Eof { .. } => return Ok(ArchiveStatus::Ok),
            }
        }
        Ok(ArchiveStatus::Ok)
    }

    fn capabilities(&self) -> ReadFormatCaps {
        ReadFormatCaps::ENCRYPT_DATA | ReadFormatCaps::ENCRYPT_METADATA
    }

    fn has_encrypted_entries(&self) -> EncryptionStatus {
        self.core.has_encrypted_entries
    }

    fn cleanup(&mut self) -> ArchiveResult<()> {
        self.core.cleanup();
        Ok(())
    }
}

/// Stateless factory for [`ZipStreamableReadFormat`].
#[derive(Debug, Default, Clone, Copy)]
pub struct ZipStreamableReadFormatFactory;

impl ReadFormatFactory for ZipStreamableReadFormatFactory {
    fn name(&self) -> &'static str {
        "zip"
    }

    fn format_code(&self) -> FormatCode {
        FormatCode::ZIP
    }

    fn create(&self) -> Box<dyn ReadFormat> {
        Box::new(ZipStreamableReadFormat::new())
    }

    fn handler_key(&self) -> Option<(std::any::TypeId, &'static str)> {
        Some((
            std::any::TypeId::of::<ZipStreamableReadFormat>(),
            "zip-streamable",
        ))
    }

    fn stateless_bid(
        &self,
        ctx: &mut ReadContext<'_>,
        _best_bid: i32,
    ) -> ArchiveResult<Option<i32>> {
        let h = ctx.peek(4)?;
        if h.len() < 4 {
            return Ok(Some(-1));
        }
        if h[0] == b'P' && h[1] == b'K' {
            match (h[2], h[3]) {
                (1, 2) | (3, 4) | (5, 6) | (6, 6) | (7, 8) | (b'0', b'0') => return Ok(Some(29)),
                _ => {}
            }
        }
        Ok(Some(0))
    }
}

// ---------------------------------------------------------------------------
// Seekable ZIP ReadFormat (`archive_read_support_format_zip_seekable`)
// ---------------------------------------------------------------------------

/// Seekable ZIP / ZIP64 [`ReadFormat`] that parses the End of Central Directory
/// and Central Directory first (bid `32`), supporting POSIX permissions,
/// symlinks, ZIP64 offsets, prepended SFX stubs, and Mac OS AppleDouble
/// resource forks (`__MACOSX/._*`).
pub struct ZipSeekableReadFormat {
    core: ZipCore,
}

impl Default for ZipSeekableReadFormat {
    fn default() -> Self {
        Self::new()
    }
}

impl ZipSeekableReadFormat {
    /// Construct a new seekable ZIP format reader.
    #[must_use]
    pub fn new() -> Self {
        Self {
            core: ZipCore::new(cfg!(target_os = "macos")),
        }
    }
}

impl ReadFormat for ZipSeekableReadFormat {
    fn name(&self) -> &str {
        "zip"
    }

    fn registration_id(&self) -> &str {
        "zip-seekable"
    }

    fn bid(&mut self, ctx: &mut ReadContext<'_>, best_bid: i32) -> ArchiveResult<i32> {
        if best_bid > 32 {
            return Ok(-1);
        }
        if !ctx.can_seek() {
            return Ok(0);
        }
        let Ok(file_size) = ctx.seek(0, SeekWhence::End) else {
            return Ok(0);
        };
        if file_size < ZIP_EOCD_LEN as u64 {
            return Ok(0);
        }

        let tail = file_size.min(ZIP_EOCD_SEARCH_MAX);
        let Ok(current_offset) = ctx.seek(-(tail as i64), SeekWhence::End) else {
            return Ok(0);
        };
        let tail_usize = tail as usize;

        // Reverse scan for EOCD (`PK\x05\x06`), inclusive of index 0 for minimal 22-byte ZIPs.
        let mut i = tail_usize - ZIP_EOCD_LEN;
        loop {
            let h_peek = ctx.peek(tail_usize)?;
            if h_peek.len() < tail_usize {
                return Ok(0);
            }
            let window = &h_peek[..tail_usize];
            let (loc_off, loc_buf, mut score) = loop {
                if &window[i..i + 4] == SIG_EOCD {
                    let eocd_off = current_offset + (i as u64);
                    let score = self.core.parse_eocd(&window[i..], eocd_off);
                    if i >= ZIP64_LOCATOR_LEN
                        && &window[i - ZIP64_LOCATOR_LEN..i - ZIP64_LOCATOR_LEN + 4]
                            == SIG_ZIP64_LOCATOR
                    {
                        let mut loc_buf = [0u8; ZIP64_LOCATOR_LEN];
                        loc_buf.copy_from_slice(&window[i - ZIP64_LOCATOR_LEN..i]);
                        let loc_off = eocd_off - (ZIP64_LOCATOR_LEN as u64);
                        break (loc_off, loc_buf, score);
                    }
                    if score > 0 {
                        return Ok(score);
                    }
                }
                if i == 0 {
                    return Ok(0);
                }
                i -= 1;
            };

            let score64 = self.core.parse_zip64_eocd(ctx, &loc_buf, loc_off)?;
            if score64 > score {
                score = score64;
            }
            if score > 0 {
                return Ok(score);
            }
            if i == 0 {
                return Ok(0);
            }
            i -= 1;
            if ctx.seek(-(tail as i64), SeekWhence::End).is_err() {
                return Ok(0);
            }
        }
    }

    fn set_option(&mut self, key: &str, value: Option<&str>) -> ArchiveResult<OptionOutcome> {
        self.core.set_option(key, value)
    }

    fn read_header(
        &mut self,
        ctx: &mut ReadContext<'_>,
        entry: &mut ArchiveEntry,
    ) -> ArchiveResult<ArchiveStatus> {
        if self.core.has_encrypted_entries == EncryptionStatus::DontKnow {
            self.core.has_encrypted_entries = EncryptionStatus::Unencrypted;
        }
        ctx.set_format_code(FormatCode::ZIP);
        if ctx.format_name().is_none() {
            ctx.set_format_name(Some(Cow::Borrowed("ZIP")));
        }

        if !self.core.cd_loaded {
            self.core.slurp_central_directory(ctx)?;
        }

        if self.core.cd_index >= self.core.cd_entries.len() {
            return Ok(ArchiveStatus::Eof);
        }

        let ze = self.core.cd_entries[self.core.cd_index];
        self.core.cd_index += 1;

        let rsrc = if !self.core.rsrc_map.is_empty() && ze.cd_name_len > 0 {
            let start = ze.cd_name_start as usize;
            let end = start + (ze.cd_name_len as usize);
            let name = &self.core.cd_name_arena[start..end];
            let trimmed = if name.last() == Some(&b'/') {
                &name[..name.len() - 1]
            } else {
                name
            };
            let base_off = rsrc_basename_offset(trimmed);
            let mut rsrc_key = Vec::with_capacity(9 + trimmed.len() + 2);
            rsrc_key.extend_from_slice(b"__MACOSX/");
            rsrc_key.extend_from_slice(&trimmed[..base_off]);
            rsrc_key.extend_from_slice(b"._");
            rsrc_key.extend_from_slice(&trimmed[base_off..]);
            self.core.rsrc_map.get(&rsrc_key).copied()
        } else {
            None
        };

        self.core.reset_entry_decoders();
        ctx.reset_passphrase();

        let cur_offset = ctx.position() as i64;
        if cur_offset < ze.local_header_offset {
            let delta = (ze.local_header_offset - cur_offset) as u64;
            if delta <= 64 * 1024 {
                ctx.consume(delta)?;
            } else {
                ctx.seek(ze.local_header_offset, SeekWhence::Start)?;
            }
        } else if cur_offset != ze.local_header_offset {
            ctx.seek(ze.local_header_offset, SeekWhence::Start)?;
        }

        self.core.unconsumed = 0;
        let mut ret = self.core.read_local_file_header(ctx, entry, ze)?;
        if let Some(ref rsrc_entry) = rsrc {
            let ret2 = self.core.read_mac_metadata(ctx, entry, rsrc_entry)?;
            if ret2 < ret {
                ret = ret2;
            }
        }
        Ok(ret)
    }

    fn read_data(
        &mut self,
        ctx: &mut ReadContext<'_>,
        buf: &mut Vec<u8>,
    ) -> ArchiveResult<ReadDataStatus> {
        self.core.read_data(ctx, buf)
    }

    fn read_data_skip(&mut self, _ctx: &mut ReadContext<'_>) -> ArchiveResult<ArchiveStatus> {
        self.core.unconsumed = 0;
        self.core.end_of_entry = true;
        Ok(ArchiveStatus::Ok)
    }

    fn capabilities(&self) -> ReadFormatCaps {
        ReadFormatCaps::ENCRYPT_DATA | ReadFormatCaps::ENCRYPT_METADATA
    }

    fn has_encrypted_entries(&self) -> EncryptionStatus {
        self.core.has_encrypted_entries
    }

    fn cleanup(&mut self) -> ArchiveResult<()> {
        self.core.cleanup();
        Ok(())
    }
}

/// Stateless factory for [`ZipSeekableReadFormat`].
#[derive(Debug, Default, Clone, Copy)]
pub struct ZipSeekableReadFormatFactory;

impl ReadFormatFactory for ZipSeekableReadFormatFactory {
    fn name(&self) -> &'static str {
        "zip"
    }

    fn format_code(&self) -> FormatCode {
        FormatCode::ZIP
    }

    fn create(&self) -> Box<dyn ReadFormat> {
        Box::new(ZipSeekableReadFormat::new())
    }

    fn handler_key(&self) -> Option<(std::any::TypeId, &'static str)> {
        Some((
            std::any::TypeId::of::<ZipSeekableReadFormat>(),
            "zip-seekable",
        ))
    }

    fn stateless_bid(
        &self,
        ctx: &mut ReadContext<'_>,
        best_bid: i32,
    ) -> ArchiveResult<Option<i32>> {
        if best_bid > 32 {
            return Ok(Some(-1));
        }
        if !ctx.can_seek() {
            return Ok(Some(0));
        }
        Ok(None)
    }
}

// ---------------------------------------------------------------------------
// Convenience registration helpers (matching archive_read_support_format_zip*)
// ---------------------------------------------------------------------------

/// Register both streaming and seekable ZIP / ZIP64 readers on `reader`
/// (`archive_read_support_format_zip`).
pub fn support_format_zip(reader: &mut ArchiveReader<'_>) -> ArchiveResult<ArchiveStatus> {
    reader.register_format(Box::new(ZipStreamableReadFormat::new()))?;
    reader.register_format(Box::new(ZipSeekableReadFormat::new()))
}

/// Register only the streaming ZIP / ZIP64 reader on `reader`
/// (`archive_read_support_format_zip_streamable`).
pub fn support_format_zip_streamable(
    reader: &mut ArchiveReader<'_>,
) -> ArchiveResult<ArchiveStatus> {
    reader.register_format(Box::new(ZipStreamableReadFormat::new()))
}

/// Register only the seekable ZIP / ZIP64 reader on `reader`
/// (`archive_read_support_format_zip_seekable`).
pub fn support_format_zip_seekable(reader: &mut ArchiveReader<'_>) -> ArchiveResult<ArchiveStatus> {
    reader.register_format(Box::new(ZipSeekableReadFormat::new()))
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use libarchive_core::endian::{le16enc, le32enc, le64enc};
    use libarchive_core::time::unix_to_ntfs;
    use libarchive_crypto::crc32::crc32;
    use libarchive_crypto::cryptor::{AesCtr, WinZipAesKeys, WinZipAesStrength, ZipCrypto};
    use libarchive_crypto::hmac::HmacSha1;
    use libarchive_engine::read::ArchiveReader;
    use libarchive_engine::read_open::MemoryReadSource;
    use libarchive_entry::entry::{AE_IFDIR, AE_IFLNK, AE_IFREG};
    use libarchive_filters::bzip2::bzip2_compress;
    use libarchive_filters::gzip::deflate_raw;
    use libarchive_filters::none::IoReadSource;
    use libarchive_filters::traits::WriteFilter;
    use libarchive_filters::xz::{compress_raw_lzma1, XzWriteFilter};
    use libarchive_filters::zstd::compress_zstd;

    use super::*;

    /// Test ZIP entry descriptor for building synthetic ZIP / ZIP64 archives.
    struct TestZipEntry {
        name: Vec<u8>,
        method: u16,
        flags: u16,
        dos_time: u32,
        crc: u32,
        comp_data: Vec<u8>,
        uncomp_size: u64,
        system: u8,
        ext_attr: u32,
        local_extra: Vec<u8>,
        cd_extra: Vec<u8>,
        use_data_descriptor: bool,
        descriptor_with_sig: bool,
        descriptor_zip64: bool,
        force_zip64: bool,
        override_local_crc: Option<u32>,
        override_local_comp: Option<u32>,
        override_local_uncomp: Option<u32>,
    }

    impl TestZipEntry {
        fn stored(name: &[u8], payload: &[u8]) -> Self {
            Self {
                name: name.to_vec(),
                method: COMP_STORE,
                flags: ZIP_UTF8_NAME,
                dos_time: 0x5841_0000, // 2024-02-01 00:00:00
                crc: crc32(payload),
                comp_data: payload.to_vec(),
                uncomp_size: payload.len() as u64,
                system: 3, // Unix
                ext_attr: (AE_IFREG | 0o644) << 16,
                local_extra: Vec::new(),
                cd_extra: Vec::new(),
                use_data_descriptor: false,
                descriptor_with_sig: true,
                descriptor_zip64: false,
                force_zip64: false,
                override_local_crc: None,
                override_local_comp: None,
                override_local_uncomp: None,
            }
        }
    }

    fn build_zip(entries: &[TestZipEntry], write_zip64_eocd: bool) -> Vec<u8> {
        let mut out = Vec::new();
        let mut offsets = Vec::with_capacity(entries.len());

        for e in entries {
            let loc_off = out.len() as u64;
            offsets.push(loc_off);

            let mut flags = e.flags;
            if e.use_data_descriptor {
                flags |= ZIP_LENGTH_AT_END;
            }
            let comp_len = e.comp_data.len() as u64;
            let mut loc_extra = e.local_extra.clone();
            let (loc_comp32, loc_uncomp32) = if e.use_data_descriptor {
                (
                    e.override_local_comp.unwrap_or(0),
                    e.override_local_uncomp.unwrap_or(0),
                )
            } else if e.force_zip64 || comp_len >= 0xffff_ffff || e.uncomp_size >= 0xffff_ffff {
                let mut z64 = [0u8; 20];
                le16enc(&mut z64[0..2], 0x0001);
                le16enc(&mut z64[2..4], 16);
                le64enc(&mut z64[4..12], e.uncomp_size);
                le64enc(&mut z64[12..20], comp_len);
                loc_extra.extend_from_slice(&z64);
                (0xffff_ffff, 0xffff_ffff)
            } else {
                (
                    e.override_local_comp.unwrap_or(comp_len as u32),
                    e.override_local_uncomp.unwrap_or(e.uncomp_size as u32),
                )
            };
            let loc_crc = if e.use_data_descriptor {
                e.override_local_crc.unwrap_or(0)
            } else {
                e.override_local_crc.unwrap_or(e.crc)
            };

            let mut hdr = [0u8; 30];
            hdr[0..4].copy_from_slice(SIG_LOCAL_HEADER);
            hdr[4] = if e.force_zip64 { 45 } else { 20 };
            hdr[5] = e.system;
            le16enc(&mut hdr[6..8], flags);
            le16enc(&mut hdr[8..10], e.method);
            le32enc(&mut hdr[10..14], e.dos_time);
            le32enc(&mut hdr[14..18], loc_crc);
            le32enc(&mut hdr[18..22], loc_comp32);
            le32enc(&mut hdr[22..26], loc_uncomp32);
            le16enc(&mut hdr[26..28], e.name.len() as u16);
            le16enc(&mut hdr[28..30], loc_extra.len() as u16);

            out.extend_from_slice(&hdr);
            out.extend_from_slice(&e.name);
            out.extend_from_slice(&loc_extra);
            out.extend_from_slice(&e.comp_data);

            if e.use_data_descriptor {
                if e.descriptor_with_sig {
                    out.extend_from_slice(SIG_DATA_DESC);
                }
                out.extend_from_slice(&e.crc.to_le_bytes());
                if e.descriptor_zip64 {
                    out.extend_from_slice(&comp_len.to_le_bytes());
                    out.extend_from_slice(&e.uncomp_size.to_le_bytes());
                } else {
                    out.extend_from_slice(&(comp_len as u32).to_le_bytes());
                    out.extend_from_slice(&(e.uncomp_size as u32).to_le_bytes());
                }
            }
        }

        let cd_offset = out.len() as u64;
        for (e, &loc_off) in entries.iter().zip(offsets.iter()) {
            let mut flags = e.flags;
            if e.use_data_descriptor {
                flags |= ZIP_LENGTH_AT_END;
            }
            let comp_len = e.comp_data.len() as u64;
            let mut cd_extra = e.cd_extra.clone();
            let (cd_comp32, cd_uncomp32, cd_off32) =
                if e.force_zip64 || comp_len >= 0xffff_ffff || e.uncomp_size >= 0xffff_ffff {
                    let mut z64 = [0u8; 28];
                    le16enc(&mut z64[0..2], 0x0001);
                    le16enc(&mut z64[2..4], 24);
                    le64enc(&mut z64[4..12], e.uncomp_size);
                    le64enc(&mut z64[12..20], comp_len);
                    le64enc(&mut z64[20..28], loc_off);
                    cd_extra.extend_from_slice(&z64);
                    (0xffff_ffff, 0xffff_ffff, 0xffff_ffff)
                } else {
                    (comp_len as u32, e.uncomp_size as u32, loc_off as u32)
                };

            let mut cd = [0u8; 46];
            cd[0..4].copy_from_slice(SIG_CENTRAL_DIR);
            cd[4] = if e.force_zip64 { 45 } else { 20 };
            cd[5] = e.system;
            le16enc(&mut cd[6..8], if e.force_zip64 { 45 } else { 20 });
            le16enc(&mut cd[8..10], flags);
            le16enc(&mut cd[10..12], e.method);
            le32enc(&mut cd[12..16], e.dos_time);
            le32enc(&mut cd[16..20], e.crc);
            le32enc(&mut cd[20..24], cd_comp32);
            le32enc(&mut cd[24..28], cd_uncomp32);
            le16enc(&mut cd[28..30], e.name.len() as u16);
            le16enc(&mut cd[30..32], cd_extra.len() as u16);
            le16enc(&mut cd[32..34], 0); // comment len
            le16enc(&mut cd[34..36], 0); // disk start
            le16enc(&mut cd[36..38], 0); // internal attr
            le32enc(&mut cd[38..42], e.ext_attr);
            le32enc(&mut cd[42..46], cd_off32);

            out.extend_from_slice(&cd);
            out.extend_from_slice(&e.name);
            out.extend_from_slice(&cd_extra);
        }
        let cd_size = (out.len() as u64) - cd_offset;

        if write_zip64_eocd {
            let eocd64_off = out.len() as u64;
            let mut eocd64 = [0u8; 56];
            eocd64[0..4].copy_from_slice(SIG_ZIP64_EOCD);
            le64enc(&mut eocd64[4..12], 44);
            le16enc(&mut eocd64[12..14], 45);
            le16enc(&mut eocd64[14..16], 45);
            le32enc(&mut eocd64[16..20], 0);
            le32enc(&mut eocd64[20..24], 0);
            le64enc(&mut eocd64[24..32], entries.len() as u64);
            le64enc(&mut eocd64[32..40], entries.len() as u64);
            le64enc(&mut eocd64[40..48], cd_size);
            le64enc(&mut eocd64[48..56], cd_offset);
            out.extend_from_slice(&eocd64);

            let mut loc = [0u8; 20];
            loc[0..4].copy_from_slice(SIG_ZIP64_LOCATOR);
            le32enc(&mut loc[4..8], 0);
            le64enc(&mut loc[8..16], eocd64_off);
            le32enc(&mut loc[16..20], 1);
            out.extend_from_slice(&loc);
        }

        let mut eocd = [0u8; 22];
        eocd[0..4].copy_from_slice(SIG_EOCD);
        le16enc(&mut eocd[4..6], 0);
        le16enc(&mut eocd[6..8], 0);
        let cnt16 = if write_zip64_eocd {
            0xffff
        } else {
            entries.len() as u16
        };
        le16enc(&mut eocd[8..10], cnt16);
        le16enc(&mut eocd[10..12], cnt16);
        le32enc(
            &mut eocd[12..16],
            if write_zip64_eocd {
                0xffff_ffff
            } else {
                cd_size as u32
            },
        );
        le32enc(
            &mut eocd[16..20],
            if write_zip64_eocd {
                0xffff_ffff
            } else {
                cd_offset as u32
            },
        );
        le16enc(&mut eocd[20..22], 0);
        out.extend_from_slice(&eocd);
        out
    }

    fn read_all_entries(
        archive_bytes: &[u8],
        seekable: bool,
        options: Option<&str>,
        passphrases: &[&str],
    ) -> ArchiveResult<Vec<(ArchiveEntry, Vec<u8>, String)>> {
        let mut reader = ArchiveReader::new();
        support_format_zip(&mut reader)?;
        if let Some(opts) = options {
            reader.set_options(Some(opts))?;
        }
        for &pw in passphrases {
            reader.add_passphrase(pw)?;
        }
        if seekable {
            reader.open_source(Box::new(MemoryReadSource::new(archive_bytes)))?;
        } else {
            reader.open_source(Box::new(IoReadSource::new(Cursor::new(archive_bytes))))?;
        }
        let mut results = Vec::new();
        while let Some((entry, _status)) = reader.next_header()? {
            let fmt_name = reader.format_name().unwrap_or("").to_owned();
            let mut data = Vec::new();
            let mut buf = [0u8; 4096];
            loop {
                let n = reader.read_data(&mut buf)?;
                if n == 0 {
                    break;
                }
                data.extend_from_slice(&buf[..n]);
            }
            results.push((entry, data, fmt_name));
        }
        Ok(results)
    }

    fn make_deflate64_payload() -> (Vec<u8>, Vec<u8>) {
        // Real Deflate64 stream using 64 KiB distance (code 30) and symbol 285 (16 extra bits).
        struct Bw {
            bytes: Vec<u8>,
            cur: u64,
            cnt: u32,
        }
        impl Bw {
            fn push(&mut self, val: u32, n: u32) {
                self.cur |= u64::from(val) << self.cnt;
                self.cnt += n;
                while self.cnt >= 8 {
                    self.bytes.push((self.cur & 0xff) as u8);
                    self.cur >>= 8;
                    self.cnt -= 8;
                }
            }
            fn rev(mut v: u32, bits: u32) -> u32 {
                let mut o = 0;
                for _ in 0..bits {
                    o = (o << 1) | (v & 1);
                    v >>= 1;
                }
                o
            }
            fn push_lit(&mut self, sym: u16) {
                let (c, b) = match sym {
                    0..=143 => (0x30 + u32::from(sym), 8),
                    144..=255 => (0x190 + u32::from(sym - 144), 9),
                    256..=279 => (u32::from(sym - 256), 7),
                    _ => (0xc0 + u32::from(sym - 280), 8),
                };
                self.push(Self::rev(c, b), b);
            }
            fn push_dist(&mut self, sym: u16) {
                self.push(Self::rev(u32::from(sym), 5), 5);
            }
        }
        let mut expected = Vec::new();
        let mut bw = Bw {
            bytes: Vec::new(),
            cur: 0,
            cnt: 0,
        };
        let block1: Vec<u8> = (0..40_000usize).map(|i| ((i * 29) & 0xff) as u8).collect();
        bw.push(0, 1);
        bw.push(0, 2);
        let pad = (8 - bw.cnt) % 8;
        bw.push(0, pad);
        let l = block1.len() as u16;
        bw.bytes.extend_from_slice(&l.to_le_bytes());
        bw.bytes.extend_from_slice(&(!l).to_le_bytes());
        bw.bytes.extend_from_slice(&block1);
        expected.extend_from_slice(&block1);

        bw.push(1, 1);
        bw.push(1, 2);
        bw.push_lit(285);
        bw.push(500 - 3, 16);
        bw.push_dist(30);
        bw.push(35_000 - 32_769, 14);
        for _ in 0..500 {
            let b = expected[expected.len() - 35_000];
            expected.push(b);
        }
        bw.push_lit(256);
        if bw.cnt > 0 {
            bw.bytes.push((bw.cur & 0xff) as u8);
        }
        (expected, bw.bytes)
    }

    fn compress_xz_bytes(input: &[u8]) -> Vec<u8> {
        let mut filter = XzWriteFilter::new().with_compression_level(0);
        let mut sink = libarchive_filters::none::VecWriteSink::new();
        filter.open(&mut sink).unwrap();
        filter.write(input, &mut sink).unwrap();
        filter.finish(&mut sink).unwrap();
        sink.into_inner()
    }

    #[test]
    fn reads_all_eight_compression_methods_seekable_and_streamable() {
        let store_plain = b"Stored entry payload 0123456789!".repeat(20);
        let deflate_plain = b"Deflate entry payload with repetition! ".repeat(200);
        let (d64_plain, d64_comp) = make_deflate64_payload();
        let bz2_plain = b"Bzip2 inside ZIPx test data! ".repeat(250);
        let lzma_plain = b"LZMA1 inside ZIPx test data! ".repeat(250);
        let zstd_plain = b"Zstandard inside ZIPx test data! ".repeat(250);
        let xz_plain = b"XZ inside ZIPx test data! ".repeat(250);

        // Method 14 LZMA1: 2-byte version + 2-byte prop size (5) + 5-byte props + raw stream.
        let (lzma_raw, lzma_props) = compress_raw_lzma1(&lzma_plain, 0, true).unwrap();
        let mut lzma_zipx = vec![0x09, 0x14, 0x05, 0x00];
        lzma_zipx.extend_from_slice(&lzma_props);
        lzma_zipx.extend_from_slice(&lzma_raw);

        // Method 98 PPMd8: C-libarchive verified vector (order 6 -> 5, 1 MiB -> 0, restart -> 0).
        let ppmd_plain = b"Hello, PPMd8 ZIP method 98! Hello, PPMd8 ZIP method 98!".to_vec();
        let mut ppmd_zipx = 5u16.to_le_bytes().to_vec();
        ppmd_zipx.extend_from_slice(&[
            0x48, 0x1f, 0x4b, 0xec, 0xd7, 0x48, 0x6a, 0x69, 0x3b, 0xa7, 0x9f, 0xf6, 0x81, 0x17,
            0xf4, 0xe3, 0x98, 0x5d, 0x8e, 0xab, 0x51, 0xcd, 0x25, 0x3d, 0xb1, 0x2a, 0x85, 0xca,
            0xf8, 0xe1, 0x5f, 0x26, 0x00,
        ]);

        let entries = vec![
            TestZipEntry::stored(b"0_store.txt", &store_plain),
            TestZipEntry {
                method: COMP_DEFLATE,
                comp_data: deflate_raw(&deflate_plain, 6).unwrap(),
                ..TestZipEntry::stored(b"1_deflate.txt", &deflate_plain)
            },
            TestZipEntry {
                method: COMP_DEFLATE64,
                comp_data: d64_comp,
                ..TestZipEntry::stored(b"2_deflate64.bin", &d64_plain)
            },
            TestZipEntry {
                method: COMP_BZIP2,
                comp_data: bzip2_compress(&bz2_plain, 1).unwrap(),
                ..TestZipEntry::stored(b"3_bzip2.txt", &bz2_plain)
            },
            TestZipEntry {
                method: COMP_LZMA,
                comp_data: lzma_zipx,
                ..TestZipEntry::stored(b"4_lzma.txt", &lzma_plain)
            },
            TestZipEntry {
                method: COMP_ZSTD,
                comp_data: compress_zstd(&zstd_plain, 3, true).unwrap(),
                ..TestZipEntry::stored(b"5_zstd.txt", &zstd_plain)
            },
            TestZipEntry {
                method: COMP_XZ,
                comp_data: compress_xz_bytes(&xz_plain),
                ..TestZipEntry::stored(b"6_xz.txt", &xz_plain)
            },
            TestZipEntry {
                method: COMP_PPMD8,
                comp_data: ppmd_zipx,
                ..TestZipEntry::stored(b"7_ppmd8.txt", &ppmd_plain)
            },
        ];

        let expected: Vec<(&str, &[u8], &str)> = vec![
            ("0_store.txt", &store_plain, "ZIP 2.0 (uncompressed)"),
            ("1_deflate.txt", &deflate_plain, "ZIP 2.0 (deflation)"),
            ("2_deflate64.bin", &d64_plain, "ZIP 2.0 (deflation-64-bit)"),
            ("3_bzip2.txt", &bz2_plain, "ZIP 2.0 (bzip)"),
            ("4_lzma.txt", &lzma_plain, "ZIP 2.0 (lzma)"),
            ("5_zstd.txt", &zstd_plain, "ZIP 2.0 (zstd)"),
            ("6_xz.txt", &xz_plain, "ZIP 2.0 (xz)"),
            ("7_ppmd8.txt", &ppmd_plain, "ZIP 2.0 (ppmd-1)"),
        ];

        let zip_bytes = build_zip(&entries, false);
        for seekable in [true, false] {
            let decoded = read_all_entries(&zip_bytes, seekable, None, &[]).unwrap();
            assert_eq!(decoded.len(), expected.len(), "seekable={seekable}");
            for ((ent, data, fmt_name), (exp_name, exp_data, exp_fmt)) in
                decoded.iter().zip(expected.iter())
            {
                assert_eq!(ent.pathname(), Some(*exp_name), "seekable={seekable}");
                assert_eq!(data.as_slice(), *exp_data, "{exp_name} seekable={seekable}");
                assert_eq!(fmt_name, exp_fmt, "{exp_name} seekable={seekable}");
            }
        }
    }

    #[test]
    fn streaming_data_descriptors_all_four_formats_and_zip64() {
        let p1 = b"streaming store with PK78 32-bit descriptor".to_vec();
        let p2 = b"streaming deflate with headerless 32-bit descriptor ".repeat(40);
        let p3 = b"streaming deflate with PK78 64-bit descriptor ".repeat(40);
        let p4 = b"streaming zstd with headerless 64-bit descriptor ".repeat(40);

        let entries = vec![
            TestZipEntry {
                use_data_descriptor: true,
                descriptor_with_sig: true,
                descriptor_zip64: false,
                ..TestZipEntry::stored(b"s1.txt", &p1)
            },
            TestZipEntry {
                method: COMP_DEFLATE,
                comp_data: deflate_raw(&p2, 6).unwrap(),
                use_data_descriptor: true,
                descriptor_with_sig: false,
                descriptor_zip64: false,
                ..TestZipEntry::stored(b"s2.txt", &p2)
            },
            TestZipEntry {
                method: COMP_DEFLATE,
                comp_data: deflate_raw(&p3, 6).unwrap(),
                use_data_descriptor: true,
                descriptor_with_sig: true,
                descriptor_zip64: true,
                force_zip64: true,
                ..TestZipEntry::stored(b"s3.txt", &p3)
            },
            TestZipEntry {
                method: COMP_ZSTD,
                comp_data: compress_zstd(&p4, 3, true).unwrap(),
                use_data_descriptor: true,
                descriptor_with_sig: false,
                descriptor_zip64: true,
                force_zip64: true,
                ..TestZipEntry::stored(b"s4.txt", &p4)
            },
        ];

        let zip64_bytes = build_zip(&entries, true);
        for seekable in [true, false] {
            let decoded = read_all_entries(&zip64_bytes, seekable, None, &[]).unwrap();
            assert_eq!(decoded.len(), 4, "seekable={seekable}");
            assert_eq!(decoded[0].1, p1);
            assert_eq!(decoded[1].1, p2);
            assert_eq!(decoded[2].1, p3);
            assert_eq!(decoded[3].1, p4);
        }
    }

    #[test]
    fn zipcrypto_and_winzip_aes128_aes256_decryption_and_auth() {
        let plain = b"Top secret ZIP encrypted payload! ".repeat(60);
        let comp_deflate = deflate_raw(&plain, 6).unwrap();
        let plain_crc = crc32(&plain);

        // 1. Traditional PKWARE ZipCrypto (check byte = high byte of CRC32).
        let mut zc = ZipCrypto::new(b"hunter2");
        let mut zc_hdr = [1u8, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, (plain_crc >> 24) as u8];
        zc.encrypt_in_place(&mut zc_hdr);
        let mut zc_body = comp_deflate.clone();
        zc.encrypt_in_place(&mut zc_body);
        let mut zc_payload = zc_hdr.to_vec();
        zc_payload.extend_from_slice(&zc_body);

        let e_zipcrypto = TestZipEntry {
            method: COMP_DEFLATE,
            flags: ZIP_UTF8_NAME | ZIP_ENCRYPTED,
            comp_data: zc_payload,
            ..TestZipEntry::stored(b"zipcrypto.txt", &plain)
        };

        // Helper to build a WinZip AES entry (AE-1 or AE-2, AES-128 or AES-256).
        let make_aes_entry = |name: &[u8],
                              pw: &[u8],
                              strength: WinZipAesStrength,
                              vendor: u16,
                              inner_method: u16,
                              inner_comp: &[u8]|
         -> TestZipEntry {
            let salt: Vec<u8> = (0..strength.salt_len()).map(|i| (i as u8) ^ 0xA5).collect();
            let keys = WinZipAesKeys::derive(pw, &salt, strength).unwrap();
            let mut aes = AesCtr::new(keys.encryption_key()).unwrap();
            let mut ciphertext = inner_comp.to_vec();
            aes.apply_keystream(&mut ciphertext).unwrap();
            let mut hmac = HmacSha1::new(keys.authentication_key());
            hmac.update(&ciphertext);
            let auth_tag = hmac.finalize_winzip_auth_code();

            let mut full = Vec::new();
            full.extend_from_slice(&salt);
            full.extend_from_slice(&keys.password_verifier());
            full.extend_from_slice(&ciphertext);
            full.extend_from_slice(&auth_tag);

            let mut extra = [0u8; 11];
            le16enc(&mut extra[0..2], 0x9901);
            le16enc(&mut extra[2..4], 7);
            le16enc(&mut extra[4..6], vendor);
            extra[6] = b'A';
            extra[7] = b'E';
            extra[8] = strength.code();
            le16enc(&mut extra[9..11], inner_method);

            TestZipEntry {
                method: COMP_WINZIP_AES,
                flags: ZIP_UTF8_NAME | ZIP_ENCRYPTED,
                crc: if vendor == AES_VENDOR_AE_2 {
                    0
                } else {
                    plain_crc
                },
                comp_data: full,
                local_extra: extra.to_vec(),
                cd_extra: extra.to_vec(),
                ..TestZipEntry::stored(name, &plain)
            }
        };

        let e_aes128_ae1 = make_aes_entry(
            b"aes128_ae1.txt",
            b"aes-pass-128",
            WinZipAesStrength::Aes128,
            AES_VENDOR_AE_1,
            COMP_DEFLATE,
            &comp_deflate,
        );
        let e_aes256_ae2 = make_aes_entry(
            b"aes256_ae2.txt",
            b"aes-pass-256",
            WinZipAesStrength::Aes256,
            AES_VENDOR_AE_2,
            COMP_BZIP2,
            &bzip2_compress(&plain, 1).unwrap(),
        );

        let zip_bytes = build_zip(&[e_zipcrypto, e_aes128_ae1, e_aes256_ae2], false);

        // Missing passphrase fails cleanly.
        assert!(read_all_entries(&zip_bytes, true, None, &[]).is_err());
        // Wrong passphrase fails cleanly.
        assert!(read_all_entries(&zip_bytes, true, None, &["wrong"]).is_err());

        // Multiple passphrases in candidate queue decrypt all three entries in both modes!
        for seekable in [true, false] {
            let decoded = read_all_entries(
                &zip_bytes,
                seekable,
                None,
                &["wrong-first", "hunter2", "aes-pass-128", "aes-pass-256"],
            )
            .unwrap();
            assert_eq!(decoded.len(), 3);
            for (ent, data, _) in &decoded {
                assert!(ent.is_data_encrypted());
                assert_eq!(data, &plain);
            }
        }

        // Tampered AES auth code must fail with "ZIP bad Authentication code".
        let mut tampered = build_zip(
            &[make_aes_entry(
                b"tamper.txt",
                b"secret",
                WinZipAesStrength::Aes256,
                AES_VENDOR_AE_2,
                COMP_STORE,
                &plain,
            )],
            false,
        );
        // Flip a byte inside the encrypted payload (right before the 10-byte auth tag).
        let loc_hdr_end = 30 + "tamper.txt".len() + 11;
        let payload_byte = loc_hdr_end + 16 + 2 + 5;
        tampered[payload_byte] ^= 0xFF;
        let err = read_all_entries(&tampered, true, None, &["secret"]).unwrap_err();
        assert!(
            err.message().contains("Authentication code"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn extra_fields_charsets_symlinks_sfx_and_mac_extensions() {
        // 1. CP437 filename (0x82 = 'é') without UTF-8 flag, decoded via hdrcharset=CP437.
        let e_cp437 = TestZipEntry {
            flags: 0,
            ..TestZipEntry::stored(b"caf\x82.txt", b"cp437-ok")
        };

        // 2. Info-ZIP 0x7075 Unicode Path extra field overriding main ASCII name.
        let main_name = b"fallback.txt";
        let utf8_name = "unicode_日本語.txt".as_bytes();
        let mut ex_7075 = Vec::new();
        ex_7075.extend_from_slice(&0x7075u16.to_le_bytes());
        ex_7075.extend_from_slice(&((5 + utf8_name.len()) as u16).to_le_bytes());
        ex_7075.push(1); // version 1
        ex_7075.extend_from_slice(&crc32(main_name).to_le_bytes());
        ex_7075.extend_from_slice(utf8_name);

        // Add NTFS 0x000a (with 100ns mtime/atime/btime) + UT 0x5455 (ctime) + ux 0x7875 (uid/gid).
        let mtime_s = 1_700_000_000i64;
        let mtime_ns = 123_456_700u32;
        let btime_s = 1_690_000_000i64;
        let mut ex_ntfs = Vec::new();
        ex_ntfs.extend_from_slice(&0x000au16.to_le_bytes());
        ex_ntfs.extend_from_slice(&32u16.to_le_bytes());
        ex_ntfs.extend_from_slice(&0u32.to_le_bytes()); // reserved
        ex_ntfs.extend_from_slice(&1u16.to_le_bytes()); // tag 1
        ex_ntfs.extend_from_slice(&24u16.to_le_bytes()); // size 24
        ex_ntfs.extend_from_slice(&unix_to_ntfs(mtime_s, mtime_ns).to_le_bytes());
        ex_ntfs.extend_from_slice(&0u64.to_le_bytes()); // absent atime
        ex_ntfs.extend_from_slice(&unix_to_ntfs(btime_s, 0).to_le_bytes());

        let mut ex_ux = Vec::new();
        ex_ux.extend_from_slice(&0x7875u16.to_le_bytes());
        ex_ux.extend_from_slice(&11u16.to_le_bytes());
        ex_ux.push(1); // version 1
        ex_ux.push(4);
        ex_ux.extend_from_slice(&1234u32.to_le_bytes());
        ex_ux.push(4);
        ex_ux.extend_from_slice(&5678u32.to_le_bytes());

        let mut combined_extra = Vec::new();
        combined_extra.extend_from_slice(&ex_7075);
        combined_extra.extend_from_slice(&ex_ntfs);
        combined_extra.extend_from_slice(&ex_ux);

        let e_meta = TestZipEntry {
            local_extra: combined_extra.clone(),
            cd_extra: combined_extra,
            ..TestZipEntry::stored(main_name, b"meta-payload")
        };

        // 3. Deflated symlink entry.
        let link_target = b"../target/file.txt";
        let e_symlink = TestZipEntry {
            method: COMP_DEFLATE,
            comp_data: deflate_raw(link_target, 6).unwrap(),
            ext_attr: (AE_IFLNK | 0o777) << 16,
            ..TestZipEntry::stored(b"my_link", link_target)
        };

        // 4. Windows backslash directory entry (system = 0, DOS dir attr 0x10).
        let e_win_dir = TestZipEntry {
            system: 0,
            ext_attr: 0x10,
            ..TestZipEntry::stored(b"win\\sub", b"")
        };

        // 5. Mac OS resource fork entry for `fallback.txt` (`__MACOSX/._fallback.txt`).
        let apple_double = b"\x00\x05\x16\x07AppleDoubleTestData";
        let e_mac_rsrc = TestZipEntry::stored(b"__MACOSX/._fallback.txt", apple_double);

        let mut sfx_zip = b"PREPEND_SFX_STUB_BYTES_1234567890".to_vec();
        sfx_zip.extend_from_slice(&build_zip(
            &[e_cp437, e_meta, e_symlink, e_win_dir, e_mac_rsrc],
            false,
        ));

        let decoded =
            read_all_entries(&sfx_zip, true, Some("hdrcharset=CP437,mac-ext=1"), &[]).unwrap();
        assert_eq!(decoded.len(), 4); // __MACOSX/._fallback.txt attached to meta entry!

        #[cfg(target_os = "macos")]
        assert_eq!(decoded[0].0.pathname(), Some("cafe\u{301}.txt"));
        #[cfg(not(target_os = "macos"))]
        assert_eq!(decoded[0].0.pathname(), Some("café.txt"));
        assert_eq!(decoded[0].1, b"cp437-ok");

        assert_eq!(decoded[1].0.pathname(), Some("unicode_日本語.txt"));
        assert_eq!(decoded[1].0.mtime(), mtime_s);
        assert_eq!(decoded[1].0.mtime_nsec(), mtime_ns);
        assert_eq!(decoded[1].0.birthtime(), btime_s);
        assert_eq!(decoded[1].0.uid(), 1234);
        assert_eq!(decoded[1].0.gid(), 5678);
        assert_eq!(decoded[1].0.mac_metadata(), Some(apple_double.as_slice()));

        assert_eq!(decoded[2].0.pathname(), Some("my_link"));
        assert_eq!(decoded[2].0.filetype(), AE_IFLNK);
        assert_eq!(decoded[2].0.symlink(), Some("../target/file.txt"));
        assert_eq!(decoded[2].0.size(), 0);

        assert_eq!(decoded[3].0.pathname(), Some("win/sub/"));
        assert_eq!(decoded[3].0.filetype(), AE_IFDIR);
    }

    #[test]
    fn empty_22_byte_zip_and_malformed_cve_2025_1632_hardening() {
        // Minimal 22-byte empty ZIP archive (zero entries).
        let empty_zip = build_zip(&[], false);
        assert_eq!(empty_zip.len(), 22);
        for seekable in [true, false] {
            let decoded = read_all_entries(&empty_zip, seekable, None, &[]).unwrap();
            assert!(decoded.is_empty());
        }

        // Bad CRC32 fails by default, succeeds with ignorecrc32=1.
        let bad_crc_entry = TestZipEntry {
            crc: 0xDEAD_BEEF,
            ..TestZipEntry::stored(b"badcrc.txt", b"hello")
        };
        let bad_crc_zip = build_zip(&[bad_crc_entry], false);
        assert!(read_all_entries(&bad_crc_zip, true, None, &[]).is_err());
        let ok = read_all_entries(&bad_crc_zip, true, Some("ignorecrc32=1"), &[]).unwrap();
        assert_eq!(ok[0].1, b"hello");

        // Declared uncompressed size smaller than actual inflated payload -> fails immediately.
        let real_data = b"A".repeat(4096);
        let bomb_entry = TestZipEntry {
            method: COMP_DEFLATE,
            comp_data: deflate_raw(&real_data, 6).unwrap(),
            uncomp_size: 16, // Lies about uncompressed size!
            ..TestZipEntry::stored(b"bomb.bin", &real_data)
        };
        let bomb_zip = build_zip(&[bomb_entry], false);
        let err = read_all_entries(&bomb_zip, true, None, &[]).unwrap_err();
        assert!(
            err.message()
                .contains("larger than the declared entry size"),
            "unexpected error: {err}"
        );

        // Overflowing extra field (datasize > extra_length) is rejected without panicking.
        let bad_extra_entry = TestZipEntry {
            local_extra: vec![0x54, 0x55, 0xFF, 0x00, 0x01],
            cd_extra: vec![0x54, 0x55, 0xFF, 0x00, 0x01],
            ..TestZipEntry::stored(b"badextra.txt", b"x")
        };
        let bad_extra_zip = build_zip(&[bad_extra_entry], false);
        assert!(read_all_entries(&bad_extra_zip, true, None, &[]).is_err());
        assert!(read_all_entries(&bad_extra_zip, false, None, &[]).is_err());

        // Trailing zero extra-field padding (< 4 bytes, all zeros) is tolerated.
        let zero_extra_entry = TestZipEntry {
            local_extra: vec![0, 0],
            cd_extra: vec![0, 0],
            ..TestZipEntry::stored(b"zeroextra.txt", b"ok")
        };
        let zero_extra_zip = build_zip(&[zero_extra_entry], false);
        assert_eq!(
            read_all_entries(&zero_extra_zip, true, None, &[]).unwrap()[0].1,
            b"ok"
        );

        // Oversized symlink (> 64 KiB) is rejected cleanly.
        let big_link = TestZipEntry {
            ext_attr: (AE_IFLNK | 0o777) << 16,
            comp_data: vec![b'a'; 70_000],
            uncomp_size: 70_000,
            ..TestZipEntry::stored(b"biglink", b"")
        };
        let big_link_zip = build_zip(&[big_link], false);
        assert!(read_all_entries(&big_link_zip, true, None, &[]).is_err());

        // Encrypted central directory flag sets metadata_encrypted and fails cleanly.
        let enc_cd = TestZipEntry {
            flags: ZIP_ENCRYPTED | ZIP_STRONG_ENCRYPTED | ZIP_CENTRAL_DIRECTORY_ENCRYPTED,
            ..TestZipEntry::stored(b"enc_cd.txt", b"secret")
        };
        let enc_cd_zip = build_zip(&[enc_cd], false);
        assert!(read_all_entries(&enc_cd_zip, true, None, &[]).is_err());

        // Streamable read_data_skip skips both known-size and streaming-descriptor entries.
        let skip_zip = build_zip(
            &[
                TestZipEntry::stored(b"skip1.txt", b"skip known size payload"),
                TestZipEntry {
                    method: COMP_DEFLATE,
                    comp_data: deflate_raw(b"skip streaming payload".as_slice(), 6).unwrap(),
                    use_data_descriptor: true,
                    ..TestZipEntry::stored(b"skip2.txt", b"skip streaming payload")
                },
                TestZipEntry::stored(b"keep3.txt", b"kept payload!"),
            ],
            false,
        );
        let mut reader = ArchiveReader::new();
        support_format_zip(&mut reader).unwrap();
        reader
            .open_source(Box::new(IoReadSource::new(Cursor::new(
                skip_zip.as_slice(),
            ))))
            .unwrap();
        let (e1, _) = reader.next_header().unwrap().unwrap();
        assert_eq!(e1.pathname(), Some("skip1.txt"));
        // Do not read data; next_header auto-skips!
        let (e2, _) = reader.next_header().unwrap().unwrap();
        assert_eq!(e2.pathname(), Some("skip2.txt"));
        let (e3, _) = reader.next_header().unwrap().unwrap();
        assert_eq!(e3.pathname(), Some("keep3.txt"));
        let mut kept = [0u8; 64];
        let n = reader.read_data(&mut kept).unwrap();
        assert_eq!(&kept[..n], b"kept payload!");
    }

    #[test]
    fn streaming_winzip_aes_and_lzma_without_eos_and_unix_extras() {
        // 1. Streaming WinZip AES-256 (AE-2) with ZIP_LENGTH_AT_END + PK78 data descriptor
        //    (both Store and Deflate).
        let plain = b"Streaming WinZip AES-256 payload with data descriptor! ".repeat(50);
        let comp_def = deflate_raw(&plain, 6).unwrap();

        let make_stream_aes = |name: &[u8], inner_method: u16, inner_comp: &[u8]| -> TestZipEntry {
            let strength = WinZipAesStrength::Aes256;
            let salt: Vec<u8> = (0..strength.salt_len()).map(|i| (i as u8) + 1).collect();
            let keys = WinZipAesKeys::derive(b"stream-secret", &salt, strength).unwrap();
            let mut aes = AesCtr::new(keys.encryption_key()).unwrap();
            let mut ct = inner_comp.to_vec();
            aes.apply_keystream(&mut ct).unwrap();
            let mut hmac = HmacSha1::new(keys.authentication_key());
            hmac.update(&ct);
            let tag = hmac.finalize_winzip_auth_code();

            let mut body = Vec::new();
            body.extend_from_slice(&salt);
            body.extend_from_slice(&keys.password_verifier());
            body.extend_from_slice(&ct);
            body.extend_from_slice(&tag);

            let mut extra = [0u8; 11];
            le16enc(&mut extra[0..2], 0x9901);
            le16enc(&mut extra[2..4], 7);
            le16enc(&mut extra[4..6], AES_VENDOR_AE_2);
            extra[6] = b'A';
            extra[7] = b'E';
            extra[8] = strength.code();
            le16enc(&mut extra[9..11], inner_method);

            TestZipEntry {
                method: COMP_WINZIP_AES,
                flags: ZIP_UTF8_NAME | ZIP_ENCRYPTED,
                crc: 0, // AE-2 always sets CRC to 0
                comp_data: body,
                local_extra: extra.to_vec(),
                cd_extra: extra.to_vec(),
                use_data_descriptor: true,
                descriptor_with_sig: true,
                ..TestZipEntry::stored(name, &plain)
            }
        };

        // 2. LZMA1 without EOS marker (known size).
        let (lzma_no_eos, lzma_props) = compress_raw_lzma1(&plain, 0, false).unwrap();
        let mut lzma_body = vec![0x09, 0x14, 0x05, 0x00];
        lzma_body.extend_from_slice(&lzma_props);
        lzma_body.extend_from_slice(&lzma_no_eos);
        let e_lzma_no_eos = TestZipEntry {
            method: COMP_LZMA,
            comp_data: lzma_body,
            ..TestZipEntry::stored(b"lzma_no_eos.txt", &plain)
        };

        // 3. UT (0x5455) with post-2038 unsigned timestamp + Ux (0x7855) + xl (0x6c78)
        //    so even streamable mode recovers Unix permissions (0755)!
        let mut extra_unix = Vec::new();
        // 0x5455 UT: flags=0x07 (mtime+atime+ctime)
        extra_unix.extend_from_slice(&0x5455u16.to_le_bytes());
        extra_unix.extend_from_slice(&13u16.to_le_bytes());
        extra_unix.push(0x07);
        extra_unix.extend_from_slice(&2_500_000_000u32.to_le_bytes()); // post-2038 (2049)
        extra_unix.extend_from_slice(&1_700_000_001u32.to_le_bytes());
        extra_unix.extend_from_slice(&1_700_000_002u32.to_le_bytes());
        // 0x7855 Ux: uid=42, gid=99
        extra_unix.extend_from_slice(&0x7855u16.to_le_bytes());
        extra_unix.extend_from_slice(&4u16.to_le_bytes());
        extra_unix.extend_from_slice(&42u16.to_le_bytes());
        extra_unix.extend_from_slice(&99u16.to_le_bytes());
        // 0x6c78 xl: bitmap=0x05 (version_made_by + external_attr)
        extra_unix.extend_from_slice(&0x6c78u16.to_le_bytes());
        extra_unix.extend_from_slice(&7u16.to_le_bytes());
        extra_unix.push(0x05);
        extra_unix.extend_from_slice(&((3u16 << 8) | 20u16).to_le_bytes());
        extra_unix.extend_from_slice(&((AE_IFREG | 0o755) << 16).to_le_bytes());

        let e_unix = TestZipEntry {
            local_extra: extra_unix.clone(),
            cd_extra: extra_unix,
            ..TestZipEntry::stored(b"script.sh", b"#!/bin/sh\n")
        };

        let zip_bytes = build_zip(
            &[
                make_stream_aes(b"aes_store_stream.txt", COMP_STORE, &plain),
                make_stream_aes(b"aes_deflate_stream.txt", COMP_DEFLATE, &comp_def),
                e_lzma_no_eos,
                e_unix,
            ],
            false,
        );

        for seekable in [true, false] {
            let decoded = read_all_entries(&zip_bytes, seekable, None, &["stream-secret"]).unwrap();
            assert_eq!(decoded.len(), 4, "seekable={seekable}");
            assert_eq!(decoded[0].1, plain, "aes store seekable={seekable}");
            assert_eq!(decoded[1].1, plain, "aes deflate seekable={seekable}");
            assert_eq!(decoded[2].1, plain, "lzma no-eos seekable={seekable}");
            assert_eq!(decoded[3].0.mode(), AE_IFREG | 0o755);
            assert_eq!(decoded[3].0.mtime(), 2_500_000_000i64);
            assert_eq!(decoded[3].0.atime(), 1_700_000_001i64);
            assert_eq!(decoded[3].0.ctime(), 1_700_000_002i64);
            assert_eq!(decoded[3].0.uid(), 42);
            assert_eq!(decoded[3].0.gid(), 99);
        }
    }

    #[test]
    fn unsupported_compression_fails_entry_but_recovers_for_next_entry() {
        let bad_entry = TestZipEntry {
            method: 96, // JPEG (unsupported)
            comp_data: vec![1, 2, 3, 4],
            ..TestZipEntry::stored(b"photo.jpg", b"jpegdata")
        };
        let good_entry = TestZipEntry::stored(b"after.txt", b"recovered!");
        let zip_bytes = build_zip(&[bad_entry, good_entry], false);

        for seekable in [true, false] {
            let mut reader = ArchiveReader::new();
            support_format_zip(&mut reader).unwrap();
            if seekable {
                reader
                    .open_source(Box::new(MemoryReadSource::new(&zip_bytes)))
                    .unwrap();
            } else {
                reader
                    .open_source(Box::new(IoReadSource::new(Cursor::new(
                        zip_bytes.as_slice(),
                    ))))
                    .unwrap();
            }

            let (e1, _) = reader.next_header().unwrap().unwrap();
            assert_eq!(e1.pathname(), Some("photo.jpg"));
            let mut buf = [0u8; 64];
            let err = reader.read_data(&mut buf).unwrap_err();
            assert_eq!(err.status(), ArchiveStatus::Failed);
            assert!(err.message().contains("Unsupported ZIP compression method"));

            let (e2, _) = reader.next_header().unwrap().unwrap();
            assert_eq!(e2.pathname(), Some("after.txt"));
            let n = reader.read_data(&mut buf).unwrap();
            assert_eq!(&buf[..n], b"recovered!");
        }
    }

    struct ChunkedReader<'a> {
        data: &'a [u8],
        pos: usize,
        max_chunk: usize,
    }

    impl<'a> Read for ChunkedReader<'a> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let rem = self.data.len() - self.pos;
            if rem == 0 {
                return Ok(0);
            }
            let n = rem.min(buf.len()).min(self.max_chunk);
            buf[..n].copy_from_slice(&self.data[self.pos..self.pos + n]);
            self.pos += n;
            Ok(n)
        }
    }

    fn read_all_chunked(
        archive_bytes: &[u8],
        max_chunk: usize,
        passphrases: &[&str],
    ) -> ArchiveResult<Vec<(ArchiveEntry, Vec<u8>)>> {
        let mut reader = ArchiveReader::new();
        support_format_zip(&mut reader)?;
        for &pw in passphrases {
            reader.add_passphrase(pw)?;
        }
        let src = ChunkedReader {
            data: archive_bytes,
            pos: 0,
            max_chunk,
        };
        reader.open_source(Box::new(IoReadSource::new(src)))?;
        let mut out = Vec::new();
        while let Some((entry, _)) = reader.next_header()? {
            let mut data = Vec::new();
            let mut buf = [0u8; 4096];
            loop {
                let n = reader.read_data(&mut buf)?;
                if n == 0 {
                    break;
                }
                data.extend_from_slice(&buf[..n]);
            }
            out.push((entry, data));
        }
        Ok(out)
    }

    #[test]
    fn lzma_holdback_prevents_unused_input_corruption_across_chunks() {
        let small_plain = b"Small LZMA1 encrypted payload!".repeat(12);
        let big_plain: Vec<u8> = (0..90_000usize)
            .map(|i| ((i.wrapping_mul(31) ^ (i >> 5)) & 0xff) as u8)
            .collect();

        let make_lzma_zipx = |plain: &[u8], trailing_pad: &[u8]| -> Vec<u8> {
            let (raw, props) = compress_raw_lzma1(plain, 0, true).unwrap();
            let mut body = vec![0x09, 0x14, 0x05, 0x00];
            body.extend_from_slice(&props);
            body.extend_from_slice(&raw);
            body.extend_from_slice(trailing_pad);
            body
        };

        let make_aes_lzma = |name: &[u8],
                             plain: &[u8],
                             lzma_body: &[u8],
                             vendor: u16,
                             streaming: bool|
         -> TestZipEntry {
            let strength = WinZipAesStrength::Aes256;
            let salt: Vec<u8> = (0..strength.salt_len()).map(|i| (i as u8) ^ 0x5A).collect();
            let keys = WinZipAesKeys::derive(b"lzma-aes-key", &salt, strength).unwrap();
            let mut aes = AesCtr::new(keys.encryption_key()).unwrap();
            let mut ct = lzma_body.to_vec();
            aes.apply_keystream(&mut ct).unwrap();
            let mut hmac = HmacSha1::new(keys.authentication_key());
            hmac.update(&ct);
            let tag = hmac.finalize_winzip_auth_code();

            let mut full = Vec::new();
            full.extend_from_slice(&salt);
            full.extend_from_slice(&keys.password_verifier());
            full.extend_from_slice(&ct);
            full.extend_from_slice(&tag);

            let mut extra = [0u8; 11];
            le16enc(&mut extra[0..2], 0x9901);
            le16enc(&mut extra[2..4], 7);
            le16enc(&mut extra[4..6], vendor);
            extra[6] = b'A';
            extra[7] = b'E';
            extra[8] = strength.code();
            le16enc(&mut extra[9..11], COMP_LZMA);

            TestZipEntry {
                method: COMP_WINZIP_AES,
                flags: ZIP_UTF8_NAME | ZIP_ENCRYPTED,
                crc: if vendor == AES_VENDOR_AE_2 {
                    0
                } else {
                    crc32(plain)
                },
                comp_data: full,
                local_extra: extra.to_vec(),
                cd_extra: extra.to_vec(),
                use_data_descriptor: streaming,
                descriptor_with_sig: true,
                ..TestZipEntry::stored(name, plain)
            }
        };

        // 1. WinZip AES + LZMA1: streaming (AE-2, small & large) and known-size
        //    (AE-1, exact & with trailing padding), followed by a plain trailing entry.
        let e1 = make_aes_lzma(
            b"aes_lzma_stream_small.bin",
            &small_plain,
            &make_lzma_zipx(&small_plain, &[]),
            AES_VENDOR_AE_2,
            true,
        );
        let e2 = make_aes_lzma(
            b"aes_lzma_stream_big.bin",
            &big_plain,
            &make_lzma_zipx(&big_plain, &[]),
            AES_VENDOR_AE_2,
            true,
        );
        let e3 = make_aes_lzma(
            b"aes_lzma_known_exact.bin",
            &small_plain,
            &make_lzma_zipx(&small_plain, &[]),
            AES_VENDOR_AE_1,
            false,
        );
        let e4 = make_aes_lzma(
            b"aes_lzma_known_padded.bin",
            &small_plain,
            &make_lzma_zipx(&small_plain, &[0, 0, 0, 0]),
            AES_VENDOR_AE_1,
            false,
        );
        let e5 = TestZipEntry::stored(b"tail.txt", b"after-lzma-entries");

        let zip_aes = build_zip(&[e1, e2, e3, e4, e5], false);

        // Seekable + full streamable + adversarial small chunk sizes forcing LzmaStream carry.
        for seekable in [true, false] {
            let decoded = read_all_entries(&zip_aes, seekable, None, &["lzma-aes-key"]).unwrap();
            assert_eq!(decoded.len(), 5, "seekable={seekable}");
            assert_eq!(decoded[0].1, small_plain);
            assert_eq!(decoded[1].1, big_plain);
            assert_eq!(decoded[2].1, small_plain);
            assert_eq!(decoded[3].1, small_plain);
            assert_eq!(decoded[4].1, b"after-lzma-entries");
        }
        for chunk_size in [7usize, 13, 19, 31, 64, 257] {
            let decoded = read_all_chunked(&zip_aes, chunk_size, &["lzma-aes-key"]).unwrap();
            assert_eq!(decoded.len(), 5, "chunk_size={chunk_size}");
            assert_eq!(decoded[0].1, small_plain);
            assert_eq!(decoded[1].1, big_plain);
            assert_eq!(decoded[2].1, small_plain);
            assert_eq!(decoded[3].1, small_plain);
            assert_eq!(decoded[4].1, b"after-lzma-entries");
        }

        // 2. Unencrypted streaming (ZIP_LENGTH_AT_END) LZMA1 with NO data descriptor,
        //    immediately followed by a second entry (PK\x03\x04) and EOCD.
        let lzma_no_desc = make_lzma_zipx(&small_plain, &[]);
        let mut raw_stream_zip = Vec::new();
        let mut hdr1 = [0u8; 30];
        hdr1[0..4].copy_from_slice(SIG_LOCAL_HEADER);
        hdr1[4] = 63;
        hdr1[5] = 3;
        le16enc(&mut hdr1[6..8], ZIP_UTF8_NAME | ZIP_LENGTH_AT_END);
        le16enc(&mut hdr1[8..10], COMP_LZMA);
        le32enc(&mut hdr1[10..14], 0x5841_0000);
        le32enc(&mut hdr1[14..18], crc32(&small_plain));
        le32enc(&mut hdr1[18..22], 0);
        le32enc(&mut hdr1[22..26], 0);
        let name1 = b"stream_lzma_no_dd.bin";
        le16enc(&mut hdr1[26..28], name1.len() as u16);
        le16enc(&mut hdr1[28..30], 0);
        raw_stream_zip.extend_from_slice(&hdr1);
        raw_stream_zip.extend_from_slice(name1);
        raw_stream_zip.extend_from_slice(&lzma_no_desc);

        // Append a normal second entry + EOCD right after the LZMA EOS (no descriptor!).
        let tail_zip = build_zip(
            &[TestZipEntry::stored(b"next_after_no_dd.txt", b"intact!")],
            false,
        );
        raw_stream_zip.extend_from_slice(&tail_zip);

        for chunk_size in [7usize, 13, 19, 37, 4096] {
            let decoded = read_all_chunked(&raw_stream_zip, chunk_size, &[]).unwrap();
            assert_eq!(decoded.len(), 2, "chunk_size={chunk_size}");
            assert_eq!(decoded[0].0.pathname(), Some("stream_lzma_no_dd.bin"));
            assert_eq!(decoded[0].1, small_plain);
            assert_eq!(decoded[1].0.pathname(), Some("next_after_no_dd.txt"));
            assert_eq!(decoded[1].1, b"intact!");
        }
    }

    #[test]
    fn seekable_deduplicates_cd_entries_by_local_header_offset_and_rsrc_map() {
        // Build two real local entries plus two __MACOSX resource fork entries, then
        // hand-craft a Central Directory with duplicate local_header_offset=0 entries
        // (overlapping-entry ZIP bomb) and duplicate __MACOSX/._first.txt keys.
        let payload1 = b"shared-payload-at-offset-0";
        let payload2 = b"second-distinct-entry";
        let rsrc_first = b"\x00\x05\x16\x07FIRST_MAC_METADATA";
        let rsrc_second = b"\x00\x05\x16\x07SECOND_DUPLICATE_METADATA";

        let write_local = |out: &mut Vec<u8>, name: &[u8], data: &[u8]| -> u32 {
            let off = out.len() as u32;
            let mut hdr = [0u8; 30];
            hdr[0..4].copy_from_slice(SIG_LOCAL_HEADER);
            hdr[4] = 20;
            hdr[5] = 3;
            le16enc(&mut hdr[6..8], ZIP_UTF8_NAME);
            le16enc(&mut hdr[8..10], COMP_STORE);
            le32enc(&mut hdr[10..14], 0x5841_0000);
            le32enc(&mut hdr[14..18], crc32(data));
            le32enc(&mut hdr[18..22], data.len() as u32);
            le32enc(&mut hdr[22..26], data.len() as u32);
            le16enc(&mut hdr[26..28], name.len() as u16);
            le16enc(&mut hdr[28..30], 0);
            out.extend_from_slice(&hdr);
            out.extend_from_slice(name);
            out.extend_from_slice(data);
            off
        };

        let write_cd =
            |out: &mut Vec<u8>, name: &[u8], data: &[u8], ext_attr: u32, loc_off: u32| {
                let mut cd = [0u8; 46];
                cd[0..4].copy_from_slice(SIG_CENTRAL_DIR);
                cd[4] = 20;
                cd[5] = 3;
                le16enc(&mut cd[6..8], 20);
                le16enc(&mut cd[8..10], ZIP_UTF8_NAME);
                le16enc(&mut cd[10..12], COMP_STORE);
                le32enc(&mut cd[12..16], 0x5841_0000);
                le32enc(&mut cd[16..20], crc32(data));
                le32enc(&mut cd[20..24], data.len() as u32);
                le32enc(&mut cd[24..28], data.len() as u32);
                le16enc(&mut cd[28..30], name.len() as u16);
                le32enc(&mut cd[38..42], ext_attr);
                le32enc(&mut cd[42..46], loc_off);
                out.extend_from_slice(&cd);
                out.extend_from_slice(name);
            };

        let mut zip = Vec::new();
        let off1 = write_local(&mut zip, b"first.txt", payload1);
        let off2 = write_local(&mut zip, b"second.txt", payload2);
        let off_rsrc1 = write_local(&mut zip, b"__MACOSX/._first.txt", rsrc_first);
        let off_rsrc2 = write_local(&mut zip, b"__MACOSX/._first.txt", rsrc_second);

        let cd_offset = zip.len() as u32;
        // First CD entry at offset 0 (mode 0640) followed by two overlapping duplicates at offset 0!
        write_cd(
            &mut zip,
            b"first.txt",
            payload1,
            (AE_IFREG | 0o640) << 16,
            off1,
        );
        write_cd(
            &mut zip,
            b"bomb_dup_1.txt",
            payload1,
            (AE_IFREG | 0o777) << 16,
            off1,
        );
        write_cd(
            &mut zip,
            b"bomb_dup_2.txt",
            payload1,
            (AE_IFREG | 0o777) << 16,
            off1,
        );
        write_cd(
            &mut zip,
            b"second.txt",
            payload2,
            (AE_IFREG | 0o644) << 16,
            off2,
        );
        // Duplicate resource fork keys: first must win (not overwritten by second).
        write_cd(
            &mut zip,
            b"__MACOSX/._first.txt",
            rsrc_first,
            (AE_IFREG | 0o644) << 16,
            off_rsrc1,
        );
        write_cd(
            &mut zip,
            b"__MACOSX/._first.txt",
            rsrc_second,
            (AE_IFREG | 0o644) << 16,
            off_rsrc2,
        );
        let cd_size = (zip.len() as u32) - cd_offset;

        let mut eocd = [0u8; 22];
        eocd[0..4].copy_from_slice(SIG_EOCD);
        le16enc(&mut eocd[8..10], 6);
        le16enc(&mut eocd[10..12], 6);
        le32enc(&mut eocd[12..16], cd_size);
        le32enc(&mut eocd[16..20], cd_offset);
        zip.extend_from_slice(&eocd);

        let decoded = read_all_entries(&zip, true, Some("mac-ext=1"), &[]).unwrap();
        assert_eq!(decoded.len(), 2);
        assert_eq!(decoded[0].0.pathname(), Some("first.txt"));
        assert_eq!(decoded[0].0.mode(), AE_IFREG | 0o640);
        assert_eq!(decoded[0].0.mac_metadata(), Some(rsrc_first.as_slice()));
        assert_eq!(decoded[0].1, payload1);
        assert_eq!(decoded[1].0.pathname(), Some("second.txt"));
        assert_eq!(decoded[1].1, payload2);
    }

    #[test]
    fn extra_7075_invalid_utf8_preserves_fallback_pathname() {
        let main_name = b"fallback_main.txt";
        let invalid_utf8_name = b"bad_\xff\xfe_unicode.txt";

        let mut ex_7075 = Vec::new();
        ex_7075.extend_from_slice(&0x7075u16.to_le_bytes());
        ex_7075.extend_from_slice(&((5 + invalid_utf8_name.len()) as u16).to_le_bytes());
        ex_7075.push(1); // version 1
        ex_7075.extend_from_slice(&crc32(main_name).to_le_bytes());
        ex_7075.extend_from_slice(invalid_utf8_name);

        let entry = TestZipEntry {
            local_extra: ex_7075.clone(),
            cd_extra: ex_7075,
            ..TestZipEntry::stored(main_name, b"keep-fallback")
        };
        let zip_bytes = build_zip(&[entry], false);

        for seekable in [true, false] {
            let decoded = read_all_entries(&zip_bytes, seekable, None, &[]).unwrap();
            assert_eq!(decoded.len(), 1, "seekable={seekable}");
            assert_eq!(
                decoded[0].0.pathname(),
                Some("fallback_main.txt"),
                "seekable={seekable}"
            );
            assert_eq!(
                decoded[0].0.pathname_bytes(),
                Some(main_name.as_slice()),
                "seekable={seekable}"
            );
            assert_eq!(decoded[0].1, b"keep-fallback");
        }
    }

    #[test]
    fn streaming_zstd_concatenated_frames_under_length_at_end() {
        let part1 = b"first concatenated zstandard frame payload\n".repeat(40);
        let part2 = b"second concatenated zstandard frame payload!\n".repeat(55);
        let mut full_plain = Vec::with_capacity(part1.len() + part2.len());
        full_plain.extend_from_slice(&part1);
        full_plain.extend_from_slice(&part2);

        // Concatenate an empty leading frame + frame 1 + frame 2 into a single entry body.
        let mut multi_frame_zstd = Vec::new();
        multi_frame_zstd.extend_from_slice(&compress_zstd(&[], 3, true).unwrap());
        multi_frame_zstd.extend_from_slice(&compress_zstd(&part1, 3, true).unwrap());
        multi_frame_zstd.extend_from_slice(&compress_zstd(&part2, 3, false).unwrap());

        // Entry 1: Unencrypted streaming (ZIP_LENGTH_AT_END) multi-frame Zstd.
        let e1 = TestZipEntry {
            method: COMP_ZSTD,
            comp_data: multi_frame_zstd.clone(),
            use_data_descriptor: true,
            descriptor_with_sig: true,
            ..TestZipEntry::stored(b"multi_plain.zst.txt", &full_plain)
        };

        // Entry 2: WinZip AES-256 encrypted streaming (ZIP_LENGTH_AT_END) multi-frame Zstd.
        let strength = WinZipAesStrength::Aes256;
        let salt: Vec<u8> = (0..strength.salt_len()).map(|i| (i as u8) ^ 0x3C).collect();
        let keys = WinZipAesKeys::derive(b"zstd-multi-pass", &salt, strength).unwrap();
        let mut aes = AesCtr::new(keys.encryption_key()).unwrap();
        let mut ct = multi_frame_zstd;
        aes.apply_keystream(&mut ct).unwrap();
        let mut hmac = HmacSha1::new(keys.authentication_key());
        hmac.update(&ct);
        let tag = hmac.finalize_winzip_auth_code();

        let mut aes_body = Vec::new();
        aes_body.extend_from_slice(&salt);
        aes_body.extend_from_slice(&keys.password_verifier());
        aes_body.extend_from_slice(&ct);
        aes_body.extend_from_slice(&tag);

        let mut aes_extra = [0u8; 11];
        le16enc(&mut aes_extra[0..2], 0x9901);
        le16enc(&mut aes_extra[2..4], 7);
        le16enc(&mut aes_extra[4..6], AES_VENDOR_AE_1);
        aes_extra[6] = b'A';
        aes_extra[7] = b'E';
        aes_extra[8] = strength.code();
        le16enc(&mut aes_extra[9..11], COMP_ZSTD);

        let e2 = TestZipEntry {
            method: COMP_WINZIP_AES,
            flags: ZIP_UTF8_NAME | ZIP_ENCRYPTED,
            crc: crc32(&full_plain),
            comp_data: aes_body,
            local_extra: aes_extra.to_vec(),
            cd_extra: aes_extra.to_vec(),
            use_data_descriptor: true,
            descriptor_with_sig: true,
            ..TestZipEntry::stored(b"multi_aes256.zst.txt", &full_plain)
        };

        // Entry 3: Trailing entry to confirm exact alignment after data descriptors & auth tag.
        let e3 = TestZipEntry::stored(b"after.txt", b"aligned-tail");

        let zip = build_zip(&[e1, e2, e3], false);

        for seekable in [true, false] {
            let decoded = read_all_entries(&zip, seekable, None, &["zstd-multi-pass"]).unwrap();
            assert_eq!(decoded.len(), 3, "seekable={seekable}");
            assert_eq!(decoded[0].0.pathname(), Some("multi_plain.zst.txt"));
            assert_eq!(decoded[0].1, full_plain);
            assert_eq!(decoded[1].0.pathname(), Some("multi_aes256.zst.txt"));
            assert_eq!(decoded[1].1, full_plain);
            assert_eq!(decoded[2].0.pathname(), Some("after.txt"));
            assert_eq!(decoded[2].1, b"aligned-tail");
        }

        for chunk_size in [7usize, 19, 137, 4096] {
            let decoded = read_all_chunked(&zip, chunk_size, &["zstd-multi-pass"]).unwrap();
            assert_eq!(decoded.len(), 3, "chunk_size={chunk_size}");
            assert_eq!(decoded[0].1, full_plain);
            assert_eq!(decoded[1].1, full_plain);
            assert_eq!(decoded[2].1, b"aligned-tail");
        }
    }

    struct CountingFilterStream<'a> {
        inner: libarchive_filters::chain::FilterChain<'a>,
        peek_calls: usize,
        max_peek_min: usize,
    }

    impl<'a> CountingFilterStream<'a> {
        fn new(inner: libarchive_filters::chain::FilterChain<'a>) -> Self {
            Self {
                inner,
                peek_calls: 0,
                max_peek_min: 0,
            }
        }
    }

    impl ReadStream for CountingFilterStream<'_> {
        fn peek(&mut self, min: usize) -> ArchiveResult<&[u8]> {
            self.peek_calls += 1;
            self.max_peek_min = self.max_peek_min.max(min);
            self.inner.peek(min)
        }

        fn consume(&mut self, amount: u64) -> ArchiveResult<u64> {
            self.inner.consume(amount)
        }

        fn skip(&mut self, amount: u64) -> ArchiveResult<u64> {
            self.inner.skip(amount)
        }

        fn read_into(&mut self, dst: &mut [u8]) -> ArchiveResult<usize> {
            self.inner.read_into(dst)
        }

        fn can_skip(&self) -> bool {
            self.inner.can_skip()
        }

        fn can_seek(&self) -> bool {
            self.inner.can_seek()
        }

        fn seek(&mut self, offset: i64, whence: SeekWhence) -> ArchiveResult<u64> {
            self.inner.seek(offset, whence)
        }

        fn position(&self) -> u64 {
            self.inner.position()
        }

        fn is_eof(&self) -> bool {
            self.inner.is_eof()
        }
    }

    impl libarchive_engine::read::FilterStream for CountingFilterStream<'_> {
        fn filter_count(&self) -> usize {
            self.inner.filter_count()
        }

        fn filter_code(&self, index: i32) -> Option<libarchive_core::codes::FilterCode> {
            self.inner.filter_code(index)
        }

        fn filter_name(&self, index: i32) -> Option<&str> {
            self.inner.filter_name(index)
        }

        fn filter_bytes(&self, index: i32) -> Option<u64> {
            self.inner.filter_bytes(index)
        }

        fn active_filter_codes(&self) -> Vec<libarchive_core::codes::FilterCode> {
            self.inner.active_filter_codes()
        }

        fn active_filter_names(&self) -> Vec<&str> {
            self.inner.active_filter_names()
        }

        fn raw_bytes_read(&self) -> u64 {
            self.inner.raw_bytes_read()
        }

        fn header_metadata(&self) -> Option<libarchive_filters::traits::FilterHeaderMetadata> {
            self.inner.header_metadata()
        }

        fn take_slice(&mut self, max_len: usize) -> ArchiveResult<usize> {
            self.inner.take_slice(max_len)
        }

        fn last_slice(&self) -> &[u8] {
            self.inner.last_slice()
        }
    }

    #[test]
    fn decrypt_lookahead_short_circuits_and_avoids_quadratic_compaction() {
        use libarchive_core::state::{ArchiveBase, ArchiveMagic};
        use libarchive_engine::read::PassphraseStore;
        use libarchive_filters::chain::FilterChain;

        let total_len = DECRYPT_BUF_SIZE * 3 + 123;
        let plain: Vec<u8> = (0..total_len)
            .map(|i| ((i.wrapping_mul(131) ^ (i >> 7)) & 0xff) as u8)
            .collect();

        // Encrypt with ZipCrypto.
        let mut enc = ZipCrypto::new(b"perf-key");
        let mut ct = plain.clone();
        enc.encrypt_in_place(&mut ct);

        // 1. 1-byte ByteIn::read_byte loop (PPMd8 access pattern) over > 3x DECRYPT_BUF_SIZE.
        {
            let chain = FilterChain::from_source(Box::new(MemoryReadSource::new(&ct))).unwrap();
            let mut stream = CountingFilterStream::new(chain);
            let mut base = ArchiveBase::new(ArchiveMagic::Read);
            let mut passphrases = PassphraseStore::new();
            let mut decrypt = DecryptBuf::default();
            decrypt.ensure_buf();
            decrypt.cipher = Some(ActiveCipher::ZipCrypto(ZipCrypto::new(b"perf-key")));

            let mut remaining = total_len as i64;
            let mut comp_read = 0i64;
            let mut out = Vec::with_capacity(total_len);

            {
                let mut ctx = ReadContext::new(&mut base, &mut stream, &mut passphrases, 0, None);
                let mut adapter = DecryptReadAdapter {
                    ctx: &mut ctx,
                    decrypt: &mut decrypt,
                    entry_bytes_remaining: &mut remaining,
                    entry_compressed_bytes_read: &mut comp_read,
                    length_at_end: false,
                    eof_hit: false,
                };
                for i in 0..total_len {
                    out.push(adapter.read_byte());
                    assert!(!adapter.eof_hit);
                    // After reading 1 byte of the first full window, `pos` must advance
                    // without compacting the 64 KiB buffer back to offset 0.
                    if i == 0 {
                        assert_eq!(adapter.decrypt.pos, 1);
                        assert_eq!(adapter.decrypt.len, DECRYPT_BUF_SIZE);
                    } else if i == 100 {
                        assert_eq!(adapter.decrypt.pos, 101);
                        assert_eq!(adapter.decrypt.len, DECRYPT_BUF_SIZE);
                    }
                }
            }

            assert_eq!(out, plain);
            assert_eq!(remaining, 0);
            assert_eq!(comp_read, total_len as i64);
            // Expect only 1 upstream peek per 64 KiB window (4 windows total), not O(N)!
            assert!(
                stream.peek_calls <= 6,
                "expected O(N / 64KiB) upstream peeks, got {}",
                stream.peek_calls
            );
            assert_eq!(stream.max_peek_min, 1);
        }

        // 2. Multi-byte peek_decrypted across the 64 KiB window boundary (Bzip2 read_bits pattern)
        //    and over small 7-byte upstream chunks.
        for chunk_size in [DECRYPT_BUF_SIZE, 7usize] {
            let src = ChunkedReader {
                data: &ct,
                pos: 0,
                max_chunk: chunk_size,
            };
            let chain = FilterChain::from_source(Box::new(IoReadSource::new(src))).unwrap();
            let mut stream = CountingFilterStream::new(chain);
            let mut base = ArchiveBase::new(ArchiveMagic::Read);
            let mut passphrases = PassphraseStore::new();
            let mut decrypt = DecryptBuf::default();
            decrypt.ensure_buf();
            decrypt.cipher = Some(ActiveCipher::ZipCrypto(ZipCrypto::new(b"perf-key")));

            let mut remaining = total_len as i64;
            let mut comp_read = 0i64;
            let mut out = Vec::with_capacity(total_len);

            {
                let mut ctx = ReadContext::new(&mut base, &mut stream, &mut passphrases, 0, None);
                let mut adapter = DecryptReadAdapter {
                    ctx: &mut ctx,
                    decrypt: &mut decrypt,
                    entry_bytes_remaining: &mut remaining,
                    entry_compressed_bytes_read: &mut comp_read,
                    length_at_end: false,
                    eof_hit: false,
                };
                // Step by 3 bytes (coprime to 65536) so we straddle every 64 KiB boundary.
                while *adapter.entry_bytes_remaining > 0 {
                    let req = usize::try_from(*adapter.entry_bytes_remaining)
                        .unwrap()
                        .min(5);
                    let peeked = adapter.peek_decrypted(req).unwrap();
                    assert!(
                        peeked.len() >= req,
                        "chunk_size={chunk_size} expected >= {req} bytes, got {}",
                        peeked.len()
                    );
                    let take = req.min(3);
                    out.extend_from_slice(&peeked[..take]);
                    adapter.consume_decrypted(take).unwrap();
                }
            }

            assert_eq!(out, plain, "chunk_size={chunk_size}");
            if chunk_size == DECRYPT_BUF_SIZE {
                assert!(
                    stream.peek_calls <= 8,
                    "expected O(N / 64KiB) upstream peeks, got {}",
                    stream.peek_calls
                );
            }
        }

        // 3. Direct fill_encrypted_lookahead compaction threshold (Deflate/Deflate64/LZMA/XZ).
        {
            let chain = FilterChain::from_source(Box::new(MemoryReadSource::new(&ct))).unwrap();
            let mut stream = CountingFilterStream::new(chain);
            let mut base = ArchiveBase::new(ArchiveMagic::Read);
            let mut passphrases = PassphraseStore::new();
            let mut decrypt = DecryptBuf::default();
            decrypt.ensure_buf();
            decrypt.cipher = Some(ActiveCipher::ZipCrypto(ZipCrypto::new(b"perf-key")));

            {
                let mut ctx = ReadContext::new(&mut base, &mut stream, &mut passphrases, 0, None);
                let avail0 = decrypt
                    .fill_encrypted_lookahead(&mut ctx, 1, DECRYPT_BUF_SIZE)
                    .unwrap();
                assert_eq!(avail0, DECRYPT_BUF_SIZE);
                assert_eq!(decrypt.pos, 0);
                assert_eq!(decrypt.len, DECRYPT_BUF_SIZE);
            }
            let peeks_after_initial = stream.peek_calls;

            // Consume 1 byte: pos < cap/2 and tail_space == 0, so fill_encrypted_lookahead
            // must neither compact nor issue an upstream peek.
            {
                let mut ctx = ReadContext::new(&mut base, &mut stream, &mut passphrases, 0, None);
                decrypt.consume_bytes(&mut ctx, 1).unwrap();
                let avail1 = decrypt
                    .fill_encrypted_lookahead(&mut ctx, 1, DECRYPT_BUF_SIZE)
                    .unwrap();
                assert_eq!(avail1, DECRYPT_BUF_SIZE - 1);
                assert_eq!(decrypt.pos, 1);
                assert_eq!(decrypt.len, DECRYPT_BUF_SIZE);
            }
            assert_eq!(stream.peek_calls, peeks_after_initial);

            // Consume up to cap/2: now pos >= cap/2 triggers a single compaction + refill.
            {
                let mut ctx = ReadContext::new(&mut base, &mut stream, &mut passphrases, 0, None);
                decrypt
                    .consume_bytes(&mut ctx, DECRYPT_BUF_SIZE / 2 - 1)
                    .unwrap();
                assert_eq!(decrypt.pos, DECRYPT_BUF_SIZE / 2);
                let avail2 = decrypt
                    .fill_encrypted_lookahead(&mut ctx, 1, DECRYPT_BUF_SIZE)
                    .unwrap();
                assert_eq!(avail2, DECRYPT_BUF_SIZE);
                assert_eq!(decrypt.pos, 0);
                assert_eq!(decrypt.len, DECRYPT_BUF_SIZE);
                assert_eq!(
                    decrypt.decrypted_slice(16),
                    &plain[DECRYPT_BUF_SIZE / 2..DECRYPT_BUF_SIZE / 2 + 16]
                );
            }
        }
    }

    #[test]
    fn large_encrypted_bzip2_entries_cross_multiple_decrypt_windows() {
        // High-entropy deterministic payload so bzip2 output spans > 2x DECRYPT_BUF_SIZE (128+ KiB).
        let mut state: u64 = 0x9E37_79B9_7F4A_7C15;
        let plain: Vec<u8> = (0..180_000)
            .map(|_| {
                state = state
                    .wrapping_mul(6364136223846793005)
                    .wrapping_add(1442695040888963407);
                (state >> 56) as u8
            })
            .collect();
        let bz2 = bzip2_compress(&plain, 1).unwrap();
        assert!(
            bz2.len() > DECRYPT_BUF_SIZE * 2,
            "expected bzip2 payload > 128 KiB to cross multiple windows, got {} bytes",
            bz2.len()
        );
        let plain_crc = crc32(&plain);

        // 1. ZipCrypto + Bzip2 (known size).
        let mut zc = ZipCrypto::new(b"bz2-big-pass");
        let mut zc_hdr = [1u8, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, (plain_crc >> 24) as u8];
        zc.encrypt_in_place(&mut zc_hdr);
        let mut zc_ct = bz2.clone();
        zc.encrypt_in_place(&mut zc_ct);
        let mut zc_body = zc_hdr.to_vec();
        zc_body.extend_from_slice(&zc_ct);
        let e_zc = TestZipEntry {
            method: COMP_BZIP2,
            flags: ZIP_UTF8_NAME | ZIP_ENCRYPTED,
            comp_data: zc_body,
            ..TestZipEntry::stored(b"big_zc.bz2.bin", &plain)
        };

        // 2. WinZip AES-256 (AE-2, streaming ZIP_LENGTH_AT_END + data descriptor) + Bzip2.
        let strength = WinZipAesStrength::Aes256;
        let salt: Vec<u8> = (0..strength.salt_len()).map(|i| (i as u8) ^ 0x6D).collect();
        let keys = WinZipAesKeys::derive(b"bz2-big-pass", &salt, strength).unwrap();
        let mut aes = AesCtr::new(keys.encryption_key()).unwrap();
        let mut aes_ct = bz2;
        aes.apply_keystream(&mut aes_ct).unwrap();
        let mut hmac = HmacSha1::new(keys.authentication_key());
        hmac.update(&aes_ct);
        let tag = hmac.finalize_winzip_auth_code();

        let mut aes_body = Vec::with_capacity(salt.len() + 2 + aes_ct.len() + tag.len());
        aes_body.extend_from_slice(&salt);
        aes_body.extend_from_slice(&keys.password_verifier());
        aes_body.extend_from_slice(&aes_ct);
        aes_body.extend_from_slice(&tag);

        let mut aes_extra = [0u8; 11];
        le16enc(&mut aes_extra[0..2], 0x9901);
        le16enc(&mut aes_extra[2..4], 7);
        le16enc(&mut aes_extra[4..6], AES_VENDOR_AE_2);
        aes_extra[6] = b'A';
        aes_extra[7] = b'E';
        aes_extra[8] = strength.code();
        le16enc(&mut aes_extra[9..11], COMP_BZIP2);

        let e_aes = TestZipEntry {
            method: COMP_WINZIP_AES,
            flags: ZIP_UTF8_NAME | ZIP_ENCRYPTED,
            crc: 0,
            comp_data: aes_body,
            local_extra: aes_extra.to_vec(),
            cd_extra: aes_extra.to_vec(),
            use_data_descriptor: true,
            descriptor_with_sig: true,
            ..TestZipEntry::stored(b"big_aes.bz2.bin", &plain)
        };

        let e_tail = TestZipEntry::stored(b"tail.txt", b"after-big-encrypted-bz2");
        let zip = build_zip(&[e_zc, e_aes, e_tail], false);

        for seekable in [true, false] {
            let decoded = read_all_entries(&zip, seekable, None, &["bz2-big-pass"]).unwrap();
            assert_eq!(decoded.len(), 3, "seekable={seekable}");
            assert_eq!(decoded[0].1, plain, "zipcrypto seekable={seekable}");
            assert_eq!(decoded[1].1, plain, "aes256 seekable={seekable}");
            assert_eq!(decoded[2].1, b"after-big-encrypted-bz2");
        }
    }
}
