//! Pure-Rust BLAKE2s and BLAKE2sp (8-way parallel tree mode for RAR5).
//!
//! Mirrors `libarchive/archive_blake2.h`, `libarchive/archive_blake2_impl.h`,
//! `libarchive/archive_blake2s_ref.c`, and `libarchive/archive_blake2sp_ref.c`
//! with `#![forbid(unsafe_code)]`, release-safe wrapping arithmetic, and
//! zeroization of sensitive intermediate buffers.

use core::fmt;
use std::io;

use ::blake2::Digest as _;
use zeroize::Zeroize;

/// BLAKE2s input block size in bytes (64).
pub const BLAKE2S_BLOCKBYTES: usize = 64;
/// Maximum BLAKE2s digest length in bytes (32).
pub const BLAKE2S_OUTBYTES: usize = 32;
/// Maximum BLAKE2s key length in bytes (32).
pub const BLAKE2S_KEYBYTES: usize = 32;
/// BLAKE2s salt length in bytes (8).
pub const BLAKE2S_SALTBYTES: usize = 8;
/// BLAKE2s personalization length in bytes (8).
pub const BLAKE2S_PERSONALBYTES: usize = 8;
/// BLAKE2sp tree parallelism degree (8 leaves).
pub const BLAKE2SP_PARALLELISM_DEGREE: usize = 8;

const BLAKE2S_IV: [u32; 8] = [
    0x6A09_E667,
    0xBB67_AE85,
    0x3C6E_F372,
    0xA54F_F53A,
    0x510E_527F,
    0x9B05_688C,
    0x1F83_D9AB,
    0x5BE0_CD19,
];

const BLAKE2S_SIGMA: [[usize; 16]; 10] = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
    [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
    [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
    [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
    [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
    [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
    [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
    [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
    [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
];

/// Errors returned by BLAKE2s and BLAKE2sp operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Blake2Error {
    /// Requested digest length is `0` or greater than [`BLAKE2S_OUTBYTES`] (32).
    InvalidOutputLength,
    /// Key length is invalid (empty for keyed init, or greater than [`BLAKE2S_KEYBYTES`]).
    InvalidKeyLength,
    /// Output slice is smaller than the configured digest length.
    OutputBufferTooSmall,
    /// Hasher has already been finalized.
    AlreadyFinalized,
}

impl fmt::Display for Blake2Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidOutputLength => {
                write!(f, "BLAKE2s output length must be in 1..={BLAKE2S_OUTBYTES}")
            }
            Self::InvalidKeyLength => {
                write!(f, "BLAKE2s key length must be in 1..={BLAKE2S_KEYBYTES}")
            }
            Self::OutputBufferTooSmall => {
                write!(f, "output buffer is smaller than BLAKE2s digest length")
            }
            Self::AlreadyFinalized => write!(f, "BLAKE2s state was already finalized"),
        }
    }
}

impl std::error::Error for Blake2Error {}

/// BLAKE2s 32-byte parameter block (mirrors `struct blake2s_param__`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Blake2sParam {
    /// Digest output length in bytes (`1..=32`).
    pub digest_length: u8,
    /// Key length in bytes (`0..=32`).
    pub key_length: u8,
    /// Tree fanout (`1` for sequential, `8` for BLAKE2sp).
    pub fanout: u8,
    /// Maximal tree depth (`1` for sequential, `2` for BLAKE2sp).
    pub depth: u8,
    /// Maximal leaf byte length (`0` for unlimited).
    pub leaf_length: u32,
    /// Node offset in tree mode.
    pub node_offset: u32,
    /// XOF output length (`0` for standard BLAKE2s/BLAKE2sp).
    pub xof_length: u16,
    /// Node depth (`0` for leaves, `1` for BLAKE2sp root).
    pub node_depth: u8,
    /// Inner hash byte length (`0` for sequential, `32` for BLAKE2sp).
    pub inner_length: u8,
    /// Optional 8-byte salt.
    pub salt: [u8; BLAKE2S_SALTBYTES],
    /// Optional 8-byte personalization string.
    pub personal: [u8; BLAKE2S_PERSONALBYTES],
}

impl Blake2sParam {
    /// Creates a sequential BLAKE2s parameter block for the given digest and
    /// key lengths.
    #[must_use]
    pub const fn sequential(digest_length: u8, key_length: u8) -> Self {
        Self {
            digest_length,
            key_length,
            fanout: 1,
            depth: 1,
            leaf_length: 0,
            node_offset: 0,
            xof_length: 0,
            node_depth: 0,
            inner_length: 0,
            salt: [0; BLAKE2S_SALTBYTES],
            personal: [0; BLAKE2S_PERSONALBYTES],
        }
    }

    /// Encodes the parameter block into eight little-endian 32-bit words.
    #[must_use]
    pub fn to_words(&self) -> [u32; 8] {
        let xof_le = self.xof_length.to_le_bytes();
        [
            u32::from_le_bytes([self.digest_length, self.key_length, self.fanout, self.depth]),
            self.leaf_length,
            self.node_offset,
            u32::from_le_bytes([xof_le[0], xof_le[1], self.node_depth, self.inner_length]),
            u32::from_le_bytes([self.salt[0], self.salt[1], self.salt[2], self.salt[3]]),
            u32::from_le_bytes([self.salt[4], self.salt[5], self.salt[6], self.salt[7]]),
            u32::from_le_bytes([
                self.personal[0],
                self.personal[1],
                self.personal[2],
                self.personal[3],
            ]),
            u32::from_le_bytes([
                self.personal[4],
                self.personal[5],
                self.personal[6],
                self.personal[7],
            ]),
        ]
    }
}

/// Streaming BLAKE2s hasher (mirrors `blake2s_state`).
#[derive(Clone)]
pub struct Blake2s {
    h: [u32; 8],
    t: [u32; 2],
    f: [u32; 2],
    buf: [u8; BLAKE2S_BLOCKBYTES],
    buflen: usize,
    outlen: usize,
    last_node: bool,
}

impl fmt::Debug for Blake2s {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Blake2s")
            .field("outlen", &self.outlen)
            .field("buflen", &self.buflen)
            .field("last_node", &self.last_node)
            .finish_non_exhaustive()
    }
}

impl Drop for Blake2s {
    fn drop(&mut self) {
        self.h.zeroize();
        self.t.zeroize();
        self.f.zeroize();
        self.buf.zeroize();
        self.buflen = 0;
    }
}

impl Default for Blake2s {
    #[inline]
    fn default() -> Self {
        Self::new_256()
    }
}

impl Blake2s {
    /// Creates a new unkeyed BLAKE2s-256 hasher (32-byte digest).
    #[must_use]
    pub fn new_256() -> Self {
        let param = Blake2sParam::sequential(BLAKE2S_OUTBYTES as u8, 0);
        Self::from_param_unchecked(&param, BLAKE2S_OUTBYTES)
    }

    /// Creates a new unkeyed BLAKE2s hasher with output length `outlen`
    /// (`1..=32`).
    pub fn new(outlen: usize) -> Result<Self, Blake2Error> {
        if outlen == 0 || outlen > BLAKE2S_OUTBYTES {
            return Err(Blake2Error::InvalidOutputLength);
        }
        let param = Blake2sParam::sequential(outlen as u8, 0);
        Ok(Self::from_param_unchecked(&param, outlen))
    }

    /// Creates a new keyed BLAKE2s hasher with `outlen` in `1..=32` and `key`
    /// length in `1..=32`.
    pub fn new_keyed(outlen: usize, key: &[u8]) -> Result<Self, Blake2Error> {
        if outlen == 0 || outlen > BLAKE2S_OUTBYTES {
            return Err(Blake2Error::InvalidOutputLength);
        }
        if key.is_empty() || key.len() > BLAKE2S_KEYBYTES {
            return Err(Blake2Error::InvalidKeyLength);
        }
        let param = Blake2sParam::sequential(outlen as u8, key.len() as u8);
        let mut state = Self::from_param_unchecked(&param, outlen);
        let mut block = [0u8; BLAKE2S_BLOCKBYTES];
        block[..key.len()].copy_from_slice(key);
        state.update(&block);
        block.zeroize();
        Ok(state)
    }

    /// Creates a BLAKE2s hasher from an explicit [`Blake2sParam`] block.
    pub fn with_param(param: &Blake2sParam) -> Result<Self, Blake2Error> {
        let outlen = usize::from(param.digest_length);
        if outlen == 0 || outlen > BLAKE2S_OUTBYTES {
            return Err(Blake2Error::InvalidOutputLength);
        }
        Ok(Self::from_param_unchecked(param, outlen))
    }

    fn from_param_unchecked(param: &Blake2sParam, outlen: usize) -> Self {
        let words = param.to_words();
        let mut h = BLAKE2S_IV;
        for i in 0..8 {
            h[i] ^= words[i];
        }
        Self {
            h,
            t: [0; 2],
            f: [0; 2],
            buf: [0; BLAKE2S_BLOCKBYTES],
            buflen: 0,
            outlen,
            last_node: false,
        }
    }

    /// Returns the configured digest length in bytes.
    #[inline]
    #[must_use]
    pub const fn output_len(&self) -> usize {
        self.outlen
    }

    /// Marks this instance as the final node in a tree-hashing hierarchy.
    #[inline]
    pub fn set_last_node(&mut self) {
        self.last_node = true;
    }

    #[inline]
    fn increment_counter(&mut self, inc: u32) {
        let (t0, carry) = self.t[0].overflowing_add(inc);
        self.t[0] = t0;
        self.t[1] = self.t[1].wrapping_add(u32::from(carry));
    }

    #[inline]
    fn set_last_block(&mut self) {
        if self.last_node {
            self.f[1] = u32::MAX;
        }
        self.f[0] = u32::MAX;
    }

    #[inline]
    fn is_last_block(&self) -> bool {
        self.f[0] != 0
    }

    fn compress(&mut self, block: &[u8; BLAKE2S_BLOCKBYTES]) {
        let mut m = [0u32; 16];
        let (chunks, _) = block.as_chunks::<4>();
        for (slot, chunk) in m.iter_mut().zip(chunks) {
            *slot = u32::from_le_bytes(*chunk);
        }

        let mut v = [0u32; 16];
        v[..8].copy_from_slice(&self.h);
        v[8] = BLAKE2S_IV[0];
        v[9] = BLAKE2S_IV[1];
        v[10] = BLAKE2S_IV[2];
        v[11] = BLAKE2S_IV[3];
        v[12] = self.t[0] ^ BLAKE2S_IV[4];
        v[13] = self.t[1] ^ BLAKE2S_IV[5];
        v[14] = self.f[0] ^ BLAKE2S_IV[6];
        v[15] = self.f[1] ^ BLAKE2S_IV[7];

        #[inline(always)]
        fn g(v: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize, x: u32, y: u32) {
            v[a] = v[a].wrapping_add(v[b]).wrapping_add(x);
            v[d] = (v[d] ^ v[a]).rotate_right(16);
            v[c] = v[c].wrapping_add(v[d]);
            v[b] = (v[b] ^ v[c]).rotate_right(12);
            v[a] = v[a].wrapping_add(v[b]).wrapping_add(y);
            v[d] = (v[d] ^ v[a]).rotate_right(8);
            v[c] = v[c].wrapping_add(v[d]);
            v[b] = (v[b] ^ v[c]).rotate_right(7);
        }

        for s in &BLAKE2S_SIGMA {
            g(&mut v, 0, 4, 8, 12, m[s[0]], m[s[1]]);
            g(&mut v, 1, 5, 9, 13, m[s[2]], m[s[3]]);
            g(&mut v, 2, 6, 10, 14, m[s[4]], m[s[5]]);
            g(&mut v, 3, 7, 11, 15, m[s[6]], m[s[7]]);
            g(&mut v, 0, 5, 10, 15, m[s[8]], m[s[9]]);
            g(&mut v, 1, 6, 11, 12, m[s[10]], m[s[11]]);
            g(&mut v, 2, 7, 8, 13, m[s[12]], m[s[13]]);
            g(&mut v, 3, 4, 9, 14, m[s[14]], m[s[15]]);
        }

        for i in 0..8 {
            self.h[i] ^= v[i] ^ v[i + 8];
        }
    }

    /// Feeds `data` into the BLAKE2s state.
    pub fn update(&mut self, mut data: &[u8]) {
        if data.is_empty() {
            return;
        }

        let left = self.buflen;
        let fill = BLAKE2S_BLOCKBYTES - left;

        // Strictly greater than `fill`: BLAKE2 defers compressing the final
        // full block so that `finalize` can set the last-block flag on it.
        if data.len() > fill {
            self.buflen = 0;
            self.buf[left..].copy_from_slice(&data[..fill]);
            self.increment_counter(BLAKE2S_BLOCKBYTES as u32);
            let block = self.buf;
            self.compress(&block);
            data = &data[fill..];

            while data.len() > BLAKE2S_BLOCKBYTES {
                self.increment_counter(BLAKE2S_BLOCKBYTES as u32);
                let mut chunk = [0u8; BLAKE2S_BLOCKBYTES];
                chunk.copy_from_slice(&data[..BLAKE2S_BLOCKBYTES]);
                self.compress(&chunk);
                data = &data[BLAKE2S_BLOCKBYTES..];
            }
        }

        self.buf[self.buflen..self.buflen + data.len()].copy_from_slice(data);
        self.buflen += data.len();
    }

    /// Finalizes the state in-place, writing `self.output_len()` bytes into
    /// `out` and returning the number of bytes written.
    pub fn finalize_into_ref(&mut self, out: &mut [u8]) -> Result<usize, Blake2Error> {
        if out.len() < self.outlen {
            return Err(Blake2Error::OutputBufferTooSmall);
        }
        if self.is_last_block() {
            return Err(Blake2Error::AlreadyFinalized);
        }

        self.increment_counter(self.buflen as u32);
        self.set_last_block();
        self.buf[self.buflen..].fill(0);
        let block = self.buf;
        self.compress(&block);

        let mut full = [0u8; BLAKE2S_OUTBYTES];
        for (i, word) in self.h.iter().enumerate() {
            full[i * 4..(i + 1) * 4].copy_from_slice(&word.to_le_bytes());
        }

        let len = self.outlen;
        out[..len].copy_from_slice(&full[..len]);
        full.zeroize();
        Ok(len)
    }

    /// Consumes the hasher and writes the digest into `out`.
    pub fn finalize_into(mut self, out: &mut [u8]) -> Result<usize, Blake2Error> {
        self.finalize_into_ref(out)
    }

    /// Consumes the hasher and returns the digest bytes as a `Vec<u8>`.
    #[must_use]
    pub fn finalize(mut self) -> Vec<u8> {
        let mut out = vec![0u8; self.outlen];
        let _ = self.finalize_into_ref(&mut out);
        out
    }

    /// Consumes the hasher and returns a 32-byte digest array if configured
    /// with `outlen == 32`.
    pub fn finalize_256(mut self) -> Result<[u8; BLAKE2S_OUTBYTES], Blake2Error> {
        if self.outlen != BLAKE2S_OUTBYTES {
            return Err(Blake2Error::InvalidOutputLength);
        }
        let mut out = [0u8; BLAKE2S_OUTBYTES];
        self.finalize_into_ref(&mut out)?;
        Ok(out)
    }
}

impl io::Write for Blake2s {
    #[inline]
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.update(buf);
        Ok(buf.len())
    }

    #[inline]
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Computes a oneshot BLAKE2s digest of `data` with output length `outlen`
/// (`1..=32`) and optional key (`1..=32` bytes if `Some`, or empty slice
/// treated as unkeyed).
pub fn blake2s(outlen: usize, data: &[u8], key: Option<&[u8]>) -> Result<Vec<u8>, Blake2Error> {
    let mut state = match key {
        Some(k) if !k.is_empty() => Blake2s::new_keyed(outlen, k)?,
        _ => Blake2s::new(outlen)?,
    };
    state.update(data);
    Ok(state.finalize())
}

/// Computes a oneshot unkeyed 32-byte BLAKE2s-256 digest of `data`.
#[inline]
#[must_use]
pub fn blake2s_256(data: &[u8]) -> [u8; BLAKE2S_OUTBYTES] {
    let mut hasher = ::blake2::Blake2s256::new();
    hasher.update(data);
    let digest = hasher.finalize();
    let mut out = [0u8; BLAKE2S_OUTBYTES];
    out.copy_from_slice(&digest);
    out
}

/// Streaming BLAKE2sp (8-way parallel tree mode) hasher, matching
/// `archive_blake2sp_ref.c` and used for RAR5 file checksum verification.
#[derive(Clone)]
pub struct Blake2sp {
    leaves: [Blake2s; BLAKE2SP_PARALLELISM_DEGREE],
    root: Blake2s,
    buf: [u8; BLAKE2SP_PARALLELISM_DEGREE * BLAKE2S_BLOCKBYTES],
    buflen: usize,
    outlen: usize,
    finalized: bool,
}

impl fmt::Debug for Blake2sp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Blake2sp")
            .field("outlen", &self.outlen)
            .field("buflen", &self.buflen)
            .field("finalized", &self.finalized)
            .finish_non_exhaustive()
    }
}

impl Drop for Blake2sp {
    fn drop(&mut self) {
        self.buf.zeroize();
        self.buflen = 0;
    }
}

impl Default for Blake2sp {
    #[inline]
    fn default() -> Self {
        Self::new_256()
    }
}

impl Blake2sp {
    fn init_leaf(outlen: usize, keylen: usize, offset: u32) -> Blake2s {
        let param = Blake2sParam {
            digest_length: outlen as u8,
            key_length: keylen as u8,
            fanout: BLAKE2SP_PARALLELISM_DEGREE as u8,
            depth: 2,
            leaf_length: 0,
            node_offset: offset,
            xof_length: 0,
            node_depth: 0,
            inner_length: BLAKE2S_OUTBYTES as u8,
            salt: [0; BLAKE2S_SALTBYTES],
            personal: [0; BLAKE2S_PERSONALBYTES],
        };
        // Leaf instances output `inner_length` (32 bytes) regardless of the
        // tree's final `digest_length`.
        Blake2s::from_param_unchecked(&param, BLAKE2S_OUTBYTES)
    }

    fn init_root(outlen: usize, keylen: usize) -> Blake2s {
        let param = Blake2sParam {
            digest_length: outlen as u8,
            key_length: keylen as u8,
            fanout: BLAKE2SP_PARALLELISM_DEGREE as u8,
            depth: 2,
            leaf_length: 0,
            node_offset: 0,
            xof_length: 0,
            node_depth: 1,
            inner_length: BLAKE2S_OUTBYTES as u8,
            salt: [0; BLAKE2S_SALTBYTES],
            personal: [0; BLAKE2S_PERSONALBYTES],
        };
        Blake2s::from_param_unchecked(&param, outlen)
    }

    fn init_internal(outlen: usize, keylen: usize) -> Self {
        let mut root = Self::init_root(outlen, keylen);
        root.set_last_node();

        let mut leaves = core::array::from_fn(|i| Self::init_leaf(outlen, keylen, i as u32));
        leaves[BLAKE2SP_PARALLELISM_DEGREE - 1].set_last_node();

        Self {
            leaves,
            root,
            buf: [0u8; BLAKE2SP_PARALLELISM_DEGREE * BLAKE2S_BLOCKBYTES],
            buflen: 0,
            outlen,
            finalized: false,
        }
    }

    /// Creates a new unkeyed BLAKE2sp-256 hasher (32-byte digest, as used by
    /// RAR5).
    #[must_use]
    pub fn new_256() -> Self {
        Self::init_internal(BLAKE2S_OUTBYTES, 0)
    }

    /// Creates a new unkeyed BLAKE2sp hasher with output length `outlen`
    /// (`1..=32`).
    pub fn new(outlen: usize) -> Result<Self, Blake2Error> {
        if outlen == 0 || outlen > BLAKE2S_OUTBYTES {
            return Err(Blake2Error::InvalidOutputLength);
        }
        Ok(Self::init_internal(outlen, 0))
    }

    /// Creates a new keyed BLAKE2sp hasher with `outlen` in `1..=32` and `key`
    /// length in `1..=32`.
    pub fn new_keyed(outlen: usize, key: &[u8]) -> Result<Self, Blake2Error> {
        if outlen == 0 || outlen > BLAKE2S_OUTBYTES {
            return Err(Blake2Error::InvalidOutputLength);
        }
        if key.is_empty() || key.len() > BLAKE2S_KEYBYTES {
            return Err(Blake2Error::InvalidKeyLength);
        }
        let mut state = Self::init_internal(outlen, key.len());
        let mut block = [0u8; BLAKE2S_BLOCKBYTES];
        block[..key.len()].copy_from_slice(key);
        for leaf in &mut state.leaves {
            leaf.update(&block);
        }
        block.zeroize();
        Ok(state)
    }

    /// Returns the configured digest length in bytes.
    #[inline]
    #[must_use]
    pub const fn output_len(&self) -> usize {
        self.outlen
    }

    /// Feeds `data` into the BLAKE2sp state.
    pub fn update(&mut self, mut data: &[u8]) {
        const STRIPE: usize = BLAKE2SP_PARALLELISM_DEGREE * BLAKE2S_BLOCKBYTES;
        if data.is_empty() {
            return;
        }

        let mut left = self.buflen;
        let fill = STRIPE - left;

        if left > 0 && data.len() >= fill {
            self.buf[left..].copy_from_slice(&data[..fill]);
            for (i, leaf) in self.leaves.iter_mut().enumerate() {
                let start = i * BLAKE2S_BLOCKBYTES;
                leaf.update(&self.buf[start..start + BLAKE2S_BLOCKBYTES]);
            }
            data = &data[fill..];
            left = 0;
        }

        while data.len() >= STRIPE {
            for (i, leaf) in self.leaves.iter_mut().enumerate() {
                let start = i * BLAKE2S_BLOCKBYTES;
                leaf.update(&data[start..start + BLAKE2S_BLOCKBYTES]);
            }
            data = &data[STRIPE..];
        }

        if !data.is_empty() {
            self.buf[left..left + data.len()].copy_from_slice(data);
        }
        self.buflen = left + data.len();
    }

    /// Finalizes the state in-place, writing `self.output_len()` bytes into
    /// `out` and returning the number of bytes written.
    pub fn finalize_into_ref(&mut self, out: &mut [u8]) -> Result<usize, Blake2Error> {
        if out.len() < self.outlen {
            return Err(Blake2Error::OutputBufferTooSmall);
        }
        if self.finalized {
            return Err(Blake2Error::AlreadyFinalized);
        }
        self.finalized = true;

        let mut leaf_hashes = [[0u8; BLAKE2S_OUTBYTES]; BLAKE2SP_PARALLELISM_DEGREE];
        for i in 0..BLAKE2SP_PARALLELISM_DEGREE {
            let offset = i * BLAKE2S_BLOCKBYTES;
            if self.buflen > offset {
                let remaining = (self.buflen - offset).min(BLAKE2S_BLOCKBYTES);
                self.leaves[i].update(&self.buf[offset..offset + remaining]);
            }
            self.leaves[i].finalize_into_ref(&mut leaf_hashes[i])?;
        }

        for hash in &leaf_hashes {
            self.root.update(hash);
        }
        for hash in &mut leaf_hashes {
            hash.zeroize();
        }

        self.root.finalize_into_ref(out)
    }

    /// Consumes the hasher and writes the digest into `out`.
    pub fn finalize_into(mut self, out: &mut [u8]) -> Result<usize, Blake2Error> {
        self.finalize_into_ref(out)
    }

    /// Consumes the hasher and returns the digest bytes as a `Vec<u8>`.
    #[must_use]
    pub fn finalize(mut self) -> Vec<u8> {
        let mut out = vec![0u8; self.outlen];
        let _ = self.finalize_into_ref(&mut out);
        out
    }

    /// Consumes the hasher and returns a 32-byte digest array if configured
    /// with `outlen == 32`.
    pub fn finalize_256(mut self) -> Result<[u8; BLAKE2S_OUTBYTES], Blake2Error> {
        if self.outlen != BLAKE2S_OUTBYTES {
            return Err(Blake2Error::InvalidOutputLength);
        }
        let mut out = [0u8; BLAKE2S_OUTBYTES];
        self.finalize_into_ref(&mut out)?;
        Ok(out)
    }
}

impl io::Write for Blake2sp {
    #[inline]
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.update(buf);
        Ok(buf.len())
    }

    #[inline]
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Computes a oneshot BLAKE2sp digest of `data` with output length `outlen`
/// (`1..=32`) and optional key (`1..=32` bytes if `Some`, or empty slice
/// treated as unkeyed).
pub fn blake2sp(outlen: usize, data: &[u8], key: Option<&[u8]>) -> Result<Vec<u8>, Blake2Error> {
    let mut state = match key {
        Some(k) if !k.is_empty() => Blake2sp::new_keyed(outlen, k)?,
        _ => Blake2sp::new(outlen)?,
    };
    state.update(data);
    Ok(state.finalize())
}

/// Computes a oneshot unkeyed 32-byte BLAKE2sp-256 digest of `data` (RAR5).
#[must_use]
pub fn blake2sp_256(data: &[u8]) -> [u8; BLAKE2S_OUTBYTES] {
    let mut state = Blake2sp::new_256();
    state.update(data);
    let mut out = [0u8; BLAKE2S_OUTBYTES];
    let _ = state.finalize_into_ref(&mut out);
    out
}

/// Computes a oneshot keyed 32-byte BLAKE2sp-256 digest of `data`.
pub fn blake2sp_256_keyed(data: &[u8], key: &[u8]) -> Result<[u8; BLAKE2S_OUTBYTES], Blake2Error> {
    let mut state = Blake2sp::new_keyed(BLAKE2S_OUTBYTES, key)?;
    state.update(data);
    state.finalize_256()
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use ::blake2::digest::{KeyInit as _, Mac as _};

    use super::*;
    use crate::crypto::digest::to_hex_lower;

    #[test]
    fn blake2s_rfc7693_vectors() {
        assert_eq!(
            to_hex_lower(&blake2s_256(b"")),
            "69217a3079908094e11121d042354a7c1f55b6482ca1a51e1b250dfd1ed0eef9"
        );
        assert_eq!(
            to_hex_lower(&blake2s_256(b"abc")),
            "508c5e8c327c14e2e1a72ba34eeb452f37458b209ed63a294d999b4c86675982"
        );
        // Verify our reference Blake2s matches the `blake2` crate across
        // block boundaries (0..=260 bytes).
        for len in [0usize, 1, 3, 63, 64, 65, 127, 128, 129, 256, 260] {
            let data: Vec<u8> = (0..len).map(|i| (i & 0xff) as u8).collect();
            let crate_hash = blake2s_256(&data);
            let ref_hash = Blake2s::new_256().finalize_with_data(&data);
            assert_eq!(ref_hash, crate_hash, "mismatch at len={len}");
        }
    }

    trait TestExt {
        fn finalize_with_data(self, data: &[u8]) -> [u8; 32];
    }

    impl TestExt for Blake2s {
        fn finalize_with_data(mut self, data: &[u8]) -> [u8; 32] {
            self.update(data);
            self.finalize_256().unwrap()
        }
    }

    #[test]
    fn blake2s_keyed_matches_rustcrypto_mac() {
        let key: Vec<u8> = (0..32u8).collect();
        for len in [0usize, 1, 63, 64, 65, 128, 192] {
            let data: Vec<u8> = (0..len).map(|i| (i & 0xff) as u8).collect();

            let mut mac = ::blake2::Blake2sMac256::new_from_slice(&key).unwrap();
            mac.update(&data);
            let expected = mac.finalize().into_bytes();

            let got = blake2s(32, &data, Some(&key)).unwrap();
            assert_eq!(got.as_slice(), expected.as_slice(), "keyed len={len}");
        }
    }

    #[test]
    fn blake2s_streaming_all_chunk_sizes() {
        let data: Vec<u8> = (0..300usize).map(|i| (i & 0xff) as u8).collect();
        let expected = blake2s_256(&data);
        for step in [1, 2, 7, 16, 31, 63, 64, 65, 128, 255] {
            let mut h = Blake2s::new_256();
            for chunk in data.chunks(step) {
                h.update(chunk);
            }
            assert_eq!(h.finalize_256().unwrap(), expected, "step={step}");
        }
    }

    #[test]
    fn blake2sp_known_answer_vectors() {
        let cases: &[(usize, &str)] = &[
            (
                0,
                "dd0e891776933f43c7d032b08a917e25741f8aa9a12c12e1cac8801500f2ca4f",
            ),
            (
                1,
                "a6b9eecc25227ad788c99d3f236debc8da408849e9a5178978727a81457f7239",
            ),
            (
                63,
                "1024c940be7341449b5010522b509f65bbdc1287b455c2bb7f72b2c92fd0d189",
            ),
            (
                64,
                "52603b6cbfad4966cb044cb267568385cf35f21e6c45cf30aed19832cb51e9f5",
            ),
            (
                65,
                "fff24d3cc729d395daf978b0157306cb495797e6c8dca1731d2f6f81b849baae",
            ),
            (
                511,
                "50285271956932d39b0967202b56006cbb6d738ee29e5a867edf72c8c4386f1b",
            ),
            (
                512,
                "322ce06cc141a0b3d89bcdcfcb385975dbca56e5719a78c34000fcec2e15b55d",
            ),
            (
                513,
                "1336628c7f1541c7815fc0ff1fb5dfb07a85cf5a17a2872a3ce4b322d4a03d0b",
            ),
            (
                1024,
                "c9f79171d19c3703b7ebf9f762ce3fd24b302e2281f72da31a65014ff923c859",
            ),
        ];

        for &(len, expected_hex) in cases {
            let data: Vec<u8> = (0..len).map(|i| (i & 0xff) as u8).collect();
            let digest = blake2sp_256(&data);
            assert_eq!(to_hex_lower(&digest), expected_hex, "blake2sp len={len}");
        }
    }

    #[test]
    fn blake2sp_streaming_and_keyed_consistency() {
        let key: Vec<u8> = (0..32u8).collect();
        let data: Vec<u8> = (0..1600usize)
            .map(|i| (i.wrapping_mul(13) & 0xff) as u8)
            .collect();

        let expected_unkeyed = blake2sp_256(&data);
        let expected_keyed = blake2sp_256_keyed(&data, &key).unwrap();
        assert_ne!(expected_unkeyed, expected_keyed);

        for step in [1, 7, 63, 64, 65, 255, 511, 512, 513, 1000] {
            let mut h_unkeyed = Blake2sp::new_256();
            let mut h_keyed = Blake2sp::new_keyed(32, &key).unwrap();
            for chunk in data.chunks(step) {
                h_unkeyed.update(chunk);
                h_keyed.update(chunk);
            }
            assert_eq!(
                h_unkeyed.finalize_256().unwrap(),
                expected_unkeyed,
                "unkeyed step={step}"
            );
            assert_eq!(
                h_keyed.finalize_256().unwrap(),
                expected_keyed,
                "keyed step={step}"
            );
        }

        // Variable output length (16 bytes)
        let mut h16 = Blake2sp::new(16).unwrap();
        h16.write_all(&data).unwrap();
        let d16 = h16.finalize();
        assert_eq!(d16.len(), 16);
        assert_eq!(d16, blake2sp(16, &data, None).unwrap());
    }

    #[test]
    fn error_handling() {
        assert_eq!(
            Blake2s::new(0).unwrap_err(),
            Blake2Error::InvalidOutputLength
        );
        assert_eq!(
            Blake2s::new(33).unwrap_err(),
            Blake2Error::InvalidOutputLength
        );
        assert_eq!(
            Blake2s::new_keyed(32, &[]).unwrap_err(),
            Blake2Error::InvalidKeyLength
        );
        assert_eq!(
            Blake2s::new_keyed(32, &[0u8; 33]).unwrap_err(),
            Blake2Error::InvalidKeyLength
        );

        assert_eq!(
            Blake2sp::new(0).unwrap_err(),
            Blake2Error::InvalidOutputLength
        );
        assert_eq!(
            Blake2sp::new(33).unwrap_err(),
            Blake2Error::InvalidOutputLength
        );
        assert_eq!(
            Blake2sp::new_keyed(32, &[]).unwrap_err(),
            Blake2Error::InvalidKeyLength
        );
        assert_eq!(
            Blake2sp::new_keyed(32, &[0u8; 33]).unwrap_err(),
            Blake2Error::InvalidKeyLength
        );

        let mut s = Blake2s::new_256();
        let mut small = [0u8; 16];
        assert_eq!(
            s.finalize_into_ref(&mut small).unwrap_err(),
            Blake2Error::OutputBufferTooSmall
        );
        let mut ok_buf = [0u8; 32];
        assert_eq!(s.finalize_into_ref(&mut ok_buf).unwrap(), 32);
        assert_eq!(
            s.finalize_into_ref(&mut ok_buf).unwrap_err(),
            Blake2Error::AlreadyFinalized
        );

        let mut sp = Blake2sp::new_256();
        assert_eq!(
            sp.finalize_into_ref(&mut small).unwrap_err(),
            Blake2Error::OutputBufferTooSmall
        );
        assert_eq!(sp.finalize_into_ref(&mut ok_buf).unwrap(), 32);
        assert_eq!(
            sp.finalize_into_ref(&mut ok_buf).unwrap_err(),
            Blake2Error::AlreadyFinalized
        );
    }
}
