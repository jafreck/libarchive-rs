//! Unified streaming message digest facade (MD5, RIPEMD-160, SHA-1, SHA-256,
//! SHA-384, SHA-512).
//!
//! Mirrors `libarchive/archive_digest.c` and
//! `libarchive/archive_digest_private.h` using pure-Rust RustCrypto crates.

use core::fmt;
use core::ops::Deref;
use std::io;

use ::digest::Digest as _;

/// MD5 digest length in bytes (16).
pub const MD5_DIGEST_LEN: usize = 16;
/// RIPEMD-160 digest length in bytes (20).
pub const RMD160_DIGEST_LEN: usize = 20;
/// SHA-1 digest length in bytes (20).
pub const SHA1_DIGEST_LEN: usize = 20;
/// SHA-256 digest length in bytes (32).
pub const SHA256_DIGEST_LEN: usize = 32;
/// SHA-384 digest length in bytes (48).
pub const SHA384_DIGEST_LEN: usize = 48;
/// SHA-512 digest length in bytes (64).
pub const SHA512_DIGEST_LEN: usize = 64;
/// Maximum digest length across all supported algorithms (64).
pub const MAX_DIGEST_LEN: usize = SHA512_DIGEST_LEN;

/// Errors returned by digest operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DigestError {
    /// Destination buffer is smaller than the algorithm's digest length.
    OutputBufferTooSmall {
        /// Required length in bytes.
        required: usize,
        /// Actual provided buffer length in bytes.
        provided: usize,
    },
}

impl fmt::Display for DigestError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::OutputBufferTooSmall { required, provided } => {
                write!(
                    f,
                    "digest output buffer too small: need {required} bytes, got {provided}"
                )
            }
        }
    }
}

impl std::error::Error for DigestError {}

/// Supported message digest algorithms matching `archive_digest_private.h`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DigestAlgorithm {
    /// MD5 (128-bit / 16-byte output).
    Md5,
    /// RIPEMD-160 (160-bit / 20-byte output).
    Rmd160,
    /// SHA-1 (160-bit / 20-byte output).
    Sha1,
    /// SHA-256 (256-bit / 32-byte output).
    Sha256,
    /// SHA-384 (384-bit / 48-byte output).
    Sha384,
    /// SHA-512 (512-bit / 64-byte output).
    Sha512,
}

impl DigestAlgorithm {
    /// Returns the digest output size in bytes.
    #[inline]
    #[must_use]
    pub const fn output_len(self) -> usize {
        match self {
            Self::Md5 => MD5_DIGEST_LEN,
            Self::Rmd160 => RMD160_DIGEST_LEN,
            Self::Sha1 => SHA1_DIGEST_LEN,
            Self::Sha256 => SHA256_DIGEST_LEN,
            Self::Sha384 => SHA384_DIGEST_LEN,
            Self::Sha512 => SHA512_DIGEST_LEN,
        }
    }

    /// Returns the canonical lowercase algorithm name used by libarchive
    /// (`mtree`, `xar`, etc.).
    #[inline]
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Md5 => "md5",
            Self::Rmd160 => "rmd160",
            Self::Sha1 => "sha1",
            Self::Sha256 => "sha256",
            Self::Sha384 => "sha384",
            Self::Sha512 => "sha512",
        }
    }

    /// Parses a digest algorithm name (case-insensitive, accepting hyphenated
    /// and `ripemd160` aliases).
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        let lower = name.trim().to_ascii_lowercase();
        match lower.as_str() {
            "md5" => Some(Self::Md5),
            "rmd160" | "ripemd160" | "ripemd-160" => Some(Self::Rmd160),
            "sha1" | "sha-1" => Some(Self::Sha1),
            "sha256" | "sha-256" => Some(Self::Sha256),
            "sha384" | "sha-384" => Some(Self::Sha384),
            "sha512" | "sha-512" => Some(Self::Sha512),
            _ => None,
        }
    }
}

/// Stack-allocated digest output holding 16..=64 bytes.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct DigestOutput {
    bytes: [u8; MAX_DIGEST_LEN],
    len: usize,
}

impl DigestOutput {
    fn from_slice(slice: &[u8]) -> Self {
        let mut bytes = [0u8; MAX_DIGEST_LEN];
        let len = slice.len().min(MAX_DIGEST_LEN);
        bytes[..len].copy_from_slice(&slice[..len]);
        Self { bytes, len }
    }

    /// Returns the raw digest bytes.
    #[inline]
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes[..self.len]
    }

    /// Returns the digest length in bytes.
    #[inline]
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` if the digest has zero length.
    #[inline]
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Encodes the digest bytes as a lowercase hexadecimal string.
    #[must_use]
    pub fn to_hex(&self) -> String {
        to_hex_lower(self.as_bytes())
    }
}

impl AsRef<[u8]> for DigestOutput {
    #[inline]
    fn as_ref(&self) -> &[u8] {
        self.as_bytes()
    }
}

impl Deref for DigestOutput {
    type Target = [u8];

    #[inline]
    fn deref(&self) -> &Self::Target {
        self.as_bytes()
    }
}

impl fmt::Debug for DigestOutput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "DigestOutput({})", self.to_hex())
    }
}

impl fmt::Display for DigestOutput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

/// Encodes `bytes` as a lowercase hexadecimal string.
#[must_use]
pub fn to_hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Unified streaming digest state supporting all six libarchive hash
/// algorithms without heap allocation.
#[derive(Clone)]
pub enum StreamingDigest {
    /// MD5 streaming hasher.
    Md5(md5::Md5),
    /// RIPEMD-160 streaming hasher.
    Rmd160(ripemd::Ripemd160),
    /// SHA-1 streaming hasher.
    Sha1(sha1::Sha1),
    /// SHA-256 streaming hasher.
    Sha256(sha2::Sha256),
    /// SHA-384 streaming hasher.
    Sha384(sha2::Sha384),
    /// SHA-512 streaming hasher.
    Sha512(sha2::Sha512),
}

impl fmt::Debug for StreamingDigest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StreamingDigest")
            .field("algorithm", &self.algorithm())
            .finish()
    }
}

impl StreamingDigest {
    /// Creates a new streaming digest for `algorithm`.
    #[inline]
    #[must_use]
    pub fn new(algorithm: DigestAlgorithm) -> Self {
        match algorithm {
            DigestAlgorithm::Md5 => Self::Md5(md5::Md5::new()),
            DigestAlgorithm::Rmd160 => Self::Rmd160(ripemd::Ripemd160::new()),
            DigestAlgorithm::Sha1 => Self::Sha1(sha1::Sha1::new()),
            DigestAlgorithm::Sha256 => Self::Sha256(sha2::Sha256::new()),
            DigestAlgorithm::Sha384 => Self::Sha384(sha2::Sha384::new()),
            DigestAlgorithm::Sha512 => Self::Sha512(sha2::Sha512::new()),
        }
    }

    /// Returns the algorithm for this digest instance.
    #[inline]
    #[must_use]
    pub const fn algorithm(&self) -> DigestAlgorithm {
        match self {
            Self::Md5(_) => DigestAlgorithm::Md5,
            Self::Rmd160(_) => DigestAlgorithm::Rmd160,
            Self::Sha1(_) => DigestAlgorithm::Sha1,
            Self::Sha256(_) => DigestAlgorithm::Sha256,
            Self::Sha384(_) => DigestAlgorithm::Sha384,
            Self::Sha512(_) => DigestAlgorithm::Sha512,
        }
    }

    /// Returns the output length in bytes for this digest instance.
    #[inline]
    #[must_use]
    pub const fn output_len(&self) -> usize {
        self.algorithm().output_len()
    }

    /// Feeds `data` into the digest state.
    #[inline]
    pub fn update(&mut self, data: &[u8]) {
        match self {
            Self::Md5(h) => h.update(data),
            Self::Rmd160(h) => h.update(data),
            Self::Sha1(h) => h.update(data),
            Self::Sha256(h) => h.update(data),
            Self::Sha384(h) => h.update(data),
            Self::Sha512(h) => h.update(data),
        }
    }

    /// Resets the digest state back to its initial empty state.
    #[inline]
    pub fn reset(&mut self) {
        match self {
            Self::Md5(h) => h.reset(),
            Self::Rmd160(h) => h.reset(),
            Self::Sha1(h) => h.reset(),
            Self::Sha256(h) => h.reset(),
            Self::Sha384(h) => h.reset(),
            Self::Sha512(h) => h.reset(),
        }
    }

    /// Consumes the digest and returns the stack-allocated [`DigestOutput`].
    #[inline]
    #[must_use]
    pub fn finalize(self) -> DigestOutput {
        match self {
            Self::Md5(h) => DigestOutput::from_slice(&h.finalize()),
            Self::Rmd160(h) => DigestOutput::from_slice(&h.finalize()),
            Self::Sha1(h) => DigestOutput::from_slice(&h.finalize()),
            Self::Sha256(h) => DigestOutput::from_slice(&h.finalize()),
            Self::Sha384(h) => DigestOutput::from_slice(&h.finalize()),
            Self::Sha512(h) => DigestOutput::from_slice(&h.finalize()),
        }
    }

    /// Finalizes the current digest, resets the hasher to its initial state,
    /// and returns the [`DigestOutput`].
    #[inline]
    #[must_use]
    pub fn finalize_reset(&mut self) -> DigestOutput {
        match self {
            Self::Md5(h) => DigestOutput::from_slice(&h.finalize_reset()),
            Self::Rmd160(h) => DigestOutput::from_slice(&h.finalize_reset()),
            Self::Sha1(h) => DigestOutput::from_slice(&h.finalize_reset()),
            Self::Sha256(h) => DigestOutput::from_slice(&h.finalize_reset()),
            Self::Sha384(h) => DigestOutput::from_slice(&h.finalize_reset()),
            Self::Sha512(h) => DigestOutput::from_slice(&h.finalize_reset()),
        }
    }

    /// Consumes the digest and writes the output bytes into `out`, returning
    /// the number of bytes written.
    pub fn finalize_into(self, out: &mut [u8]) -> Result<usize, DigestError> {
        let required = self.output_len();
        if out.len() < required {
            return Err(DigestError::OutputBufferTooSmall {
                required,
                provided: out.len(),
            });
        }
        let digest = self.finalize();
        out[..required].copy_from_slice(digest.as_bytes());
        Ok(required)
    }

    /// Consumes the digest and returns the output bytes as a `Vec<u8>`.
    #[inline]
    #[must_use]
    pub fn finalize_vec(self) -> Vec<u8> {
        self.finalize().as_bytes().to_vec()
    }

    /// Consumes the digest and returns its lowercase hexadecimal string.
    #[inline]
    #[must_use]
    pub fn finalize_hex(self) -> String {
        self.finalize().to_hex()
    }
}

impl io::Write for StreamingDigest {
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

macro_rules! define_typed_hasher {
    ($(#[$meta:meta])* $name:ident, $inner:ty, $len:expr) => {
        $(#[$meta])*
        #[derive(Clone)]
        pub struct $name {
            inner: $inner,
        }

        impl Default for $name {
            #[inline]
            fn default() -> Self {
                Self::new()
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.debug_struct(stringify!($name)).finish_non_exhaustive()
            }
        }

        impl $name {
            /// Creates a new hasher instance.
            #[inline]
            #[must_use]
            pub fn new() -> Self {
                Self {
                    inner: <$inner>::new(),
                }
            }

            /// Feeds `data` into the hasher.
            #[inline]
            pub fn update(&mut self, data: &[u8]) {
                self.inner.update(data);
            }

            /// Resets the hasher to its initial empty state.
            #[inline]
            pub fn reset(&mut self) {
                self.inner.reset();
            }

            /// Consumes the hasher and returns the fixed-size digest array.
            #[inline]
            #[must_use]
            pub fn finalize(self) -> [u8; $len] {
                let raw = self.inner.finalize();
                let mut out = [0u8; $len];
                out.copy_from_slice(&raw);
                out
            }

            /// Finalizes the digest, resets the hasher, and returns the
            /// fixed-size digest array.
            #[inline]
            #[must_use]
            pub fn finalize_reset(&mut self) -> [u8; $len] {
                let raw = self.inner.finalize_reset();
                let mut out = [0u8; $len];
                out.copy_from_slice(&raw);
                out
            }

            /// Consumes the hasher and returns the lowercase hexadecimal digest.
            #[inline]
            #[must_use]
            pub fn finalize_hex(self) -> String {
                to_hex_lower(&self.finalize())
            }
        }

        impl io::Write for $name {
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
    };
}

define_typed_hasher!(
    /// Streaming MD5 hasher (`archive_md5_ctx`).
    Md5Hasher,
    md5::Md5,
    MD5_DIGEST_LEN
);

define_typed_hasher!(
    /// Streaming RIPEMD-160 hasher (`archive_rmd160_ctx`).
    Rmd160Hasher,
    ripemd::Ripemd160,
    RMD160_DIGEST_LEN
);

define_typed_hasher!(
    /// Streaming SHA-1 hasher (`archive_sha1_ctx`).
    Sha1Hasher,
    sha1::Sha1,
    SHA1_DIGEST_LEN
);

define_typed_hasher!(
    /// Streaming SHA-256 hasher (`archive_sha256_ctx`).
    Sha256Hasher,
    sha2::Sha256,
    SHA256_DIGEST_LEN
);

define_typed_hasher!(
    /// Streaming SHA-384 hasher (`archive_sha384_ctx`).
    Sha384Hasher,
    sha2::Sha384,
    SHA384_DIGEST_LEN
);

define_typed_hasher!(
    /// Streaming SHA-512 hasher (`archive_sha512_ctx`).
    Sha512Hasher,
    sha2::Sha512,
    SHA512_DIGEST_LEN
);

/// Computes a oneshot digest of `data` using `algorithm`.
#[inline]
#[must_use]
pub fn digest(algorithm: DigestAlgorithm, data: &[u8]) -> DigestOutput {
    let mut h = StreamingDigest::new(algorithm);
    h.update(data);
    h.finalize()
}

/// Computes the MD5 digest of `data`.
#[inline]
#[must_use]
pub fn md5(data: &[u8]) -> [u8; MD5_DIGEST_LEN] {
    let mut h = Md5Hasher::new();
    h.update(data);
    h.finalize()
}

/// Computes the RIPEMD-160 digest of `data`.
#[inline]
#[must_use]
pub fn rmd160(data: &[u8]) -> [u8; RMD160_DIGEST_LEN] {
    let mut h = Rmd160Hasher::new();
    h.update(data);
    h.finalize()
}

/// Computes the SHA-1 digest of `data`.
#[inline]
#[must_use]
pub fn sha1(data: &[u8]) -> [u8; SHA1_DIGEST_LEN] {
    let mut h = Sha1Hasher::new();
    h.update(data);
    h.finalize()
}

/// Computes the SHA-256 digest of `data`.
#[inline]
#[must_use]
pub fn sha256(data: &[u8]) -> [u8; SHA256_DIGEST_LEN] {
    let mut h = Sha256Hasher::new();
    h.update(data);
    h.finalize()
}

/// Computes the SHA-384 digest of `data`.
#[inline]
#[must_use]
pub fn sha384(data: &[u8]) -> [u8; SHA384_DIGEST_LEN] {
    let mut h = Sha384Hasher::new();
    h.update(data);
    h.finalize()
}

/// Computes the SHA-512 digest of `data`.
#[inline]
#[must_use]
pub fn sha512(data: &[u8]) -> [u8; SHA512_DIGEST_LEN] {
    let mut h = Sha512Hasher::new();
    h.update(data);
    h.finalize()
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use super::*;

    #[test]
    fn known_answer_vectors_all_algorithms() {
        // MD5
        assert_eq!(to_hex_lower(&md5(b"")), "d41d8cd98f00b204e9800998ecf8427e");
        assert_eq!(
            to_hex_lower(&md5(b"abc")),
            "900150983cd24fb0d6963f7d28e17f72"
        );

        // RIPEMD-160 (ISO/IEC 10118-3)
        assert_eq!(
            to_hex_lower(&rmd160(b"")),
            "9c1185a5c5e9fc54612808977ee8f548b2258d31"
        );
        assert_eq!(
            to_hex_lower(&rmd160(b"abc")),
            "8eb208f7e05d987a9b044a8e98c6b087f15a0bfc"
        );
        assert_eq!(
            to_hex_lower(&rmd160(b"abcdefghijklmnopqrstuvwxyz")),
            "f71c27109c692c1b56bbdceb5b9d2865b3708dbc"
        );

        // SHA-1
        assert_eq!(
            to_hex_lower(&sha1(b"")),
            "da39a3ee5e6b4b0d3255bfef95601890afd80709"
        );
        assert_eq!(
            to_hex_lower(&sha1(b"abc")),
            "a9993e364706816aba3e25717850c26c9cd0d89d"
        );

        // SHA-256
        assert_eq!(
            to_hex_lower(&sha256(b"")),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            to_hex_lower(&sha256(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );

        // SHA-384
        assert_eq!(
            to_hex_lower(&sha384(b"")),
            "38b060a751ac96384cd9327eb1b1e36a21fdb71114be07434c0cc7bf63f6e1da274edebfe76f65fbd51ad2f14898b95b"
        );
        assert_eq!(
            to_hex_lower(&sha384(b"abc")),
            "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7"
        );

        // SHA-512
        assert_eq!(
            to_hex_lower(&sha512(b"")),
            "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e"
        );
        assert_eq!(
            to_hex_lower(&sha512(b"abc")),
            "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
        );
    }

    #[test]
    fn streaming_facade_matches_oneshot_and_reset() {
        let algs = [
            DigestAlgorithm::Md5,
            DigestAlgorithm::Rmd160,
            DigestAlgorithm::Sha1,
            DigestAlgorithm::Sha256,
            DigestAlgorithm::Sha384,
            DigestAlgorithm::Sha512,
        ];
        let payload: Vec<u8> = (0..1024usize)
            .map(|i| (i.wrapping_mul(17) & 0xff) as u8)
            .collect();

        for alg in algs {
            let expected = digest(alg, &payload);
            assert_eq!(expected.len(), alg.output_len());
            assert!(!expected.is_empty());

            let mut streaming = StreamingDigest::new(alg);
            for chunk in payload.chunks(13) {
                streaming.update(chunk);
            }
            let first = streaming.finalize_reset();
            assert_eq!(first, expected);

            // After finalize_reset, hashing a different input yields fresh digest
            streaming.write_all(b"abc").unwrap();
            let second = streaming.finalize_reset();
            assert_eq!(second, digest(alg, b"abc"));

            // Explicit reset discards partial input
            streaming.update(b"discard me");
            streaming.reset();
            streaming.update(&payload);
            assert_eq!(streaming.clone().finalize_vec(), expected.as_bytes());
            assert_eq!(streaming.clone().finalize_hex(), expected.to_hex());

            let mut small = vec![0u8; alg.output_len() - 1];
            assert_eq!(
                streaming.clone().finalize_into(&mut small).unwrap_err(),
                DigestError::OutputBufferTooSmall {
                    required: alg.output_len(),
                    provided: alg.output_len() - 1,
                }
            );

            let mut exact = vec![0u8; alg.output_len()];
            assert_eq!(
                streaming.finalize_into(&mut exact).unwrap(),
                alg.output_len()
            );
            assert_eq!(exact.as_slice(), expected.as_bytes());
        }
    }

    #[test]
    fn algorithm_name_roundtrip_and_aliases() {
        assert_eq!(
            DigestAlgorithm::from_name("MD5"),
            Some(DigestAlgorithm::Md5)
        );
        assert_eq!(
            DigestAlgorithm::from_name("rmd160"),
            Some(DigestAlgorithm::Rmd160)
        );
        assert_eq!(
            DigestAlgorithm::from_name("RIPEMD-160"),
            Some(DigestAlgorithm::Rmd160)
        );
        assert_eq!(
            DigestAlgorithm::from_name("sha-1"),
            Some(DigestAlgorithm::Sha1)
        );
        assert_eq!(
            DigestAlgorithm::from_name("SHA-256"),
            Some(DigestAlgorithm::Sha256)
        );
        assert_eq!(
            DigestAlgorithm::from_name("sha384"),
            Some(DigestAlgorithm::Sha384)
        );
        assert_eq!(
            DigestAlgorithm::from_name("SHA512"),
            Some(DigestAlgorithm::Sha512)
        );
        assert_eq!(DigestAlgorithm::from_name("unknown"), None);

        for alg in [
            DigestAlgorithm::Md5,
            DigestAlgorithm::Rmd160,
            DigestAlgorithm::Sha1,
            DigestAlgorithm::Sha256,
            DigestAlgorithm::Sha384,
            DigestAlgorithm::Sha512,
        ] {
            assert_eq!(DigestAlgorithm::from_name(alg.name()), Some(alg));
        }
    }

    #[test]
    fn typed_hashers_streaming_and_reset() {
        let mut h = Sha256Hasher::default();
        h.update(b"a");
        h.write_all(b"bc").unwrap();
        let d1 = h.finalize_reset();
        assert_eq!(d1, sha256(b"abc"));

        h.update(b"discard");
        h.reset();
        assert_eq!(h.finalize_hex(), to_hex_lower(&sha256(b"")));
    }
}
