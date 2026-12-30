//! xxHash32 checksum computation.
//!
//! Mirrors `libarchive/xxhash.c` and `libarchive/archive_xxhash.h` (used by
//! the LZ4 frame filter) using pure-Rust `twox-hash`.

use core::hash::Hasher as _;
use std::io;

/// Computes the oneshot xxHash32 checksum of `data` with the given `seed`.
///
/// Mirrors `__archive_xxhash.XXH32(data, len, seed)`.
#[inline]
#[must_use]
pub fn xxhash32(data: &[u8], seed: u32) -> u32 {
    twox_hash::XxHash32::oneshot(seed, data)
}

/// Streaming xxHash32 hasher.
///
/// Mirrors `__archive_xxhash.XXH32_init`, `XXH32_update`,
/// `XXH32_intermediateDigest`, and `XXH32_digest`.
#[derive(Clone, Debug)]
pub struct XxHash32 {
    inner: twox_hash::XxHash32,
}

impl Default for XxHash32 {
    #[inline]
    fn default() -> Self {
        Self::new(0)
    }
}

impl XxHash32 {
    /// Creates a new streaming xxHash32 hasher with the given `seed`.
    #[inline]
    #[must_use]
    pub const fn new(seed: u32) -> Self {
        Self {
            inner: twox_hash::XxHash32::with_seed(seed),
        }
    }

    /// Feeds `data` into the hasher state.
    #[inline]
    pub fn update(&mut self, data: &[u8]) {
        self.inner.write(data);
    }

    /// Computes the intermediate 32-bit digest without consuming or resetting
    /// the hasher state.
    #[inline]
    #[must_use]
    pub fn digest(&self) -> u32 {
        self.inner.finish_32()
    }

    /// Consumes the hasher and returns the final 32-bit digest.
    #[inline]
    #[must_use]
    pub fn finalize(self) -> u32 {
        self.inner.finish_32()
    }

    /// Resets the hasher state with a new `seed`.
    #[inline]
    pub fn reset(&mut self, seed: u32) {
        self.inner = twox_hash::XxHash32::with_seed(seed);
    }

    /// Returns the seed this hasher was initialized with.
    #[inline]
    #[must_use]
    pub const fn seed(&self) -> u32 {
        self.inner.seed()
    }

    /// Returns the total number of bytes written so far.
    #[inline]
    #[must_use]
    pub const fn total_len(&self) -> u64 {
        self.inner.total_len()
    }
}

impl io::Write for XxHash32 {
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

#[cfg(test)]
mod tests {
    use std::io::Write;

    use super::*;

    const PRIME32_1: u32 = 2_654_435_761;

    /// Generates the canonical xxHash sanity test buffer used by Yann Collet's
    /// reference test suite.
    fn sanity_buffer(len: usize) -> Vec<u8> {
        let mut buf = Vec::with_capacity(len);
        let mut byte_gen: u32 = PRIME32_1;
        for _ in 0..len {
            buf.push((byte_gen >> 24) as u8);
            byte_gen = byte_gen.wrapping_mul(byte_gen);
        }
        buf
    }

    #[test]
    fn official_xxhash32_vectors() {
        let buf = sanity_buffer(101);

        assert_eq!(xxhash32(&[], 0), 0x02CC_5D05);
        assert_eq!(xxhash32(&[], PRIME32_1), 0x36B7_8AE7);

        assert_eq!(xxhash32(&buf[..1], 0), 0xB85C_BEE5);
        assert_eq!(xxhash32(&buf[..1], PRIME32_1), 0xD584_5D64);

        assert_eq!(xxhash32(&buf[..14], 0), 0xE5AA_0AB4);
        assert_eq!(xxhash32(&buf[..14], PRIME32_1), 0x4481_951D);

        assert_eq!(xxhash32(&buf[..101], 0), 0x1F1A_A412);
        assert_eq!(xxhash32(&buf[..101], PRIME32_1), 0x498E_C8E2);
    }

    #[test]
    fn lz4_header_descriptor_checksum() {
        // Standard LZ4 frame descriptor bytes [FLG, BD] = [0x64, 0x70]
        // (version=01, B.Indep=1, C.Checksum=1, max block size 4MB).
        let desc = [0x64u8, 0x70u8];
        let hc = ((xxhash32(&desc, 0) >> 8) & 0xff) as u8;
        let mut streaming = XxHash32::new(0);
        streaming.update(&desc);
        assert_eq!(((streaming.finalize() >> 8) & 0xff) as u8, hc);
    }

    #[test]
    fn streaming_matches_oneshot_all_chunk_sizes() {
        let data = sanity_buffer(513);
        for seed in [0u32, 1, PRIME32_1, 0xDEAD_BEEF] {
            let expected = xxhash32(&data, seed);
            for chunk_size in [1, 2, 3, 4, 7, 15, 16, 17, 31, 32, 64, 128] {
                let mut h = XxHash32::new(seed);
                for chunk in data.chunks(chunk_size) {
                    h.update(chunk);
                }
                assert_eq!(h.seed(), seed);
                assert_eq!(h.total_len(), data.len() as u64);
                assert_eq!(h.digest(), expected);
                assert_eq!(h.finalize(), expected);
            }
        }
    }

    #[test]
    fn intermediate_digest_reset_and_io_write() {
        let mut h = XxHash32::default();
        h.update(b"hello");
        assert_eq!(h.digest(), xxhash32(b"hello", 0));
        h.update(b" world");
        assert_eq!(h.digest(), xxhash32(b"hello world", 0));

        h.reset(42);
        assert_eq!(h.seed(), 42);
        assert_eq!(h.total_len(), 0);
        h.write_all(b"streaming").unwrap();
        assert_eq!(h.finalize(), xxhash32(b"streaming", 42));
    }
}
