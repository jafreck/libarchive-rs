//! IEEE 802.3 CRC-32 checksum computation.
//!
//! Mirrors `libarchive/archive_crc32.c` (`__archive_crc32`) using pure-Rust
//! `crc32fast`.

use std::io;

/// Computes the IEEE 802.3 CRC-32 checksum of `data` starting from an initial
/// CRC of `0`.
#[inline]
#[must_use]
pub fn crc32(data: &[u8]) -> u32 {
    crc32fast::hash(data)
}

/// Updates an existing IEEE 802.3 CRC-32 checksum `crc` with `data`.
///
/// Mirrors libarchive's `__archive_crc32(crc, data, len)`. Passing `crc = 0`
/// is equivalent to [`crc32`].
#[inline]
#[must_use]
pub fn crc32_update(crc: u32, data: &[u8]) -> u32 {
    let mut hasher = crc32fast::Hasher::new_with_initial(crc);
    hasher.update(data);
    hasher.finalize()
}

/// Combines two CRC-32 values `crc1 = crc32(a)` and `crc2 = crc32(b)` given
/// `len2 = b.len()`, yielding `crc32(a || b)`.
#[inline]
#[must_use]
pub fn crc32_combine(crc1: u32, crc2: u32, len2: u64) -> u32 {
    let mut h1 = crc32fast::Hasher::new_with_initial(crc1);
    let h2 = crc32fast::Hasher::new_with_initial_len(crc2, len2);
    h1.combine(&h2);
    h1.finalize()
}

/// Streaming IEEE 802.3 CRC-32 hasher.
#[derive(Clone, Debug)]
pub struct Crc32 {
    inner: crc32fast::Hasher,
}

impl Default for Crc32 {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

impl Crc32 {
    /// Creates a new CRC-32 hasher with initial state `0`.
    #[inline]
    #[must_use]
    pub fn new() -> Self {
        Self {
            inner: crc32fast::Hasher::new(),
        }
    }

    /// Creates a new CRC-32 hasher initialized with a prior CRC value.
    #[inline]
    #[must_use]
    pub fn with_initial(crc: u32) -> Self {
        Self {
            inner: crc32fast::Hasher::new_with_initial(crc),
        }
    }

    /// Creates a new CRC-32 hasher initialized with a prior CRC value and byte
    /// count (useful when subsequently calling [`Self::combine`]).
    #[inline]
    #[must_use]
    pub fn with_initial_len(crc: u32, len: u64) -> Self {
        Self {
            inner: crc32fast::Hasher::new_with_initial_len(crc, len),
        }
    }

    /// Feeds `data` into the CRC-32 state.
    #[inline]
    pub fn update(&mut self, data: &[u8]) {
        self.inner.update(data);
    }

    /// Returns the current CRC-32 checksum without consuming the hasher.
    #[inline]
    #[must_use]
    pub fn value(&self) -> u32 {
        self.inner.clone().finalize()
    }

    /// Consumes the hasher and returns the computed CRC-32 checksum.
    #[inline]
    #[must_use]
    pub fn finalize(self) -> u32 {
        self.inner.finalize()
    }

    /// Resets the hasher to its initial empty state (`0`).
    #[inline]
    pub fn reset(&mut self) {
        self.inner.reset();
    }

    /// Returns the total number of bytes processed since creation or reset.
    #[inline]
    #[must_use]
    pub fn total_len(&self) -> u64 {
        self.inner.total_len()
    }

    /// Combines another CRC-32 hasher representing the subsequent bytes into
    /// this hasher.
    #[inline]
    pub fn combine(&mut self, other: &Self) {
        self.inner.combine(&other.inner);
    }
}

impl io::Write for Crc32 {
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

    #[test]
    fn known_answer_vectors() {
        assert_eq!(crc32(b""), 0x0000_0000);
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
        assert_eq!(
            crc32(b"The quick brown fox jumps over the lazy dog"),
            0x414F_A339
        );
    }

    #[test]
    fn incremental_update_matches_oneshot() {
        let data: Vec<u8> = (0..4096usize)
            .map(|i| (i.wrapping_mul(31) & 0xff) as u8)
            .collect();
        let expected = crc32(&data);

        for chunk_size in [1, 3, 7, 8, 15, 16, 63, 64, 127, 256] {
            let mut running = 0u32;
            let mut hasher = Crc32::new();
            for chunk in data.chunks(chunk_size) {
                running = crc32_update(running, chunk);
                hasher.update(chunk);
                assert_eq!(hasher.value(), running);
            }
            assert_eq!(running, expected);
            assert_eq!(hasher.total_len(), data.len() as u64);
            assert_eq!(hasher.finalize(), expected);
        }
    }

    #[test]
    fn empty_update_preserves_state() {
        let initial = crc32(b"hello");
        assert_eq!(crc32_update(initial, b""), initial);

        let mut hasher = Crc32::with_initial(initial);
        hasher.update(b"");
        assert_eq!(hasher.finalize(), initial);
    }

    #[test]
    fn combine_and_reset() {
        let a = b"libarchive ";
        let b = b"3.8.12 pure rust";
        let mut combined_bytes = Vec::new();
        combined_bytes.extend_from_slice(a);
        combined_bytes.extend_from_slice(b);
        let expected = crc32(&combined_bytes);

        assert_eq!(crc32_combine(crc32(a), crc32(b), b.len() as u64), expected);

        let mut h1 = Crc32::new();
        h1.update(a);
        let mut h2 = Crc32::new();
        h2.update(b);
        h1.combine(&h2);
        assert_eq!(h1.total_len(), combined_bytes.len() as u64);
        assert_eq!(h1.value(), expected);

        h1.reset();
        assert_eq!(h1.total_len(), 0);
        assert_eq!(h1.value(), 0);
        h1.write_all(b"123456789").unwrap();
        assert_eq!(h1.finalize(), 0xCBF4_3926);
    }
}
