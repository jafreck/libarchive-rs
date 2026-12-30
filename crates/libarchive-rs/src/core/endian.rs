//! Alignment-agnostic safe endian encode/decode helpers and checked integer
//! arithmetic matching `archive_endian.h` and `archive_integer.h`.
//!
//! Every function in this module is 100% safe, panic-free on short slices or
//! integer overflow, and suitable for release-mode untrusted archive parsing.

use crate::core::error::{ArchiveError, ArchiveResult};

// ---------------------------------------------------------------------------
// Time bounds (archive_integer.h)
// ---------------------------------------------------------------------------

/// Maximum representable Unix timestamp in seconds (`TIME_MAX`).
pub const TIME_MAX: i64 = i64::MAX;

/// Minimum representable Unix timestamp in seconds (`TIME_MIN`).
pub const TIME_MIN: i64 = i64::MIN;

// ---------------------------------------------------------------------------
// Big-endian decoding (archive_endian.h)
// ---------------------------------------------------------------------------

/// Decode an unsigned 16-bit big-endian integer from the first 2 bytes of `buf`.
///
/// Mirrors `archive_be16dec`. Returns `None` if `buf.len() < 2`.
#[inline]
pub fn be16dec(buf: &[u8]) -> Option<u16> {
    let bytes: [u8; 2] = buf.get(..2)?.try_into().ok()?;
    Some(u16::from_be_bytes(bytes))
}

/// Decode an unsigned 24-bit big-endian integer from the first 3 bytes of `buf`.
///
/// Mirrors `archive_be24dec`. Returns `None` if `buf.len() < 3`.
#[inline]
pub fn be24dec(buf: &[u8]) -> Option<u32> {
    let b = buf.get(..3)?;
    Some((u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]))
}

/// Decode an unsigned 32-bit big-endian integer from the first 4 bytes of `buf`.
///
/// Mirrors `archive_be32dec`. Returns `None` if `buf.len() < 4`.
#[inline]
pub fn be32dec(buf: &[u8]) -> Option<u32> {
    let bytes: [u8; 4] = buf.get(..4)?.try_into().ok()?;
    Some(u32::from_be_bytes(bytes))
}

/// Decode an unsigned 64-bit big-endian integer from the first 8 bytes of `buf`.
///
/// Mirrors `archive_be64dec`. Returns `None` if `buf.len() < 8`.
#[inline]
pub fn be64dec(buf: &[u8]) -> Option<u64> {
    let bytes: [u8; 8] = buf.get(..8)?.try_into().ok()?;
    Some(u64::from_be_bytes(bytes))
}

// ---------------------------------------------------------------------------
// Little-endian decoding (archive_endian.h)
// ---------------------------------------------------------------------------

/// Decode an unsigned 16-bit little-endian integer from the first 2 bytes of `buf`.
///
/// Mirrors `archive_le16dec`. Returns `None` if `buf.len() < 2`.
#[inline]
pub fn le16dec(buf: &[u8]) -> Option<u16> {
    let bytes: [u8; 2] = buf.get(..2)?.try_into().ok()?;
    Some(u16::from_le_bytes(bytes))
}

/// Decode an unsigned 24-bit little-endian integer from the first 3 bytes of `buf`.
///
/// Mirrors `archive_le24dec`. Returns `None` if `buf.len() < 3`.
#[inline]
pub fn le24dec(buf: &[u8]) -> Option<u32> {
    let b = buf.get(..3)?;
    Some((u32::from(b[2]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[0]))
}

/// Decode an unsigned 32-bit little-endian integer from the first 4 bytes of `buf`.
///
/// Mirrors `archive_le32dec`. Returns `None` if `buf.len() < 4`.
#[inline]
pub fn le32dec(buf: &[u8]) -> Option<u32> {
    let bytes: [u8; 4] = buf.get(..4)?.try_into().ok()?;
    Some(u32::from_le_bytes(bytes))
}

/// Decode an unsigned 64-bit little-endian integer from the first 8 bytes of `buf`.
///
/// Mirrors `archive_le64dec`. Returns `None` if `buf.len() < 8`.
#[inline]
pub fn le64dec(buf: &[u8]) -> Option<u64> {
    let bytes: [u8; 8] = buf.get(..8)?.try_into().ok()?;
    Some(u64::from_le_bytes(bytes))
}

// ---------------------------------------------------------------------------
// Big-endian encoding (archive_endian.h)
// ---------------------------------------------------------------------------

/// Encode an unsigned 16-bit integer in big-endian order into the first 2 bytes of `buf`.
///
/// Mirrors `archive_be16enc`. Returns `None` if `buf.len() < 2`.
#[inline]
pub fn be16enc(buf: &mut [u8], value: u16) -> Option<()> {
    let dst = buf.get_mut(..2)?;
    dst.copy_from_slice(&value.to_be_bytes());
    Some(())
}

/// Encode the low 24 bits of `value` in big-endian order into the first 3 bytes of `buf`.
///
/// Returns `None` if `buf.len() < 3`.
#[inline]
pub fn be24enc(buf: &mut [u8], value: u32) -> Option<()> {
    let dst = buf.get_mut(..3)?;
    dst[0] = ((value >> 16) & 0xff) as u8;
    dst[1] = ((value >> 8) & 0xff) as u8;
    dst[2] = (value & 0xff) as u8;
    Some(())
}

/// Encode an unsigned 32-bit integer in big-endian order into the first 4 bytes of `buf`.
///
/// Mirrors `archive_be32enc`. Returns `None` if `buf.len() < 4`.
#[inline]
pub fn be32enc(buf: &mut [u8], value: u32) -> Option<()> {
    let dst = buf.get_mut(..4)?;
    dst.copy_from_slice(&value.to_be_bytes());
    Some(())
}

/// Encode an unsigned 64-bit integer in big-endian order into the first 8 bytes of `buf`.
///
/// Mirrors `archive_be64enc`. Returns `None` if `buf.len() < 8`.
#[inline]
pub fn be64enc(buf: &mut [u8], value: u64) -> Option<()> {
    let dst = buf.get_mut(..8)?;
    dst.copy_from_slice(&value.to_be_bytes());
    Some(())
}

// ---------------------------------------------------------------------------
// Little-endian encoding (archive_endian.h)
// ---------------------------------------------------------------------------

/// Encode an unsigned 16-bit integer in little-endian order into the first 2 bytes of `buf`.
///
/// Mirrors `archive_le16enc`. Returns `None` if `buf.len() < 2`.
#[inline]
pub fn le16enc(buf: &mut [u8], value: u16) -> Option<()> {
    let dst = buf.get_mut(..2)?;
    dst.copy_from_slice(&value.to_le_bytes());
    Some(())
}

/// Encode the low 24 bits of `value` in little-endian order into the first 3 bytes of `buf`.
///
/// Mirrors `archive_le24enc`. Returns `None` if `buf.len() < 3`.
#[inline]
pub fn le24enc(buf: &mut [u8], value: u32) -> Option<()> {
    let dst = buf.get_mut(..3)?;
    dst[0] = (value & 0xff) as u8;
    dst[1] = ((value >> 8) & 0xff) as u8;
    dst[2] = ((value >> 16) & 0xff) as u8;
    Some(())
}

/// Encode an unsigned 32-bit integer in little-endian order into the first 4 bytes of `buf`.
///
/// Mirrors `archive_le32enc`. Returns `None` if `buf.len() < 4`.
#[inline]
pub fn le32enc(buf: &mut [u8], value: u32) -> Option<()> {
    let dst = buf.get_mut(..4)?;
    dst.copy_from_slice(&value.to_le_bytes());
    Some(())
}

/// Encode an unsigned 64-bit integer in little-endian order into the first 8 bytes of `buf`.
///
/// Mirrors `archive_le64enc`. Returns `None` if `buf.len() < 8`.
#[inline]
pub fn le64enc(buf: &mut [u8], value: u64) -> Option<()> {
    let dst = buf.get_mut(..8)?;
    dst.copy_from_slice(&value.to_le_bytes());
    Some(())
}

// ---------------------------------------------------------------------------
// Checked integer arithmetic (archive_integer.h)
// ---------------------------------------------------------------------------

/// Checked signed 64-bit addition (`archive_ckd_add_i64`).
#[inline]
pub const fn ckd_add_i64(a: i64, b: i64) -> Option<i64> {
    a.checked_add(b)
}

/// Checked signed 64-bit subtraction (`archive_ckd_sub_i64`).
#[inline]
pub const fn ckd_sub_i64(a: i64, b: i64) -> Option<i64> {
    a.checked_sub(b)
}

/// Checked signed 64-bit multiplication (`archive_ckd_mul_i64`).
#[inline]
pub const fn ckd_mul_i64(a: i64, b: i64) -> Option<i64> {
    a.checked_mul(b)
}

/// Checked unsigned 64-bit addition (`archive_ckd_add_u64`).
#[inline]
pub const fn ckd_add_u64(a: u64, b: u64) -> Option<u64> {
    a.checked_add(b)
}

/// Checked unsigned 64-bit subtraction.
#[inline]
pub const fn ckd_sub_u64(a: u64, b: u64) -> Option<u64> {
    a.checked_sub(b)
}

/// Checked unsigned 64-bit multiplication (`archive_ckd_mul_u64`).
#[inline]
pub const fn ckd_mul_u64(a: u64, b: u64) -> Option<u64> {
    a.checked_mul(b)
}

/// Checked `usize` addition (`archive_ckd_add_size`).
#[inline]
pub const fn ckd_add_usize(a: usize, b: usize) -> Option<usize> {
    a.checked_add(b)
}

/// Checked `usize` subtraction.
#[inline]
pub const fn ckd_sub_usize(a: usize, b: usize) -> Option<usize> {
    a.checked_sub(b)
}

/// Checked `usize` multiplication (`archive_ckd_mul_size`).
#[inline]
pub const fn ckd_mul_usize(a: usize, b: usize) -> Option<usize> {
    a.checked_mul(b)
}

// ---------------------------------------------------------------------------
// Checked integer conversions returning ArchiveResult
// ---------------------------------------------------------------------------

/// Checked conversion from `u64` to `usize`, returning a structured file-format
/// error on overflow.
#[inline]
pub fn checked_u64_to_usize(value: u64, context: &str) -> ArchiveResult<usize> {
    usize::try_from(value)
        .map_err(|_| ArchiveError::file_format(format!("{context}: integer overflow ({value})")))
}

/// Checked conversion from `i64` to `usize`, rejecting negative or overflowing values.
#[inline]
pub fn checked_i64_to_usize(value: i64, context: &str) -> ArchiveResult<usize> {
    usize::try_from(value)
        .map_err(|_| ArchiveError::file_format(format!("{context}: invalid length ({value})")))
}

/// Checked conversion from `u64` to `i64`, rejecting values greater than `i64::MAX`.
#[inline]
pub fn checked_u64_to_i64(value: u64, context: &str) -> ArchiveResult<i64> {
    i64::try_from(value)
        .map_err(|_| ArchiveError::file_format(format!("{context}: integer overflow ({value})")))
}

/// Checked conversion from `i64` to `u64`, rejecting negative values.
#[inline]
pub fn checked_i64_to_u64(value: i64, context: &str) -> ArchiveResult<u64> {
    u64::try_from(value).map_err(|_| {
        ArchiveError::file_format(format!("{context}: negative integer value ({value})"))
    })
}

/// Checked conversion from `usize` to `i64`.
#[inline]
pub fn checked_usize_to_i64(value: usize, context: &str) -> ArchiveResult<i64> {
    i64::try_from(value)
        .map_err(|_| ArchiveError::file_format(format!("{context}: integer overflow ({value})")))
}

/// Checked addition for `u64` returning [`ArchiveResult`].
#[inline]
pub fn checked_add_u64(a: u64, b: u64, context: &str) -> ArchiveResult<u64> {
    a.checked_add(b)
        .ok_or_else(|| ArchiveError::file_format(format!("{context}: integer overflow")))
}

/// Checked multiplication for `u64` returning [`ArchiveResult`].
#[inline]
pub fn checked_mul_u64(a: u64, b: u64, context: &str) -> ArchiveResult<u64> {
    a.checked_mul(b)
        .ok_or_else(|| ArchiveError::file_format(format!("{context}: integer overflow")))
}

/// Checked addition for `usize` returning [`ArchiveResult`].
#[inline]
pub fn checked_add_usize(a: usize, b: usize, context: &str) -> ArchiveResult<usize> {
    a.checked_add(b)
        .ok_or_else(|| ArchiveError::file_format(format!("{context}: integer overflow")))
}

/// Checked multiplication for `usize` returning [`ArchiveResult`].
#[inline]
pub fn checked_mul_usize(a: usize, b: usize, context: &str) -> ArchiveResult<usize> {
    a.checked_mul(b)
        .ok_or_else(|| ArchiveError::file_format(format!("{context}: integer overflow")))
}

// ---------------------------------------------------------------------------
// Zero-copy safe cursor for binary header parsing
// ---------------------------------------------------------------------------

/// Lightweight, bounds-checked, zero-copy cursor over a byte slice.
#[derive(Debug, Clone, Copy)]
pub struct ByteReader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> ByteReader<'a> {
    /// Create a new cursor at offset 0 of `data`.
    #[inline]
    pub const fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    /// Current byte offset within the underlying slice.
    #[inline]
    pub const fn position(&self) -> usize {
        self.pos
    }

    /// Total length of the underlying slice.
    #[inline]
    pub const fn len(&self) -> usize {
        self.data.len()
    }

    /// Returns `true` if no unread bytes remain.
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.pos >= self.data.len()
    }

    /// Remaining unread byte count.
    #[inline]
    pub const fn remaining(&self) -> usize {
        self.data.len().saturating_sub(self.pos)
    }

    /// Slice of remaining unread bytes.
    #[inline]
    pub fn rest(&self) -> &'a [u8] {
        self.data.get(self.pos..).unwrap_or(&[])
    }

    /// Advance by `n` bytes if available, returning the skipped subslice.
    #[inline]
    pub fn read_bytes(&mut self, n: usize) -> Option<&'a [u8]> {
        let end = self.pos.checked_add(n)?;
        let slice = self.data.get(self.pos..end)?;
        self.pos = end;
        Some(slice)
    }

    /// Skip `n` bytes if available.
    #[inline]
    pub fn skip(&mut self, n: usize) -> Option<()> {
        self.read_bytes(n).map(|_| ())
    }

    /// Read a single `u8`.
    #[inline]
    pub fn read_u8(&mut self) -> Option<u8> {
        let b = *self.data.get(self.pos)?;
        self.pos += 1;
        Some(b)
    }

    /// Read a big-endian `u16`.
    #[inline]
    pub fn read_be16(&mut self) -> Option<u16> {
        be16dec(self.read_bytes(2)?)
    }

    /// Read a big-endian 24-bit unsigned integer as `u32`.
    #[inline]
    pub fn read_be24(&mut self) -> Option<u32> {
        be24dec(self.read_bytes(3)?)
    }

    /// Read a big-endian `u32`.
    #[inline]
    pub fn read_be32(&mut self) -> Option<u32> {
        be32dec(self.read_bytes(4)?)
    }

    /// Read a big-endian `u64`.
    #[inline]
    pub fn read_be64(&mut self) -> Option<u64> {
        be64dec(self.read_bytes(8)?)
    }

    /// Read a little-endian `u16`.
    #[inline]
    pub fn read_le16(&mut self) -> Option<u16> {
        le16dec(self.read_bytes(2)?)
    }

    /// Read a little-endian 24-bit unsigned integer as `u32`.
    #[inline]
    pub fn read_le24(&mut self) -> Option<u32> {
        le24dec(self.read_bytes(3)?)
    }

    /// Read a little-endian `u32`.
    #[inline]
    pub fn read_le32(&mut self) -> Option<u32> {
        le32dec(self.read_bytes(4)?)
    }

    /// Read a little-endian `u64`.
    #[inline]
    pub fn read_le64(&mut self) -> Option<u64> {
        le64dec(self.read_bytes(8)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn big_endian_roundtrip_and_short_slices() {
        let mut buf = [0u8; 8];

        assert_eq!(be16enc(&mut buf[..1], 0x1234), None);
        assert_eq!(be16enc(&mut buf, 0x1234), Some(()));
        assert_eq!(&buf[..2], &[0x12, 0x34]);
        assert_eq!(be16dec(&buf[..1]), None);
        assert_eq!(be16dec(&buf), Some(0x1234));

        assert_eq!(be24enc(&mut buf[..2], 0x00ab_cdef), None);
        assert_eq!(be24enc(&mut buf, 0xffab_cdef), Some(()));
        assert_eq!(&buf[..3], &[0xab, 0xcd, 0xef]);
        assert_eq!(be24dec(&buf[..2]), None);
        assert_eq!(be24dec(&buf), Some(0x00ab_cdef));

        assert_eq!(be32enc(&mut buf[..3], 0x89ab_cdef), None);
        assert_eq!(be32enc(&mut buf, 0x89ab_cdef), Some(()));
        assert_eq!(&buf[..4], &[0x89, 0xab, 0xcd, 0xef]);
        assert_eq!(be32dec(&buf[..3]), None);
        assert_eq!(be32dec(&buf), Some(0x89ab_cdef));

        assert_eq!(be64enc(&mut buf[..7], 0x0123_4567_89ab_cdef), None);
        assert_eq!(be64enc(&mut buf, 0x0123_4567_89ab_cdef), Some(()));
        assert_eq!(buf, [0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef]);
        assert_eq!(be64dec(&buf[..7]), None);
        assert_eq!(be64dec(&buf), Some(0x0123_4567_89ab_cdef));
    }

    #[test]
    fn little_endian_roundtrip_and_short_slices() {
        let mut buf = [0u8; 8];

        assert_eq!(le16enc(&mut buf[..1], 0x1234), None);
        assert_eq!(le16enc(&mut buf, 0x1234), Some(()));
        assert_eq!(&buf[..2], &[0x34, 0x12]);
        assert_eq!(le16dec(&buf[..1]), None);
        assert_eq!(le16dec(&buf), Some(0x1234));

        assert_eq!(le24enc(&mut buf[..2], 0x00ab_cdef), None);
        assert_eq!(le24enc(&mut buf, 0xffab_cdef), Some(()));
        assert_eq!(&buf[..3], &[0xef, 0xcd, 0xab]);
        assert_eq!(le24dec(&buf[..2]), None);
        assert_eq!(le24dec(&buf), Some(0x00ab_cdef));

        assert_eq!(le32enc(&mut buf[..3], 0x89ab_cdef), None);
        assert_eq!(le32enc(&mut buf, 0x89ab_cdef), Some(()));
        assert_eq!(&buf[..4], &[0xef, 0xcd, 0xab, 0x89]);
        assert_eq!(le32dec(&buf[..3]), None);
        assert_eq!(le32dec(&buf), Some(0x89ab_cdef));

        assert_eq!(le64enc(&mut buf[..7], 0x0123_4567_89ab_cdef), None);
        assert_eq!(le64enc(&mut buf, 0x0123_4567_89ab_cdef), Some(()));
        assert_eq!(buf, [0xef, 0xcd, 0xab, 0x89, 0x67, 0x45, 0x23, 0x01]);
        assert_eq!(le64dec(&buf[..7]), None);
        assert_eq!(le64dec(&buf), Some(0x0123_4567_89ab_cdef));
    }

    #[test]
    fn checked_arithmetic_detects_all_overflows() {
        assert_eq!(ckd_add_i64(i64::MAX, 1), None);
        assert_eq!(ckd_add_i64(i64::MIN, -1), None);
        assert_eq!(ckd_add_i64(10, -3), Some(7));

        assert_eq!(ckd_sub_i64(i64::MIN, 1), None);
        assert_eq!(ckd_sub_i64(i64::MAX, -1), None);
        assert_eq!(ckd_sub_i64(10, 15), Some(-5));

        assert_eq!(ckd_mul_i64(i64::MIN, -1), None);
        assert_eq!(ckd_mul_i64(i64::MAX, 2), None);
        assert_eq!(ckd_mul_i64(-6, 7), Some(-42));

        assert_eq!(ckd_add_u64(u64::MAX, 1), None);
        assert_eq!(ckd_sub_u64(0, 1), None);
        assert_eq!(ckd_mul_u64(u64::MAX, 2), None);
        assert_eq!(ckd_mul_u64(u64::MAX, 0), Some(0));

        assert_eq!(ckd_add_usize(usize::MAX, 1), None);
        assert_eq!(ckd_sub_usize(0, 1), None);
        assert_eq!(ckd_mul_usize(usize::MAX, 2), None);
        assert_eq!(ckd_mul_usize(usize::MAX, 0), Some(0));

        assert!(checked_i64_to_u64(-1, "size").is_err());
        assert_eq!(checked_i64_to_u64(42, "size").unwrap(), 42);
        assert!(checked_u64_to_i64(u64::MAX, "offset").is_err());
        assert_eq!(checked_u64_to_i64(100, "offset").unwrap(), 100);
        assert!(checked_i64_to_usize(-5, "len").is_err());
        assert!(checked_add_u64(u64::MAX, 1, "sum").is_err());
        assert!(checked_mul_usize(usize::MAX, 2, "alloc").is_err());
    }

    #[test]
    fn byte_reader_reads_sequentially_without_panicking() {
        let data = [
            0x7f, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a,
        ];
        let mut r = ByteReader::new(&data);
        assert_eq!(r.len(), 11);
        assert_eq!(r.remaining(), 11);
        assert_eq!(r.read_u8(), Some(0x7f));
        assert_eq!(r.read_be16(), Some(0x0102));
        assert_eq!(r.read_le24(), Some(0x05_0403));
        assert_eq!(r.read_be32(), Some(0x0607_0809));
        assert_eq!(r.remaining(), 1);
        assert_eq!(r.read_le16(), None);
        assert_eq!(r.position(), 10);
        assert_eq!(r.read_u8(), Some(0x0a));
        assert!(r.is_empty());
        assert_eq!(r.skip(usize::MAX), None);
    }
}
