//! Cryptographically secure pseudo-random number generator (CSPRNG) backed
//! by the OS via `getrandom`.
//!
//! Mirrors `archive_random` in `libarchive/archive_random.c` and
//! `libarchive/archive_random_private.h` in 100% safe Rust.

use core::fmt;
use std::io;

/// Error returned when the operating system CSPRNG fails.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RandomError(getrandom::Error);

impl RandomError {
    /// Returns the underlying `getrandom::Error`.
    #[inline]
    #[must_use]
    pub const fn into_inner(self) -> getrandom::Error {
        self.0
    }

    /// Extracts the raw OS error code if this error originated from the OS.
    #[inline]
    #[must_use]
    pub fn raw_os_error(self) -> Option<getrandom::RawOsError> {
        self.0.raw_os_error()
    }
}

impl fmt::Display for RandomError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "CSPRNG failure: {}", self.0)
    }
}

impl std::error::Error for RandomError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.0)
    }
}

impl From<getrandom::Error> for RandomError {
    #[inline]
    fn from(err: getrandom::Error) -> Self {
        Self(err)
    }
}

impl From<RandomError> for io::Error {
    #[inline]
    fn from(err: RandomError) -> Self {
        #[cfg(not(target_os = "uefi"))]
        if let Some(code) = err.raw_os_error() {
            return Self::from_raw_os_error(code);
        }
        Self::other(err)
    }
}

/// Fills `dest` with cryptographically secure random bytes from the operating
/// system's CSPRNG.
///
/// An empty slice succeeds immediately without invoking the OS.
#[inline]
pub fn fill_bytes(dest: &mut [u8]) -> Result<(), RandomError> {
    getrandom::fill(dest).map_err(RandomError)
}

/// Mirrors libarchive's `archive_random(void *buf, size_t nbytes)`.
///
/// Equivalent to [`fill_bytes`].
#[inline]
pub fn archive_random(dest: &mut [u8]) -> Result<(), RandomError> {
    fill_bytes(dest)
}

/// Generates a fixed-size array of `N` cryptographically secure random bytes.
#[inline]
pub fn random_bytes<const N: usize>() -> Result<[u8; N], RandomError> {
    let mut buf = [0u8; N];
    fill_bytes(&mut buf)?;
    Ok(buf)
}

/// Generates a cryptographically secure random `u32`.
#[inline]
pub fn random_u32() -> Result<u32, RandomError> {
    Ok(u32::from_ne_bytes(random_bytes::<4>()?))
}

/// Generates a cryptographically secure random `u64`.
#[inline]
pub fn random_u64() -> Result<u64, RandomError> {
    Ok(u64::from_ne_bytes(random_bytes::<8>()?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fill_empty_and_various_lengths() {
        let mut empty = [];
        fill_bytes(&mut empty).unwrap();
        archive_random(&mut empty).unwrap();

        for len in [1, 8, 11, 12, 16, 32, 64, 1024] {
            let mut buf = vec![0u8; len];
            fill_bytes(&mut buf).unwrap();
            assert_eq!(buf.len(), len);
        }
    }

    #[test]
    fn consecutive_outputs_differ_and_have_entropy() {
        let a: [u8; 32] = random_bytes().unwrap();
        let b: [u8; 32] = random_bytes().unwrap();
        assert_ne!(a, [0u8; 32]);
        assert_ne!(b, [0u8; 32]);
        assert_ne!(a, b);

        // 4096 random bytes should hit nearly all 256 possible byte values
        let mut sample = [0u8; 4096];
        archive_random(&mut sample).unwrap();
        let mut seen = [false; 256];
        for byte in sample {
            seen[usize::from(byte)] = true;
        }
        let distinct = seen.iter().filter(|&&x| x).count();
        assert!(
            distinct > 200,
            "expected >200 distinct byte values in 4096 CSPRNG bytes, got {distinct}"
        );
    }

    #[test]
    fn integer_helpers_and_error_conversions() {
        let x = random_u32().unwrap();
        let y = random_u32().unwrap();
        let p = random_u64().unwrap();
        let q = random_u64().unwrap();
        assert!(x != y || p != q);

        let err = RandomError::from(getrandom::Error::UNSUPPORTED);
        assert_eq!(err.into_inner(), getrandom::Error::UNSUPPORTED);
        assert_eq!(err.raw_os_error(), None);
        assert!(err.to_string().contains("CSPRNG failure"));
        let io_err: io::Error = err.into();
        assert_eq!(io_err.kind(), io::ErrorKind::Other);
    }
}
