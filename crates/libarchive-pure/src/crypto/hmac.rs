//! Pure-Rust HMAC-SHA1 and HMAC-SHA256 primitives.
//!
//! Mirrors `libarchive/archive_hmac.c` and `libarchive/archive_hmac_private.h`
//! using pure-Rust RustCrypto `hmac`, `sha1`, and `sha2` crates with
//! `#![forbid(unsafe_code)]` and constant-time tag verification.

use core::fmt;
use std::io;

use ::hmac::{HmacReset, KeyInit as _, Mac as _};

/// Output length of HMAC-SHA1 in bytes (20).
pub const HMAC_SHA1_LEN: usize = 20;
/// Output length of HMAC-SHA256 in bytes (32).
pub const HMAC_SHA256_LEN: usize = 32;
/// Truncated HMAC-SHA1 authentication code length used by WinZip AE-1/AE-2 (10).
pub const WINZIP_AUTH_CODE_LEN: usize = 10;

/// Errors returned by HMAC verification operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HmacError {
    /// Computed authentication tag did not match the expected tag (or the
    /// expected tag length was invalid).
    MacMismatch,
}

impl fmt::Display for HmacError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MacMismatch => f.write_str("HMAC authentication tag verification failed"),
        }
    }
}

impl std::error::Error for HmacError {}

/// Streaming HMAC-SHA1 context.
///
/// Mirrors `archive_hmac_sha1_ctx` (`archive_hmac_sha1_init`,
/// `archive_hmac_sha1_update`, `archive_hmac_sha1_final`, and
/// `archive_hmac_sha1_cleanup`).
#[derive(Clone)]
pub struct HmacSha1 {
    inner: HmacReset<sha1::Sha1>,
}

impl fmt::Debug for HmacSha1 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HmacSha1").finish_non_exhaustive()
    }
}

impl HmacSha1 {
    /// Creates a new HMAC-SHA1 state initialized with `key`.
    ///
    /// HMAC accepts keys of any length (including empty keys and keys longer
    /// than the 64-byte SHA-1 block size).
    #[inline]
    #[must_use]
    pub fn new(key: &[u8]) -> Self {
        let inner =
            HmacReset::<sha1::Sha1>::new_from_slice(key).expect("HMAC accepts keys of any length");
        Self { inner }
    }

    /// Feeds `data` into the HMAC-SHA1 calculation.
    #[inline]
    pub fn update(&mut self, data: &[u8]) {
        self.inner.update(data);
    }

    /// Resets the HMAC state back to its initial keyed state so another
    /// message can be authenticated with the same key.
    #[inline]
    pub fn reset(&mut self) {
        self.inner.reset();
    }

    /// Consumes the state and returns the 20-byte HMAC-SHA1 tag.
    #[inline]
    #[must_use]
    pub fn finalize(self) -> [u8; HMAC_SHA1_LEN] {
        self.inner.finalize().into_bytes().into()
    }

    /// Returns the 20-byte HMAC-SHA1 tag and resets the state for reuse with
    /// the same key.
    #[inline]
    #[must_use]
    pub fn finalize_reset(&mut self) -> [u8; HMAC_SHA1_LEN] {
        self.inner.finalize_reset().into_bytes().into()
    }

    /// Consumes the state and returns the left-most 10 bytes of the HMAC-SHA1
    /// tag, as used by WinZip AE-1/AE-2 authentication codes.
    #[inline]
    #[must_use]
    pub fn finalize_winzip_auth_code(self) -> [u8; WINZIP_AUTH_CODE_LEN] {
        let full = self.finalize();
        let mut out = [0u8; WINZIP_AUTH_CODE_LEN];
        out.copy_from_slice(&full[..WINZIP_AUTH_CODE_LEN]);
        out
    }

    /// Verifies in constant time that the computed HMAC-SHA1 tag equals
    /// `expected` (which must be exactly 20 bytes).
    #[inline]
    pub fn verify(self, expected: &[u8]) -> Result<(), HmacError> {
        self.inner
            .verify_slice(expected)
            .map_err(|_| HmacError::MacMismatch)
    }

    /// Verifies in constant time that the leading `expected.len()` bytes of
    /// the computed HMAC-SHA1 tag equal `expected`.
    ///
    /// Rejects empty slices and slices longer than [`HMAC_SHA1_LEN`].
    #[inline]
    pub fn verify_truncated_left(self, expected: &[u8]) -> Result<(), HmacError> {
        self.inner
            .verify_truncated_left(expected)
            .map_err(|_| HmacError::MacMismatch)
    }
}

impl io::Write for HmacSha1 {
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

/// Streaming HMAC-SHA256 context.
#[derive(Clone)]
pub struct HmacSha256 {
    inner: HmacReset<sha2::Sha256>,
}

impl fmt::Debug for HmacSha256 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HmacSha256").finish_non_exhaustive()
    }
}

impl HmacSha256 {
    /// Creates a new HMAC-SHA256 state initialized with `key`.
    ///
    /// HMAC accepts keys of any length (including empty keys and keys longer
    /// than the 64-byte SHA-256 block size).
    #[inline]
    #[must_use]
    pub fn new(key: &[u8]) -> Self {
        let inner = HmacReset::<sha2::Sha256>::new_from_slice(key)
            .expect("HMAC accepts keys of any length");
        Self { inner }
    }

    /// Feeds `data` into the HMAC-SHA256 calculation.
    #[inline]
    pub fn update(&mut self, data: &[u8]) {
        self.inner.update(data);
    }

    /// Resets the HMAC state back to its initial keyed state so another
    /// message can be authenticated with the same key.
    #[inline]
    pub fn reset(&mut self) {
        self.inner.reset();
    }

    /// Consumes the state and returns the 32-byte HMAC-SHA256 tag.
    #[inline]
    #[must_use]
    pub fn finalize(self) -> [u8; HMAC_SHA256_LEN] {
        self.inner.finalize().into_bytes().into()
    }

    /// Returns the 32-byte HMAC-SHA256 tag and resets the state for reuse with
    /// the same key.
    #[inline]
    #[must_use]
    pub fn finalize_reset(&mut self) -> [u8; HMAC_SHA256_LEN] {
        self.inner.finalize_reset().into_bytes().into()
    }

    /// Verifies in constant time that the computed HMAC-SHA256 tag equals
    /// `expected` (which must be exactly 32 bytes).
    #[inline]
    pub fn verify(self, expected: &[u8]) -> Result<(), HmacError> {
        self.inner
            .verify_slice(expected)
            .map_err(|_| HmacError::MacMismatch)
    }

    /// Verifies in constant time that the leading `expected.len()` bytes of
    /// the computed HMAC-SHA256 tag equal `expected`.
    ///
    /// Rejects empty slices and slices longer than [`HMAC_SHA256_LEN`].
    #[inline]
    pub fn verify_truncated_left(self, expected: &[u8]) -> Result<(), HmacError> {
        self.inner
            .verify_truncated_left(expected)
            .map_err(|_| HmacError::MacMismatch)
    }
}

impl io::Write for HmacSha256 {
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

/// Computes the one-shot 20-byte HMAC-SHA1 tag for `data` under `key`.
#[inline]
#[must_use]
pub fn hmac_sha1(key: &[u8], data: &[u8]) -> [u8; HMAC_SHA1_LEN] {
    let mut mac = HmacSha1::new(key);
    mac.update(data);
    mac.finalize()
}

/// Computes the one-shot 32-byte HMAC-SHA256 tag for `data` under `key`.
#[inline]
#[must_use]
pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; HMAC_SHA256_LEN] {
    let mut mac = HmacSha256::new(key);
    mac.update(data);
    mac.finalize()
}

/// Verifies a one-shot HMAC-SHA1 tag in constant time.
#[inline]
pub fn hmac_sha1_verify(key: &[u8], data: &[u8], expected: &[u8]) -> Result<(), HmacError> {
    let mut mac = HmacSha1::new(key);
    mac.update(data);
    mac.verify(expected)
}

/// Verifies a one-shot HMAC-SHA256 tag in constant time.
#[inline]
pub fn hmac_sha256_verify(key: &[u8], data: &[u8], expected: &[u8]) -> Result<(), HmacError> {
    let mut mac = HmacSha256::new(key);
    mac.update(data);
    mac.verify(expected)
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use crate::crypto::digest::to_hex_lower;

    use super::*;

    #[test]
    fn rfc2202_hmac_sha1_vectors() {
        // Test case 1
        assert_eq!(
            to_hex_lower(&hmac_sha1(&[0x0b; 20], b"Hi There")),
            "b617318655057264e28bc0b6fb378c8ef146be00"
        );
        // Test case 2
        assert_eq!(
            to_hex_lower(&hmac_sha1(b"Jefe", b"what do ya want for nothing?")),
            "effcdf6ae5eb2fa2d27416d5f184df9c259a7c79"
        );
        // Test case 3
        assert_eq!(
            to_hex_lower(&hmac_sha1(&[0xaa; 20], &[0xdd; 50])),
            "125d7342b9ac11cd91a39af48aa17b4f63f175d3"
        );
        // Test case 4
        let key4: Vec<u8> = (0x01u8..=0x19).collect();
        assert_eq!(
            to_hex_lower(&hmac_sha1(&key4, &[0xcd; 50])),
            "4c9007f4026250c6bc8414f9bf50c86c2d7235da"
        );
        // Test case 5 (12-byte truncation checked via prefix)
        let tag5 = hmac_sha1(&[0x0c; 20], b"Test With Truncation");
        assert_eq!(
            to_hex_lower(&tag5),
            "4c1a03424b55e07fe7f27be1d58bb9324a9a5a04"
        );
        assert_eq!(to_hex_lower(&tag5[..12]), "4c1a03424b55e07fe7f27be1");
        // Test case 6 (key larger than block size)
        assert_eq!(
            to_hex_lower(&hmac_sha1(
                &[0xaa; 80],
                b"Test Using Larger Than Block-Size Key - Hash Key First"
            )),
            "aa4ae5e15272d00e95705637ce8a3b55ed402112"
        );
        // Test case 7 (key larger than block size and data larger than one block)
        assert_eq!(
            to_hex_lower(&hmac_sha1(
                &[0xaa; 80],
                b"Test Using Larger Than Block-Size Key and Larger Than One Block-Size Data"
            )),
            "e8e99d0f45237d786d6bbaa7965c7808bbff1a91"
        );
    }

    #[test]
    fn rfc4231_hmac_sha256_vectors() {
        // Test case 1
        assert_eq!(
            to_hex_lower(&hmac_sha256(&[0x0b; 20], b"Hi There")),
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
        );
        // Test case 2
        assert_eq!(
            to_hex_lower(&hmac_sha256(b"Jefe", b"what do ya want for nothing?")),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
        // Test case 3
        assert_eq!(
            to_hex_lower(&hmac_sha256(&[0xaa; 20], &[0xdd; 50])),
            "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe"
        );
        // Test case 4
        let key4: Vec<u8> = (0x01u8..=0x19).collect();
        assert_eq!(
            to_hex_lower(&hmac_sha256(&key4, &[0xcd; 50])),
            "82558a389a443c0ea4cc819899f2083a85f0faa3e578f8077a2e3ff46729665b"
        );
        // Test case 5 (16-byte truncation checked via prefix)
        let tag5 = hmac_sha256(&[0x0c; 20], b"Test With Truncation");
        assert_eq!(
            to_hex_lower(&tag5[..16]),
            "a3b6167473100ee06e0c796c2955552b"
        );
        // Test case 6
        assert_eq!(
            to_hex_lower(&hmac_sha256(
                &[0xaa; 131],
                b"Test Using Larger Than Block-Size Key - Hash Key First"
            )),
            "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"
        );
        // Test case 7
        assert_eq!(
            to_hex_lower(&hmac_sha256(
                &[0xaa; 131],
                b"This is a test using a larger than block-size key and a larger than block-size data. The key needs to be hashed before being used by the HMAC algorithm."
            )),
            "9b09ffa71b942fcb27635fbcd5b0e944bfdc63644f0713938a7f51535c3a35e2"
        );
    }

    #[test]
    fn streaming_and_reset_behavior() {
        let key = b"super-secret-archive-key";
        let data: Vec<u8> = (0..513usize)
            .map(|i| (i.wrapping_mul(17) & 0xff) as u8)
            .collect();
        let expected_sha1 = hmac_sha1(key, &data);
        let expected_sha256 = hmac_sha256(key, &data);

        for chunk_size in [1, 3, 15, 64, 65, 256] {
            let mut h1 = HmacSha1::new(key);
            let mut h2 = HmacSha256::new(key);
            for chunk in data.chunks(chunk_size) {
                h1.update(chunk);
                h2.update(chunk);
            }
            assert_eq!(h1.finalize(), expected_sha1);
            assert_eq!(h2.finalize(), expected_sha256);
        }

        // Reuse via finalize_reset and reset + io::Write
        let mut h1 = HmacSha1::new(key);
        h1.write_all(&data).unwrap();
        h1.flush().unwrap();
        assert_eq!(h1.finalize_reset(), expected_sha1);
        h1.update(b"discard me");
        h1.reset();
        h1.update(&data);
        assert_eq!(h1.finalize_winzip_auth_code(), expected_sha1[..10]);

        let mut h2 = HmacSha256::new(key);
        h2.write_all(&data).unwrap();
        h2.flush().unwrap();
        assert_eq!(h2.finalize_reset(), expected_sha256);
        h2.update(b"discard me");
        h2.reset();
        h2.update(&data);
        assert_eq!(h2.finalize(), expected_sha256);
    }

    #[test]
    fn verification_and_truncation_checks() {
        let key = b"winzip-mac-key";
        let msg = b"encrypted payload bytes";

        let tag1 = hmac_sha1(key, msg);
        assert!(hmac_sha1_verify(key, msg, &tag1).is_ok());

        let mut bad_tag1 = tag1;
        bad_tag1[0] ^= 0x01;
        assert_eq!(
            hmac_sha1_verify(key, msg, &bad_tag1),
            Err(HmacError::MacMismatch)
        );
        assert_eq!(
            hmac_sha1_verify(key, msg, &tag1[..10]),
            Err(HmacError::MacMismatch)
        );

        // WinZip 10-byte truncated verification
        let mut h1 = HmacSha1::new(key);
        h1.update(msg);
        assert!(h1.clone().verify_truncated_left(&tag1[..10]).is_ok());
        assert_eq!(
            h1.clone().verify_truncated_left(&bad_tag1[..10]),
            Err(HmacError::MacMismatch)
        );
        assert_eq!(
            h1.clone().verify_truncated_left(&[]),
            Err(HmacError::MacMismatch)
        );
        assert_eq!(
            h1.verify_truncated_left(&[0u8; HMAC_SHA1_LEN + 1]),
            Err(HmacError::MacMismatch)
        );

        let tag2 = hmac_sha256(key, msg);
        assert!(hmac_sha256_verify(key, msg, &tag2).is_ok());
        let mut bad_tag2 = tag2;
        bad_tag2[31] ^= 0x80;
        assert_eq!(
            hmac_sha256_verify(key, msg, &bad_tag2),
            Err(HmacError::MacMismatch)
        );
        let mut h2 = HmacSha256::new(key);
        h2.update(msg);
        assert!(h2.clone().verify_truncated_left(&tag2[..16]).is_ok());
        assert_eq!(h2.verify_truncated_left(&[]), Err(HmacError::MacMismatch));
    }

    #[test]
    fn empty_key_and_debug_redaction() {
        let tag = hmac_sha1(b"", b"");
        assert_eq!(
            to_hex_lower(&tag),
            "fbdb1d1b18aa6c08324b7d64b71fb76370690e1d"
        );
        let tag256 = hmac_sha256(b"", b"");
        assert_eq!(
            to_hex_lower(&tag256),
            "b613679a0814d9ec772f95d778c35fc5ff1697c493715653c6c712144292c5ad"
        );

        let h1 = HmacSha1::new(b"secret-key-material");
        let h2 = HmacSha256::new(b"secret-key-material");
        assert!(!format!("{h1:?}").contains("secret"));
        assert!(!format!("{h2:?}").contains("secret"));
    }
}
