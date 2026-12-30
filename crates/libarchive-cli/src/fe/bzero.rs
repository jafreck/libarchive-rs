//! Explicit sensitive buffer zeroization.
//!
//! Mirrors `libarchive_fe/lafe_explicit_bzero.c` and
//! `libarchive_fe/lafe_explicit_bzero.h`, backed by the pure-Rust `zeroize`
//! crate so the compiler cannot elide dead stores when wiping passphrases or
//! key material.

use zeroize::Zeroize;
pub use zeroize::Zeroizing;

/// Securely overwrite every byte of `buf` with zero in a way that will not be
/// optimized away by dead-store elimination.
///
/// Mirrors C `explicit_bzero(b, len)`.
pub fn explicit_bzero(buf: &mut [u8]) {
    buf.zeroize();
}

/// Securely zero the backing buffer of a `String` and clear its length.
pub fn explicit_bzero_str(s: &mut String) {
    s.zeroize();
}

/// Securely zero the backing buffer of a `Vec<u8>` (including spare capacity)
/// and clear its length.
pub fn explicit_bzero_vec(v: &mut Vec<u8>) {
    v.zeroize();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn explicit_bzero_clears_slice_in_place() {
        let mut buf = *b"top-secret-passphrase";
        explicit_bzero(&mut buf);
        assert_eq!(buf, [0u8; 21]);
    }

    #[test]
    fn explicit_bzero_handles_empty_slice() {
        let mut buf: [u8; 0] = [];
        explicit_bzero(&mut buf);
        assert!(buf.is_empty());
    }

    #[test]
    fn explicit_bzero_str_clears_string() {
        let mut secret = String::from("hunter2");
        explicit_bzero_str(&mut secret);
        assert!(secret.is_empty());
    }

    #[test]
    fn explicit_bzero_vec_clears_vec() {
        let mut secret = b"passphrase-bytes".to_vec();
        explicit_bzero_vec(&mut secret);
        assert!(secret.is_empty());
    }

    #[test]
    fn zeroizing_wrapper_is_reexported() {
        let secret = Zeroizing::new(String::from("my-passphrase"));
        assert_eq!(secret.as_str(), "my-passphrase");
        drop(secret);
    }
}
