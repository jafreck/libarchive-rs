//! PBKDF2 key derivation, WinZip AES-128/192/256-CTR encryption/decryption,
//! and traditional PKWARE ZipCrypto stream cipher primitives.
//!
//! Mirrors `libarchive/archive_cryptor.c`,
//! `libarchive/archive_cryptor_private.h`, and the traditional ZipCrypto
//! helpers in `archive_read_support_format_zip.c` /
//! `archive_write_set_format_zip.c` in 100% safe Rust.

use core::fmt;

use aes::{Aes128, Aes192, Aes256};
use cipher::{KeyIvInit as _, StreamCipher as _};
use ctr::Ctr64LE;
use zeroize::Zeroize;

/// AES block size in bytes (16).
pub const AES_BLOCK_SIZE: usize = 16;
/// AES-128 key size in bytes (16).
pub const AES128_KEY_SIZE: usize = 16;
/// AES-192 key size in bytes (24).
pub const AES192_KEY_SIZE: usize = 24;
/// AES-256 key size in bytes (32).
pub const AES256_KEY_SIZE: usize = 32;
/// Maximum AES key size in bytes (32).
pub const AES_MAX_KEY_SIZE: usize = AES256_KEY_SIZE;

/// Standard PBKDF2-HMAC-SHA1 iteration count defined by WinZip AE-1/AE-2.
pub const WINZIP_PBKDF2_ROUNDS: u32 = 1000;
/// WinZip AE-1/AE-2 password verification value length in bytes (2).
pub const WINZIP_PWD_VERIFY_LEN: usize = 2;

/// Traditional PKWARE ZipCrypto encryption header length in bytes (12).
pub const ZIPCRYPTO_HEADER_SIZE: usize = 12;

/// Initial 16-byte little-endian counter block used by WinZip AES-CTR
/// (`nonce = [1, 0, 0, ..., 0]`).
///
/// In `libarchive/archive_cryptor.c`, `aes_ctr_init` zeroes `nonce` and sets
/// `encr_pos = AES_BLOCK_SIZE`; before encrypting the first block,
/// `aes_ctr_increase_counter` increments the low 64-bit little-endian integer
/// from `0` to `1`.
const WINZIP_INITIAL_COUNTER: [u8; AES_BLOCK_SIZE] =
    [1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];

/// Errors returned by cipher and key-derivation operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CryptorError {
    /// AES key length was not 16, 24, or 32 bytes.
    InvalidKeyLength {
        /// Key length provided by the caller.
        provided: usize,
    },
    /// PBKDF2 iteration count was zero.
    InvalidRounds,
    /// AES-CTR 64-bit block counter reached its limit.
    CounterOverflow,
    /// Input and output slices had different lengths in a buffer-to-buffer call.
    BufferLengthMismatch {
        /// Input slice length.
        input_len: usize,
        /// Output slice length.
        output_len: usize,
    },
    /// Provided header or salt buffer had an invalid length.
    InvalidHeaderLength {
        /// Required length in bytes.
        required: usize,
        /// Provided length in bytes.
        provided: usize,
    },
}

impl fmt::Display for CryptorError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidKeyLength { provided } => {
                write!(
                    f,
                    "invalid AES key length: {provided} (expected 16, 24, or 32)"
                )
            }
            Self::InvalidRounds => f.write_str("PBKDF2 iteration count must be greater than zero"),
            Self::CounterOverflow => f.write_str("AES-CTR keystream counter overflow"),
            Self::BufferLengthMismatch {
                input_len,
                output_len,
            } => write!(
                f,
                "cipher buffer length mismatch: input={input_len}, output={output_len}"
            ),
            Self::InvalidHeaderLength { required, provided } => write!(
                f,
                "invalid encryption header/salt length: expected {required}, got {provided}"
            ),
        }
    }
}

impl std::error::Error for CryptorError {}

/// Derives `derived_key` from `password` and `salt` using PBKDF2-HMAC-SHA1
/// (RFC 2898 / PKCS #5).
///
/// Mirrors `archive_pbkdf2_sha1` in `libarchive/archive_cryptor.c`.
pub fn pbkdf2_sha1(
    password: &[u8],
    salt: &[u8],
    rounds: u32,
    derived_key: &mut [u8],
) -> Result<(), CryptorError> {
    if rounds == 0 {
        return Err(CryptorError::InvalidRounds);
    }
    if derived_key.is_empty() {
        return Ok(());
    }
    ::pbkdf2::pbkdf2_hmac::<sha1::Sha1>(password, salt, rounds, derived_key);
    Ok(())
}

/// Derives a fixed-size key array using PBKDF2-HMAC-SHA1.
pub fn pbkdf2_sha1_array<const N: usize>(
    password: &[u8],
    salt: &[u8],
    rounds: u32,
) -> Result<[u8; N], CryptorError> {
    let mut out = [0u8; N];
    pbkdf2_sha1(password, salt, rounds, &mut out)?;
    Ok(out)
}

/// Derives `derived_key` from `password` and `salt` using PBKDF2-HMAC-SHA256.
pub fn pbkdf2_sha256(
    password: &[u8],
    salt: &[u8],
    rounds: u32,
    derived_key: &mut [u8],
) -> Result<(), CryptorError> {
    if rounds == 0 {
        return Err(CryptorError::InvalidRounds);
    }
    if derived_key.is_empty() {
        return Ok(());
    }
    ::pbkdf2::pbkdf2_hmac::<sha2::Sha256>(password, salt, rounds, derived_key);
    Ok(())
}

/// WinZip AE-1/AE-2 AES encryption strength.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum WinZipAesStrength {
    /// AES-128 (16-byte key, 8-byte salt, strength code `1`).
    Aes128,
    /// AES-192 (24-byte key, 12-byte salt, strength code `2`).
    Aes192,
    /// AES-256 (32-byte key, 16-byte salt, strength code `3`).
    Aes256,
}

impl WinZipAesStrength {
    /// Parses the WinZip AES extra-field strength byte (`1`, `2`, or `3`).
    #[inline]
    #[must_use]
    pub const fn from_code(code: u8) -> Option<Self> {
        match code {
            1 => Some(Self::Aes128),
            2 => Some(Self::Aes192),
            3 => Some(Self::Aes256),
            _ => None,
        }
    }

    /// Returns the WinZip AES extra-field strength byte (`1`, `2`, or `3`).
    #[inline]
    #[must_use]
    pub const fn code(self) -> u8 {
        match self {
            Self::Aes128 => 1,
            Self::Aes192 => 2,
            Self::Aes256 => 3,
        }
    }

    /// Returns the AES encryption key length (and HMAC-SHA1 key length) in bytes.
    #[inline]
    #[must_use]
    pub const fn key_len(self) -> usize {
        match self {
            Self::Aes128 => AES128_KEY_SIZE,
            Self::Aes192 => AES192_KEY_SIZE,
            Self::Aes256 => AES256_KEY_SIZE,
        }
    }

    /// Returns the WinZip salt length in bytes (`key_len / 2`).
    #[inline]
    #[must_use]
    pub const fn salt_len(self) -> usize {
        self.key_len() / 2
    }

    /// Returns the total PBKDF2 derived key material length (`2 * key_len + 2`).
    #[inline]
    #[must_use]
    pub const fn derived_key_len(self) -> usize {
        self.key_len() * 2 + WINZIP_PWD_VERIFY_LEN
    }
}

/// Key material derived via PBKDF2-HMAC-SHA1 (1000 rounds) for WinZip AE-1/AE-2.
///
/// Sensitive key buffers are automatically zeroized on drop.
pub struct WinZipAesKeys {
    enc_key: [u8; AES_MAX_KEY_SIZE],
    mac_key: [u8; AES_MAX_KEY_SIZE],
    key_len: usize,
    pwd_verify: [u8; WINZIP_PWD_VERIFY_LEN],
}

impl fmt::Debug for WinZipAesKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WinZipAesKeys")
            .field("key_len", &self.key_len)
            .finish_non_exhaustive()
    }
}

impl Drop for WinZipAesKeys {
    fn drop(&mut self) {
        self.enc_key.zeroize();
        self.mac_key.zeroize();
        self.pwd_verify.zeroize();
    }
}

impl WinZipAesKeys {
    /// Derives WinZip AES encryption key, HMAC-SHA1 authentication key, and
    /// 2-byte password verification value from `password` and `salt`.
    pub fn derive(
        password: &[u8],
        salt: &[u8],
        strength: WinZipAesStrength,
    ) -> Result<Self, CryptorError> {
        let required_salt = strength.salt_len();
        if salt.len() != required_salt {
            return Err(CryptorError::InvalidHeaderLength {
                required: required_salt,
                provided: salt.len(),
            });
        }

        let key_len = strength.key_len();
        let derived_len = strength.derived_key_len();
        let mut derived = [0u8; AES_MAX_KEY_SIZE * 2 + WINZIP_PWD_VERIFY_LEN];
        pbkdf2_sha1(
            password,
            salt,
            WINZIP_PBKDF2_ROUNDS,
            &mut derived[..derived_len],
        )?;

        let mut enc_key = [0u8; AES_MAX_KEY_SIZE];
        let mut mac_key = [0u8; AES_MAX_KEY_SIZE];
        enc_key[..key_len].copy_from_slice(&derived[..key_len]);
        mac_key[..key_len].copy_from_slice(&derived[key_len..key_len * 2]);
        let pwd_verify = [derived[key_len * 2], derived[key_len * 2 + 1]];
        derived.zeroize();

        Ok(Self {
            enc_key,
            mac_key,
            key_len,
            pwd_verify,
        })
    }

    /// Returns the AES-CTR encryption/decryption key slice.
    #[inline]
    #[must_use]
    pub fn encryption_key(&self) -> &[u8] {
        &self.enc_key[..self.key_len]
    }

    /// Returns the HMAC-SHA1 authentication key slice.
    #[inline]
    #[must_use]
    pub fn authentication_key(&self) -> &[u8] {
        &self.mac_key[..self.key_len]
    }

    /// Returns the 2-byte password verification value.
    #[inline]
    #[must_use]
    pub const fn password_verifier(&self) -> [u8; WINZIP_PWD_VERIFY_LEN] {
        self.pwd_verify
    }

    /// Compares `expected` against the derived 2-byte password verifier in
    /// constant time.
    #[inline]
    #[must_use]
    pub fn verify_password(&self, expected: [u8; WINZIP_PWD_VERIFY_LEN]) -> bool {
        let diff = (self.pwd_verify[0] ^ expected[0]) | (self.pwd_verify[1] ^ expected[1]);
        diff == 0
    }
}

enum AesCtrInner {
    Aes128(Ctr64LE<Aes128>),
    Aes192(Ctr64LE<Aes192>),
    Aes256(Ctr64LE<Aes256>),
}

/// WinZip AES-128/192/256-CTR stream cipher (64-bit little-endian counter in
/// bytes `0..8`, starting at `1`).
///
/// Mirrors `archive_crypto_ctx` (`archive_encrypto_aes_ctr_*` and
/// `archive_decrypto_aes_ctr_*`) in `libarchive/archive_cryptor.c`. Because
/// CTR mode is symmetric, the same type handles both encryption and decryption.
pub struct AesCtr {
    inner: AesCtrInner,
    key_len: usize,
}

impl fmt::Debug for AesCtr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AesCtr")
            .field("key_len", &self.key_len)
            .finish_non_exhaustive()
    }
}

impl AesCtr {
    /// Initializes an AES-CTR cipher with a 16-, 24-, or 32-byte key using
    /// WinZip's standard initial little-endian counter (`1`).
    pub fn new(key: &[u8]) -> Result<Self, CryptorError> {
        Self::with_initial_counter(key, WINZIP_INITIAL_COUNTER)
    }

    /// Initializes an AES-CTR cipher with a 16-, 24-, or 32-byte key and an
    /// explicit 16-byte initial counter block (low 64 bits incremented in
    /// little-endian order per block).
    pub fn with_initial_counter(
        key: &[u8],
        initial_counter: [u8; AES_BLOCK_SIZE],
    ) -> Result<Self, CryptorError> {
        let inner =
            match key.len() {
                AES128_KEY_SIZE => {
                    let cipher = Ctr64LE::<Aes128>::new_from_slices(key, &initial_counter)
                        .map_err(|_| CryptorError::InvalidKeyLength {
                            provided: key.len(),
                        })?;
                    AesCtrInner::Aes128(cipher)
                }
                AES192_KEY_SIZE => {
                    let cipher = Ctr64LE::<Aes192>::new_from_slices(key, &initial_counter)
                        .map_err(|_| CryptorError::InvalidKeyLength {
                            provided: key.len(),
                        })?;
                    AesCtrInner::Aes192(cipher)
                }
                AES256_KEY_SIZE => {
                    let cipher = Ctr64LE::<Aes256>::new_from_slices(key, &initial_counter)
                        .map_err(|_| CryptorError::InvalidKeyLength {
                            provided: key.len(),
                        })?;
                    AesCtrInner::Aes256(cipher)
                }
                provided => return Err(CryptorError::InvalidKeyLength { provided }),
            };
        Ok(Self {
            inner,
            key_len: key.len(),
        })
    }

    /// Returns the AES key length in bytes (`16`, `24`, or `32`).
    #[inline]
    #[must_use]
    pub const fn key_len(&self) -> usize {
        self.key_len
    }

    /// Encrypts or decrypts `data` in place by XORing it with the CTR keystream.
    #[inline]
    pub fn apply_keystream(&mut self, data: &mut [u8]) -> Result<(), CryptorError> {
        let res = match &mut self.inner {
            AesCtrInner::Aes128(c) => c.try_apply_keystream(data),
            AesCtrInner::Aes192(c) => c.try_apply_keystream(data),
            AesCtrInner::Aes256(c) => c.try_apply_keystream(data),
        };
        res.map_err(|_| CryptorError::CounterOverflow)
    }

    /// Encrypts or decrypts `input` into `output`.
    ///
    /// Returns [`CryptorError::BufferLengthMismatch`] if `input.len() != output.len()`.
    #[inline]
    pub fn apply_keystream_b2b(
        &mut self,
        input: &[u8],
        output: &mut [u8],
    ) -> Result<(), CryptorError> {
        if input.len() != output.len() {
            return Err(CryptorError::BufferLengthMismatch {
                input_len: input.len(),
                output_len: output.len(),
            });
        }
        let res = match &mut self.inner {
            AesCtrInner::Aes128(c) => c.try_apply_keystream_b2b(input, output),
            AesCtrInner::Aes192(c) => c.try_apply_keystream_b2b(input, output),
            AesCtrInner::Aes256(c) => c.try_apply_keystream_b2b(input, output),
        };
        res.map_err(|_| CryptorError::CounterOverflow)
    }

    /// Encrypts or decrypts `min(input.len(), output.len())` bytes from `input`
    /// into `output`, returning the number of bytes processed.
    ///
    /// Mirrors `aes_ctr_update` in `libarchive/archive_cryptor.c`.
    #[inline]
    pub fn update(&mut self, input: &[u8], output: &mut [u8]) -> Result<usize, CryptorError> {
        let n = input.len().min(output.len());
        self.apply_keystream_b2b(&input[..n], &mut output[..n])?;
        Ok(n)
    }
}

/// Compile-time IEEE 802.3 CRC-32 lookup table (`0xEDB8_8320`) used for
/// ZipCrypto's per-byte key schedule update.
const CRC32_TABLE: [u32; 256] = {
    let mut table = [0u32; 256];
    let mut i = 0usize;
    while i < 256 {
        let mut crc = i as u32;
        let mut bit = 0usize;
        while bit < 8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ 0xEDB8_8320;
            } else {
                crc >>= 1;
            }
            bit += 1;
        }
        table[i] = crc;
        i += 1;
    }
    table
};

/// Single-byte uncomplemented CRC-32 step used by PKWARE ZipCrypto:
/// `CRC32(c, b) = (c >> 8) ^ CRC32_TABLE[(c ^ b) & 0xff]`.
///
/// Equivalent to `crc32_update(c ^ 0xffff_ffff, &[b]) ^ 0xffff_ffff`.
#[inline]
const fn crc32_byte(crc: u32, byte: u8) -> u32 {
    let idx = ((crc ^ (byte as u32)) & 0xff) as usize;
    (crc >> 8) ^ CRC32_TABLE[idx]
}

/// Initial key schedule constants defined by PKWARE APPNOTE 6.3.10.
const ZIPCRYPTO_INIT_KEYS: [u32; 3] = [305_419_896, 591_751_049, 878_082_192];
const ZIPCRYPTO_LCG_MULT: u32 = 134_775_813;

/// Traditional PKWARE ZipCrypto stream cipher.
///
/// Mirrors `struct trad_enc_ctx` and `trad_enc_*` in
/// `libarchive/archive_read_support_format_zip.c` and
/// `libarchive/archive_write_set_format_zip.c`. Key state is zeroized on drop.
#[derive(Clone)]
pub struct ZipCrypto {
    keys: [u32; 3],
}

impl fmt::Debug for ZipCrypto {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ZipCrypto").finish_non_exhaustive()
    }
}

impl Drop for ZipCrypto {
    fn drop(&mut self) {
        self.keys.zeroize();
    }
}

impl ZipCrypto {
    /// Initializes a ZipCrypto cipher state from `password`.
    #[must_use]
    pub fn new(password: &[u8]) -> Self {
        let mut ctx = Self {
            keys: ZIPCRYPTO_INIT_KEYS,
        };
        for &byte in password {
            ctx.update_keys(byte);
        }
        ctx
    }

    /// Advances the internal 96-bit key schedule with plaintext byte `byte`.
    #[inline]
    pub fn update_keys(&mut self, byte: u8) {
        self.keys[0] = crc32_byte(self.keys[0], byte);
        self.keys[1] = self.keys[1]
            .wrapping_add(self.keys[0] & 0xff)
            .wrapping_mul(ZIPCRYPTO_LCG_MULT)
            .wrapping_add(1);
        let t = (self.keys[1] >> 24) as u8;
        self.keys[2] = crc32_byte(self.keys[2], t);
    }

    /// Produces the next keystream byte without advancing the key schedule.
    #[inline]
    #[must_use]
    pub const fn keystream_byte(&self) -> u8 {
        let temp = (self.keys[2] & 0xffff) | 2;
        ((temp.wrapping_mul(temp ^ 1)) >> 8) as u8
    }

    /// Encrypts a single plaintext byte and updates the key schedule.
    #[inline]
    #[must_use]
    pub fn encrypt_byte(&mut self, plain: u8) -> u8 {
        let cipher = plain ^ self.keystream_byte();
        self.update_keys(plain);
        cipher
    }

    /// Decrypts a single ciphertext byte and updates the key schedule.
    #[inline]
    #[must_use]
    pub fn decrypt_byte(&mut self, cipher: u8) -> u8 {
        let plain = cipher ^ self.keystream_byte();
        self.update_keys(plain);
        plain
    }

    /// Encrypts `buf` in place.
    #[inline]
    pub fn encrypt_in_place(&mut self, buf: &mut [u8]) {
        for byte in buf.iter_mut() {
            *byte = self.encrypt_byte(*byte);
        }
    }

    /// Decrypts `buf` in place.
    #[inline]
    pub fn decrypt_in_place(&mut self, buf: &mut [u8]) {
        for byte in buf.iter_mut() {
            *byte = self.decrypt_byte(*byte);
        }
    }

    /// Encrypts `min(input.len(), output.len())` bytes from `input` into
    /// `output`, returning the number of bytes encrypted.
    ///
    /// Mirrors `trad_enc_encrypt_update`.
    #[inline]
    pub fn encrypt(&mut self, input: &[u8], output: &mut [u8]) -> usize {
        let n = input.len().min(output.len());
        for (&src, dst) in input[..n].iter().zip(output[..n].iter_mut()) {
            *dst = self.encrypt_byte(src);
        }
        n
    }

    /// Decrypts `min(input.len(), output.len())` bytes from `input` into
    /// `output`, returning the number of bytes decrypted.
    ///
    /// Mirrors `trad_enc_decrypt_update`.
    #[inline]
    pub fn decrypt(&mut self, input: &[u8], output: &mut [u8]) -> usize {
        let n = input.len().min(output.len());
        for (&src, dst) in input[..n].iter().zip(output[..n].iter_mut()) {
            *dst = self.decrypt_byte(src);
        }
        n
    }

    /// Builds and encrypts a 12-byte PKWARE encryption header from an 11-byte
    /// random prefix and the 1-byte check value (high byte of CRC-32 or DOS
    /// modification time), leaving the cipher positioned for the entry payload.
    #[must_use]
    pub fn encrypt_header(
        &mut self,
        random_prefix: [u8; ZIPCRYPTO_HEADER_SIZE - 1],
        check_byte: u8,
    ) -> [u8; ZIPCRYPTO_HEADER_SIZE] {
        let mut header = [0u8; ZIPCRYPTO_HEADER_SIZE];
        header[..ZIPCRYPTO_HEADER_SIZE - 1].copy_from_slice(&random_prefix);
        header[ZIPCRYPTO_HEADER_SIZE - 1] = check_byte;
        self.encrypt_in_place(&mut header);
        header
    }

    /// Decrypts a 12-byte PKWARE encryption header and returns the decrypted
    /// 12th check byte, leaving the cipher positioned for the entry payload.
    ///
    /// Mirrors `trad_enc_init` in `libarchive/archive_read_support_format_zip.c`.
    pub fn decrypt_header(&mut self, encrypted_header: &[u8]) -> Result<u8, CryptorError> {
        if encrypted_header.len() < ZIPCRYPTO_HEADER_SIZE {
            return Err(CryptorError::InvalidHeaderLength {
                required: ZIPCRYPTO_HEADER_SIZE,
                provided: encrypted_header.len(),
            });
        }
        let mut header = [0u8; ZIPCRYPTO_HEADER_SIZE];
        self.decrypt(&encrypted_header[..ZIPCRYPTO_HEADER_SIZE], &mut header);
        let check = header[ZIPCRYPTO_HEADER_SIZE - 1];
        header.zeroize();
        Ok(check)
    }

    /// Returns the current 96-bit internal key tuple `(key0, key1, key2)`.
    #[inline]
    #[must_use]
    pub const fn keys(&self) -> [u32; 3] {
        self.keys
    }
}

#[cfg(test)]
mod tests {
    use aes::cipher::{Array, BlockCipherEncrypt as _, KeyInit as _};

    use crate::crypto::crc32::crc32_update;
    use crate::crypto::digest::to_hex_lower;
    use crate::crypto::hmac::hmac_sha1;

    use super::*;

    /// Direct reference implementation of `libarchive/archive_cryptor.c`'s
    /// `aes_ctr_update` (little-endian 64-bit counter incremented before each
    /// 16-byte AES-ECB block) for differential testing against `AesCtr`.
    fn reference_winzip_aes_ctr(key: &[u8], data: &[u8]) -> Vec<u8> {
        let mut nonce = [0u8; AES_BLOCK_SIZE];
        let mut out = Vec::with_capacity(data.len());
        let mut encr_buf = [0u8; AES_BLOCK_SIZE];
        let mut pos = AES_BLOCK_SIZE;

        for &b in data {
            if pos == AES_BLOCK_SIZE {
                for byte in &mut nonce[..8] {
                    *byte = byte.wrapping_add(1);
                    if *byte != 0 {
                        break;
                    }
                }
                let mut block = Array::from(nonce);
                match key.len() {
                    16 => Aes128::new_from_slice(key)
                        .unwrap()
                        .encrypt_block(&mut block),
                    24 => Aes192::new_from_slice(key)
                        .unwrap()
                        .encrypt_block(&mut block),
                    32 => Aes256::new_from_slice(key)
                        .unwrap()
                        .encrypt_block(&mut block),
                    _ => unreachable!(),
                }
                encr_buf.copy_from_slice(block.as_slice());
                pos = 0;
            }
            out.push(b ^ encr_buf[pos]);
            pos += 1;
        }
        out
    }

    #[test]
    fn rfc6070_pbkdf2_sha1_vectors() {
        // RFC 6070 test vector 1: P="password", S="salt", c=1, dkLen=20
        let dk1: [u8; 20] = pbkdf2_sha1_array(b"password", b"salt", 1).unwrap();
        assert_eq!(
            to_hex_lower(&dk1),
            "0c60c80f961f0e71f3a9b524af6012062fe037a6"
        );

        // RFC 6070 test vector 2: P="password", S="salt", c=2, dkLen=20
        let dk2: [u8; 20] = pbkdf2_sha1_array(b"password", b"salt", 2).unwrap();
        assert_eq!(
            to_hex_lower(&dk2),
            "ea6c014dc72d6f8ccd1ed92ace1d41f0d8de8957"
        );

        // RFC 6070 test vector 3: P="password", S="salt", c=4096, dkLen=20
        let dk3: [u8; 20] = pbkdf2_sha1_array(b"password", b"salt", 4096).unwrap();
        assert_eq!(
            to_hex_lower(&dk3),
            "4b007901b765489abead49d926f721d065a429c1"
        );

        // RFC 6070 test vector 5 (multi-block dkLen=25)
        let dk5: [u8; 25] = pbkdf2_sha1_array(
            b"passwordPASSWORDpassword",
            b"saltSALTsaltSALTsaltSALTsaltSALTsalt",
            4096,
        )
        .unwrap();
        assert_eq!(
            to_hex_lower(&dk5),
            "3d2eec4fe41c849b80c8d83662c0e44a8b291a964cf2f07038"
        );

        // RFC 6070 test vector 6 (embedded NUL bytes)
        let dk6: [u8; 16] = pbkdf2_sha1_array(b"pass\0word", b"sa\0lt", 4096).unwrap();
        assert_eq!(to_hex_lower(&dk6), "56fa6aa75548099dcc37d7f03425e0c3");

        // Zero rounds is rejected; empty output succeeds for valid rounds.
        assert_eq!(
            pbkdf2_sha1(b"pw", b"salt", 0, &mut [0u8; 16]),
            Err(CryptorError::InvalidRounds)
        );
        assert!(pbkdf2_sha1(b"pw", b"salt", 1, &mut []).is_ok());
    }

    #[test]
    fn pbkdf2_sha256_vectors() {
        // RFC 7914 / standard PBKDF2-HMAC-SHA256 vector: P="password", S="salt", c=1, dkLen=32
        let mut dk1 = [0u8; 32];
        pbkdf2_sha256(b"password", b"salt", 1, &mut dk1).unwrap();
        assert_eq!(
            to_hex_lower(&dk1),
            "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b"
        );

        let mut dk2 = [0u8; 32];
        pbkdf2_sha256(b"password", b"salt", 2, &mut dk2).unwrap();
        assert_eq!(
            to_hex_lower(&dk2),
            "ae4d0c95af6b46d32d0adff928f06dd02a303f8ef3c251dfd6e2d85a95474c43"
        );

        assert_eq!(
            pbkdf2_sha256(b"pw", b"salt", 0, &mut dk1),
            Err(CryptorError::InvalidRounds)
        );
    }

    #[test]
    fn aes_ctr_matches_reference_all_key_sizes_and_chunking() {
        let plaintext: Vec<u8> = (0..1027usize)
            .map(|i| (i.wrapping_mul(37).wrapping_add(11) & 0xff) as u8)
            .collect();

        for key_len in [AES128_KEY_SIZE, AES192_KEY_SIZE, AES256_KEY_SIZE] {
            let key: Vec<u8> = (0..key_len)
                .map(|i| (i.wrapping_mul(13).wrapping_add(5) & 0xff) as u8)
                .collect();
            let expected = reference_winzip_aes_ctr(&key, &plaintext);

            // One-shot in-place encrypt and decrypt
            let mut enc = AesCtr::new(&key).unwrap();
            assert_eq!(enc.key_len(), key_len);
            let mut buf = plaintext.clone();
            enc.apply_keystream(&mut buf).unwrap();
            assert_eq!(buf, expected);

            let mut dec = AesCtr::new(&key).unwrap();
            dec.apply_keystream(&mut buf).unwrap();
            assert_eq!(buf, plaintext);

            // Streaming across misaligned chunk boundaries via update()
            for chunk_size in [1, 3, 7, 15, 16, 17, 31, 32, 33, 64] {
                let mut stream_enc = AesCtr::new(&key).unwrap();
                let mut ct = vec![0u8; plaintext.len()];
                let mut offset = 0;
                while offset < plaintext.len() {
                    let end = (offset + chunk_size).min(plaintext.len());
                    let written = stream_enc
                        .update(&plaintext[offset..end], &mut ct[offset..end])
                        .unwrap();
                    assert_eq!(written, end - offset);
                    offset = end;
                }
                assert_eq!(ct, expected);
            }
        }
    }

    #[test]
    fn aes_ctr_error_cases_and_partial_update() {
        assert_eq!(
            AesCtr::new(&[0u8; 15]).unwrap_err(),
            CryptorError::InvalidKeyLength { provided: 15 }
        );
        assert_eq!(
            AesCtr::new(&[0u8; 33]).unwrap_err(),
            CryptorError::InvalidKeyLength { provided: 33 }
        );

        let key = [0x42u8; AES128_KEY_SIZE];
        let mut cipher = AesCtr::new(&key).unwrap();

        // Empty slice is a no-op
        cipher.apply_keystream(&mut []).unwrap();

        // Mismatched b2b buffers return BufferLengthMismatch
        let mut out_short = [0u8; 4];
        assert_eq!(
            cipher.apply_keystream_b2b(&[1u8; 8], &mut out_short),
            Err(CryptorError::BufferLengthMismatch {
                input_len: 8,
                output_len: 4
            })
        );

        // update() processes min(in.len(), out.len())
        let n = cipher.update(&[1u8; 8], &mut out_short).unwrap();
        assert_eq!(n, 4);
    }

    #[test]
    fn fips197_aes_128_192_256_ctr_block0_vectors() {
        let ctr0: [u8; 16] = [
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
            0xee, 0xff,
        ];
        let full_key: [u8; 32] = core::array::from_fn(|i| i as u8);

        for (key_len, expected_hex) in [
            (AES128_KEY_SIZE, "69c4e0d86a7b0430d8cdb78070b4c55a"),
            (AES192_KEY_SIZE, "dda97ca4864cdfe06eaf70a0ec0d7191"),
            (AES256_KEY_SIZE, "8ea2b7ca516745bfeafc49904b496089"),
        ] {
            let mut cipher = AesCtr::with_initial_counter(&full_key[..key_len], ctr0).unwrap();
            let mut block = [0u8; 16];
            cipher.apply_keystream(&mut block).unwrap();
            assert_eq!(to_hex_lower(&block), expected_hex);
        }
    }

    #[test]
    fn winzip_aes_end_to_end_roundtrip() {
        let password = b"libarchive-winzip-test";
        let plaintext = b"The quick brown fox jumps over the lazy dog 0123456789!";

        for (code, strength, salt) in [
            (1u8, WinZipAesStrength::Aes128, &[0x11u8; 8][..]),
            (2u8, WinZipAesStrength::Aes192, &[0x22u8; 12][..]),
            (3u8, WinZipAesStrength::Aes256, &[0x33u8; 16][..]),
        ] {
            assert_eq!(WinZipAesStrength::from_code(code), Some(strength));
            assert_eq!(strength.code(), code);

            let keys = WinZipAesKeys::derive(password, salt, strength).unwrap();
            assert!(keys.verify_password(keys.password_verifier()));
            let mut wrong_pv = keys.password_verifier();
            wrong_pv[0] ^= 0xff;
            assert!(!keys.verify_password(wrong_pv));

            let mut ciphertext = plaintext.to_vec();
            let mut enc = AesCtr::new(keys.encryption_key()).unwrap();
            enc.apply_keystream(&mut ciphertext).unwrap();
            assert_ne!(ciphertext.as_slice(), plaintext.as_slice());

            let auth_tag = hmac_sha1(keys.authentication_key(), &ciphertext);
            let auth_code = &auth_tag[..crate::crypto::hmac::WINZIP_AUTH_CODE_LEN];

            // Decrypt side re-derives keys, checks password verifier + HMAC, decrypts
            let dec_keys = WinZipAesKeys::derive(password, salt, strength).unwrap();
            assert!(dec_keys.verify_password(keys.password_verifier()));
            let mut mac = crate::crypto::hmac::HmacSha1::new(dec_keys.authentication_key());
            mac.update(&ciphertext);
            assert!(mac.verify_truncated_left(auth_code).is_ok());

            let mut recovered = ciphertext.clone();
            let mut dec = AesCtr::new(dec_keys.encryption_key()).unwrap();
            dec.apply_keystream(&mut recovered).unwrap();
            assert_eq!(recovered.as_slice(), plaintext.as_slice());
        }

        // Wrong salt length rejected
        assert_eq!(
            WinZipAesKeys::derive(password, &[0u8; 7], WinZipAesStrength::Aes128).unwrap_err(),
            CryptorError::InvalidHeaderLength {
                required: 8,
                provided: 7
            }
        );
        assert_eq!(WinZipAesStrength::from_code(0), None);
        assert_eq!(WinZipAesStrength::from_code(4), None);
    }

    #[test]
    fn zipcrypto_crc32_byte_matches_crc32_update() {
        for &c in &[0u32, 0x1234_5678, 0xdead_beef, 0xffff_ffff, 305_419_896] {
            for b in 0u8..=255 {
                let fast = crc32_byte(c, b);
                let via_lib = crc32_update(c ^ 0xffff_ffff, &[b]) ^ 0xffff_ffff;
                assert_eq!(fast, via_lib);
            }
        }
    }

    #[test]
    fn zipcrypto_known_keys_and_roundtrip() {
        // Empty password preserves PKWARE initial key constants
        let empty = ZipCrypto::new(b"");
        assert_eq!(empty.keys(), [0x1234_5678, 0x2345_6789, 0x3456_7890]);

        // Deterministic key derivation check against PKWARE spec steps for password "a"
        let pw_a = ZipCrypto::new(b"a");
        let k0 = crc32_byte(0x1234_5678, b'a');
        let k1 = 0x2345_6789u32
            .wrapping_add(k0 & 0xff)
            .wrapping_mul(134_775_813)
            .wrapping_add(1);
        let k2 = crc32_byte(0x3456_7890, (k1 >> 24) as u8);
        assert_eq!(pw_a.keys(), [k0, k1, k2]);

        // Header + streaming payload round-trip
        let password = b"secret-zip-password";
        let random_prefix = [
            0x10, 0x21, 0x32, 0x43, 0x54, 0x65, 0x76, 0x87, 0x98, 0xa9, 0xba,
        ];
        let check_byte = 0x5cu8;
        let payload = b"Traditional PKWARE ZipCrypto streaming test payload!";

        let mut enc = ZipCrypto::new(password);
        let enc_header = enc.encrypt_header(random_prefix, check_byte);
        let mut ciphertext = vec![0u8; payload.len()];
        assert_eq!(enc.encrypt(payload, &mut ciphertext), payload.len());
        assert_ne!(ciphertext.as_slice(), payload.as_slice());

        // Decrypt header and payload in small chunks
        let mut dec = ZipCrypto::new(password);
        let got_check = dec.decrypt_header(&enc_header).unwrap();
        assert_eq!(got_check, check_byte);

        let mut recovered = ciphertext.clone();
        for chunk in recovered.chunks_mut(5) {
            dec.decrypt_in_place(chunk);
        }
        assert_eq!(recovered.as_slice(), payload.as_slice());

        // Wrong password fails header check (with overwhelming probability) and corrupts payload
        let mut wrong = ZipCrypto::new(b"wrong-password");
        let _ = wrong.decrypt_header(&enc_header).unwrap();
        let mut bad_plain = ciphertext;
        wrong.decrypt_in_place(&mut bad_plain);
        assert_ne!(bad_plain.as_slice(), payload.as_slice());

        // Short header rejected
        let mut short = ZipCrypto::new(password);
        assert_eq!(
            short.decrypt_header(&[0u8; 11]),
            Err(CryptorError::InvalidHeaderLength {
                required: ZIPCRYPTO_HEADER_SIZE,
                provided: 11,
            })
        );
    }

    #[test]
    fn debug_does_not_leak_secrets() {
        let keys = WinZipAesKeys::derive(b"pw", &[0u8; 8], WinZipAesStrength::Aes128).unwrap();
        let aes = AesCtr::new(keys.encryption_key()).unwrap();
        let zip = ZipCrypto::new(b"pw");
        assert!(format!("{keys:?}").contains("WinZipAesKeys"));
        assert!(format!("{aes:?}").contains("AesCtr"));
        assert!(format!("{zip:?}").contains("ZipCrypto"));
    }
}
