#![forbid(unsafe_code)]

//! Pure-Rust cryptographic primitives, checksums, message digests, MACs,
//! ciphers, and CSPRNG for `libarchive-rs`.
//!
//! All implementations forbid `unsafe` code and avoid OpenSSL, `ring`, and
//! native `-sys` dependencies.

pub mod blake2;
pub mod crc32;
pub mod cryptor;
pub mod digest;
pub mod hmac;
pub mod random;
pub mod xxhash;

pub use crate::blake2::{
    blake2s, blake2s_256, blake2sp, blake2sp_256, blake2sp_256_keyed, Blake2Error, Blake2s,
    Blake2sParam, Blake2sp, BLAKE2SP_PARALLELISM_DEGREE, BLAKE2S_BLOCKBYTES, BLAKE2S_KEYBYTES,
    BLAKE2S_OUTBYTES, BLAKE2S_PERSONALBYTES, BLAKE2S_SALTBYTES,
};
pub use crate::crc32::{crc32, crc32_combine, crc32_update, Crc32};
pub use crate::cryptor::{
    pbkdf2_sha1, pbkdf2_sha1_array, pbkdf2_sha256, AesCtr, CryptorError, WinZipAesKeys,
    WinZipAesStrength, ZipCrypto, AES128_KEY_SIZE, AES192_KEY_SIZE, AES256_KEY_SIZE,
    AES_BLOCK_SIZE, AES_MAX_KEY_SIZE, WINZIP_PBKDF2_ROUNDS, WINZIP_PWD_VERIFY_LEN,
    ZIPCRYPTO_HEADER_SIZE,
};
pub use crate::digest::{
    digest, md5, rmd160, sha1, sha256, sha384, sha512, to_hex_lower, DigestAlgorithm, DigestError,
    DigestOutput, Md5Hasher, Rmd160Hasher, Sha1Hasher, Sha256Hasher, Sha384Hasher, Sha512Hasher,
    StreamingDigest, MAX_DIGEST_LEN, MD5_DIGEST_LEN, RMD160_DIGEST_LEN, SHA1_DIGEST_LEN,
    SHA256_DIGEST_LEN, SHA384_DIGEST_LEN, SHA512_DIGEST_LEN,
};
pub use crate::hmac::{
    hmac_sha1, hmac_sha1_verify, hmac_sha256, hmac_sha256_verify, HmacError, HmacSha1, HmacSha256,
    HMAC_SHA1_LEN, HMAC_SHA256_LEN, WINZIP_AUTH_CODE_LEN,
};
pub use crate::random::{
    archive_random, fill_bytes, random_bytes, random_u32, random_u64, RandomError,
};
pub use crate::xxhash::{xxhash32, XxHash32};
