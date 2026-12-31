//! Complete 7-Zip (`.7z`) reader and writer in 100% safe Rust (`#![forbid(unsafe_code)]`).
//!
//! Provides:
//! - [`bcj`]: Delta and BCJ/BCJ2 executable filter decoders (`x86`, `BCJ2`,
//!   `ARM`, `ARM-Thumb`, `ARM64`, `IA-64`, `PowerPC`, `SPARC`, `RISC-V`).
//! - [`read`]: Streaming 7-Zip [`crate::engine::ReadFormat`] implementation
//!   supporting Copy, Deflate, BZip2, LZMA1, LZMA2, PPMd7, and Zstd codecs,
//!   encoded headers, solid folders, PE/ELF SFX archives, symlinks, Windows
//!   attributes, CRC-32 verification, and bounded allocations.
//! - [`mod@write`]: 7-Zip [`crate::engine::WriteFormat`] implementation.
pub mod bcj;
pub mod read;
pub mod write;

pub use crate::formats::seven_zip::bcj::{
    bcj_lookahead, compressor_name, decode_codec_id, is_crypto_codec, is_supported_filter,
    Bcj2Decoder, BcjDecoder, BcjKind, DeltaDecoder, DeltaEncoder, CODEC_ARM, CODEC_ARM64,
    CODEC_ARMTHUMB, CODEC_BZ2, CODEC_COPY, CODEC_CRYPTO_AES_256_SHA_256, CODEC_CRYPTO_MAIN_ZIP,
    CODEC_CRYPTO_RAR_29, CODEC_DEFLATE, CODEC_DELTA, CODEC_IA64, CODEC_LZMA, CODEC_LZMA2,
    CODEC_POWERPC, CODEC_PPMD, CODEC_RISCV, CODEC_SPARC, CODEC_X86, CODEC_X86_BCJ2, CODEC_ZSTD,
};
pub use crate::formats::seven_zip::read::{
    SevenZipReadFactory, SevenZipReader, SEVENZIP_SIGNATURE,
};
pub use crate::formats::seven_zip::write::{SevenZipWriteFactory, SevenZipWriter};
