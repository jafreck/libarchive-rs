//! ZIP and ZIP64 streaming and seekable reader and writer implementations
//! (`#![forbid(unsafe_code)]`).
pub mod deflate64;
pub mod read;
pub mod write;

pub use crate::formats::zip::deflate64::{
    decompress_deflate64, Deflate64Decoder, Deflate64Error, Deflate64Step, DEFLATE64_MAX_MATCH_LEN,
    DEFLATE64_WINDOW_SIZE,
};
pub use crate::formats::zip::read::{
    support_format_zip, support_format_zip_seekable, support_format_zip_streamable,
    ZipSeekableReadFormat, ZipSeekableReadFormatFactory, ZipStreamableReadFormat,
    ZipStreamableReadFormatFactory,
};
pub use crate::formats::zip::write::{set_format_zip, ZipWriteFormat, ZipWriteFormatFactory};
