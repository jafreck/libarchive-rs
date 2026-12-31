//! Streaming multi-layer read and write filter pipelines for `libarchive-rs`.
//!
//! All implementations strictly forbid `unsafe` code and never spawn external
//! child processes.
pub mod b64;
pub mod bzip2;
pub mod chain;
pub mod compress;
pub mod gzip;
pub mod lz4;
pub mod lzop;
pub mod none;
pub mod rpm;
pub mod traits;
pub mod unsupported;
pub mod uu;
pub mod xz;
pub mod zstd;

pub use crate::filters::b64::{B64ReadBidder, B64WriteFilter};
pub use crate::filters::bzip2::{
    bzip2_compress, bzip2_decompress, Bzip2Decoder, Bzip2Encoder, Bzip2ReadBidder, Bzip2ReadFilter,
    Bzip2WriteFilter,
};
pub use crate::filters::chain::{
    FilterChain, FilterChainBuilder, FilterLayerInfo, FilterNode, RatioGuard, WriteFilterChain,
    ALL_READ_FILTER_CODES, ALL_WRITE_FILTER_NAMES,
};
pub use crate::filters::compress::{CompressReadBidder, CompressReadFilter, CompressWriteFilter};
pub use crate::filters::gzip::{
    deflate_raw, inflate_raw, zlib_compress, zlib_decompress, CodecStep, DeflateState,
    GzipReadBidder, GzipReadFilter, GzipWriteFilter, InflateState, RawDeflateDecoder,
    RawDeflateEncoder, ZlibDecoder, ZlibEncoder,
};
pub use crate::filters::lz4::{
    compress_lz4_frame, compress_lz4_frame_with_options, compress_lz4_legacy, decompress_lz4,
    decompress_lz4_limited, Lz4BlockSize, Lz4Decoder, Lz4FrameEncoder, Lz4FrameOptions,
    Lz4LegacyEncoder, Lz4ReadBidder, Lz4ReadFilter, Lz4WriteFilter,
};
pub use crate::filters::lzop::{
    lzo1x_compress, lzo1x_decompress_safe, LzoError, LzopReadBidder, LzopReadFilter,
    LzopWriteFilter,
};
pub use crate::filters::none::{
    BlockingWriteSink, IoReadSource, IoWriteSink, NoneReadFilter, NoneWriteFilter,
    SeekableReadSource, SliceReadSource, VecWriteSink,
};
pub use crate::filters::rpm::{RpmReadBidder, RpmReadFilter};
pub use crate::filters::traits::{
    BlockConfig, FilterHeaderMetadata, FilterLimits, ReadFilter, ReadFilterBidder, ReadSource,
    ReadStream, SeekWhence, WriteFilter, WriteFilterState, WriteSink, WriteSinkIo,
    DEFAULT_BYTES_PER_BLOCK, DEFAULT_MAX_DECOMPRESSION_RATIO, DEFAULT_MAX_FILTER_LAYERS,
    DEFAULT_MAX_PEEK_BYTES, DEFAULT_MIN_RATIO_CHECK_BYTES, DEFAULT_READ_CHUNK_SIZE,
};
pub use crate::filters::unsupported::{
    GrzipBidder, GrzipWriteFilter, LrzipBidder, LrzipCompression, LrzipWriteFilter, ProgramBidder,
    ProgramWriteFilter, GRZIP_MAGIC, LRZIP_MAGIC,
};
pub use crate::filters::uu::{UuReadBidder, UuReadFilter, UuWriteFilter};
pub use crate::filters::xz::{
    compress_raw_lzma1, compress_raw_lzma2, decode_lzma2_dict_size, decompress_raw_lzma1,
    decompress_raw_lzma2, encode_lzma2_dict_prop, LzipReadBidder, LzipReadFilter, LzipWriteFilter,
    Lzma1Props, LzmaReadBidder, LzmaReadFilter, LzmaWriteFilter, RawLzma1Decoder, RawLzma1Encoder,
    RawLzma2Decoder, RawLzma2Encoder, XzCheckType, XzPreFilter, XzReadBidder, XzReadFilter,
    XzWriteFilter,
};
pub use crate::filters::zstd::{
    compress_zstd, compress_zstd_with_options, decompress_zstd, decompress_zstd_limited,
    ZstdCompressionMode, ZstdDecoder, ZstdEncoder, ZstdEncoderOptions, ZstdReadBidder,
    ZstdReadFilter, ZstdWriteFilter,
};
