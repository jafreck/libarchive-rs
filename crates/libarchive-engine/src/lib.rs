//! Generic streaming [`ArchiveReader`] and [`ArchiveWriter`] state machines
//! plus [`ReadFormat`] / [`ReadFormatFactory`] and
//! [`WriteFormat`] / [`WriteFormatFactory`] traits enabling independent format
//! crates in 100% safe Rust (`#![forbid(unsafe_code)]`).

#![forbid(unsafe_code)]

pub mod read;
pub mod read_extract;
pub mod read_open;
pub mod write;
pub mod write_open;

pub use libarchive_filters::chain::{
    FilterChain, FilterChainBuilder, FilterLayerInfo, WriteFilterChain,
};
pub use libarchive_filters::none::{
    BlockingWriteSink, IoReadSource, IoWriteSink, NoneWriteFilter, SeekableReadSource,
    SliceReadSource, VecWriteSink,
};
pub use libarchive_filters::traits::{
    BlockConfig, FilterHeaderMetadata, FilterLimits, ReadFilter, ReadFilterBidder, ReadSource,
    ReadStream, SeekWhence, WriteFilter, WriteFilterState, WriteSink, WriteSinkIo,
    DEFAULT_BYTES_PER_BLOCK,
};

pub use crate::read::{
    ArchiveReader, DataBlock, FilterStream, PassphraseCallback, PassphraseProvider,
    PassphraseStore, ReadContext, ReadDataStatus, ReadFormat, ReadFormatFactory,
};
pub use crate::read_open::{
    CallbackReadSource, FdReadSource, FileReadSource, FileRefReadSource, FilenameReadSource,
    MemoryReadSource, MultiVolumeReadSource, OpenOptions, OwnedFdReadSource, OwnedMemoryReadSource,
    StdinReadSource, DEFAULT_DISK_BLOCK_SIZE, DEFAULT_FILE_BLOCK_SIZE,
};
pub use crate::write::{
    entry_filetype_unsupported_error, option_header_charset, ArchiveWriter, WriteContext,
    WriteFormat, WriteFormatFactory, WritePassphraseCallback, WritePassphraseProvider,
    WritePassphraseStore, WritePipeline,
};
pub use crate::write_open::{
    CallbackWriteSink, FdWriteSink, FileRefWriteSink, FileWriteSink, FilenameWriteSink,
    MemoryWriteSink, OwnedFdWriteSink, StdoutWriteSink,
};
