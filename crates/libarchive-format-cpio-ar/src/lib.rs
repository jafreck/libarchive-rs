//! Streaming `ReadFormat` and `WriteFormat` implementations for the CPIO, AR,
//! Empty, Raw, Shar/Shardump, and WARC archive formats in 100% safe Rust
//! (`#![forbid(unsafe_code)]`).

#![forbid(unsafe_code)]

pub mod ar;
pub mod cpio_read;
pub mod cpio_write;
pub mod raw_empty;
pub mod shar;
pub mod warc;

pub use ar::{
    ArBsdWriteFormat, ArBsdWriteFormatFactory, ArGnuWriteFormat, ArGnuWriteFormatFactory,
    ArReadFormat, ArReadFormatFactory,
};
pub use cpio_read::{support_format_cpio, CpioReadFormat, CpioReadFormatFactory};
pub use cpio_write::{
    CpioBinWriteFormat, CpioBinWriteFormatFactory, CpioNewcWriteFormat, CpioNewcWriteFormatFactory,
    CpioOdcWriteFormat, CpioOdcWriteFormatFactory, CpioPwbWriteFormat, CpioPwbWriteFormatFactory,
};
pub use raw_empty::{
    EmptyReadFormat, EmptyReadFormatFactory, RawReadFormat, RawReadFormatFactory, RawWriteFormat,
    RawWriteFormatFactory,
};
pub use shar::{
    SharDumpWriteFormat, SharDumpWriteFormatFactory, SharWriteFormat, SharWriteFormatFactory,
};
pub use warc::{WarcReadFormat, WarcReadFormatFactory, WarcWriteFormat, WarcWriteFormatFactory};
