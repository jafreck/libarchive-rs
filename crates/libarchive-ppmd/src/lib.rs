#![forbid(unsafe_code)]

//! Safe pure-Rust PPMd7 (PPMd var.H) and PPMd8 (PPMd var.I) statistical models
//! and range coders for 7zip, RAR4, and ZIP (method 98).

pub mod common;
pub mod ppmd7;
pub mod ppmd8;

pub use common::{
    ByteIn, ByteOut, PpmdError, PpmdRangeDecoder, PpmdSee, PpmdState, SliceByteIn,
    DEFAULT_MAX_MEM_SIZE,
};
pub use ppmd7::{
    Ppmd7, Ppmd7RarRangeDec, Ppmd7zRangeDec, Ppmd7zRangeEnc, PPMD7_DEFAULT_MEM_SIZE,
    PPMD7_DEFAULT_ORDER, PPMD7_MAX_MEM_SIZE, PPMD7_MAX_ORDER, PPMD7_MIN_MEM_SIZE, PPMD7_MIN_ORDER,
};
