//! Mtree v1/v2 and XAR v1 [`libarchive_engine::ReadFormat`] and
//! [`libarchive_engine::WriteFormat`] implementations in 100% safe Rust
//! (`#![forbid(unsafe_code)]`).

#![forbid(unsafe_code)]

pub mod mtree_read;
pub mod mtree_write;
pub mod xar_read;
pub mod xar_write;

pub use mtree_read::{MtreeReadFormat, MtreeReadFormatFactory};
pub use mtree_write::{MtreeClassicWriteFormatFactory, MtreeWriteFormat, MtreeWriteFormatFactory};
pub use xar_read::{XarReadFormat, XarReadFormatFactory};
pub use xar_write::{XarWriteFormat, XarWriteFormatFactory};
