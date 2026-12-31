//! Mtree v1/v2 and XAR v1 [`crate::engine::ReadFormat`] and
//! [`crate::engine::WriteFormat`] implementations in 100% safe Rust.

#[cfg(feature = "mtree")]
pub mod mtree_read;
#[cfg(feature = "mtree")]
pub mod mtree_write;
#[cfg(feature = "xar")]
pub mod xar_read;
#[cfg(feature = "xar")]
pub mod xar_write;

#[cfg(feature = "mtree")]
pub use mtree_read::{MtreeReadFormat, MtreeReadFormatFactory};
#[cfg(feature = "mtree")]
pub use mtree_write::{MtreeClassicWriteFormatFactory, MtreeWriteFormat, MtreeWriteFormatFactory};
#[cfg(feature = "xar")]
pub use xar_read::{XarReadFormat, XarReadFormatFactory};
#[cfg(feature = "xar")]
pub use xar_write::{XarWriteFormat, XarWriteFormatFactory};
