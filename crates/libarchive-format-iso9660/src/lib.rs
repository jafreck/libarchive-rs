//! ISO9660 (ECMA-119) reader and writer for `libarchive-rs`.
//!
//! Supports primary, supplementary (Joliet UCS-2/UTF-16BE), and enhanced volume
//! descriptors, Rock Ridge (RRIP/SUSP) POSIX extensions, deep-directory
//! relocation (`rr_moved` / `CL` / `RE`), multi-extent files, and zisofs
//! paged-zlib decompression in 100% safe Rust (`#![forbid(unsafe_code)]`).

#![forbid(unsafe_code)]

pub mod read;
pub mod write;
pub mod write_rockridge;

pub use crate::read::{Iso9660ReadFormat, Iso9660ReadFormatFactory};
pub use crate::write::{Iso9660WriteFormat, Iso9660WriteFormatFactory};
