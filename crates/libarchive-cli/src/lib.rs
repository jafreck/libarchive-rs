//! Shared internal CLI frontend helpers for `libarchive-cli` binaries
//! (`bsdtar`, `bsdcpio`, `bsdcat`, and `bsdunzip`).

#![forbid(unsafe_code)]

#[cfg(windows)]
compile_error!(
    "libarchive-cli only supports Unix platforms (Linux, macOS, and BSDs); Windows is not supported."
);

#[doc(hidden)]
pub mod fe;
