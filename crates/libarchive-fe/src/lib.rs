//! Shared safe-Rust CLI frontend utilities for `bsdtar`, `bsdcpio`, `bsdcat`,
//! and `bsdunzip`.
//!
//! This crate mirrors the C `libarchive_fe` helper library in 100% safe Rust
//! (`#![forbid(unsafe_code)]`), providing:
//! - Program-name prefixed diagnostic formatting (`err`),
//! - Explicit sensitive buffer zeroization (`bzero`),
//! - Bounded delimited line reading (`getline`),
//! - Streaming file-list reading for `-T` / `--null` (`line_reader`),
//! - POSIX `fnmatch` globbing (`fnmatch`),
//! - BSD symbolic file mode parsing (`setmode`),
//! - Safe TTY passphrase prompting (`passphrase`).

#![forbid(unsafe_code)]

pub mod bzero;
pub mod err;
pub mod fnmatch;
pub mod getline;
pub mod line_reader;
pub mod passphrase;
pub mod setmode;

pub use bzero::{explicit_bzero, explicit_bzero_str, explicit_bzero_vec, Zeroizing};
pub use err::{
    lafe_err_io, lafe_errc, lafe_getprogname, lafe_setprogname, lafe_warn_io, lafe_warnc,
    lafe_warnc_to,
};
pub use fnmatch::{
    fnmatch_bytes, FNM_CASEFOLD, FNM_FILE_NAME, FNM_IGNORECASE, FNM_LEADING_DIR, FNM_NOESCAPE,
    FNM_NOMATCH, FNM_NOSYS, FNM_PATHNAME, FNM_PERIOD,
};
pub use getline::{lafe_getdelim, lafe_getdelim_bounded, lafe_getline, lafe_getline_bounded};
pub use line_reader::LineReader;
pub use passphrase::{
    lafe_readpassphrase, readpassphrase, readpassphrase_from_io, RPP_ECHO_OFF, RPP_ECHO_ON,
    RPP_FORCELOWER, RPP_FORCEUPPER, RPP_REQUIRE_TTY, RPP_SEVENBIT, RPP_STDIN,
};
pub use setmode::{lafe_getmode, lafe_setmode, lafe_setmode_with_umask, ModeSpec, SetModeError};
