//! Entry filtering engine for `libarchive-rs` (compatible with libarchive 3.8.12).
//!
//! Provides libarchive-compatible path glob matching ([`pathmatch`]) with
//! `PATHMATCH_NO_ANCHOR_START` and `PATHMATCH_NO_ANCHOR_END` semantics, as well
//! as pattern, timestamp, and ownership filtering ([`matcher`]).

#![forbid(unsafe_code)]

pub mod matcher;
pub mod pathmatch;

pub use libarchive_core::codes::{
    MatchFlags, ARCHIVE_MATCH_CTIME, ARCHIVE_MATCH_EQUAL, ARCHIVE_MATCH_MTIME, ARCHIVE_MATCH_NEWER,
    ARCHIVE_MATCH_OLDER,
};
pub use matcher::{ArchiveMatch, MAX_PATTERN_LINE_LEN};
pub use pathmatch::{
    archive_pathmatch, archive_pathmatch_bytes, archive_pathmatch_w, pathmatch_bytes,
    pathmatch_chars, pathmatch_entry, pathmatch_opt_bytes, pathmatch_opt_chars, pathmatch_str,
    PathMatchError, PathMatchFlags, PATHMATCH_MAX_RECURSION, PATHMATCH_NO_ANCHOR_END,
    PATHMATCH_NO_ANCHOR_START,
};
