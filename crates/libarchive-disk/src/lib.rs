//! Safe-API POSIX disk reader and TOCTOU-free dirfd-relative disk writer for
//! `libarchive-rs` (compatible with libarchive 3.8.12).
//!
//! All disk operations are implemented in 100% safe Rust (`#![forbid(unsafe_code)]`)
//! using audited safe-API POSIX crates (`rustix`, `filetime`, `xattr`, and `uzers`).

#![forbid(unsafe_code)]

pub mod lookup;
pub mod read_disk;
pub mod read_entry;
pub mod write_disk;

pub use lookup::{
    current_gid, current_uid, effective_gid, effective_uid, system_lookup_gid,
    system_lookup_gid_bytes, system_lookup_gname, system_lookup_uid, system_lookup_uid_bytes,
    system_lookup_uname, IdLookup, IdLookupFn, IdToNameCache, LookupKind, NameLookup, NameLookupFn,
    NameToIdCache, ReadLookupTable, WriteLookupTable, DEFAULT_CACHE_SIZE, MAX_CACHED_NAME_LEN,
    MAX_CACHE_SIZE,
};
