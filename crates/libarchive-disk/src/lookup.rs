//! Cached POSIX `uid`/`gid` <-> `uname`/`gname` lookup tables via `uzers`.
//!
//! Mirrors `archive_read_disk_set_standard_lookup.c` (ID -> name direct-mapped
//! cache with positive and negative caching) and
//! `archive_write_disk_set_standard_lookup.c` (name -> ID PJW-hashed
//! direct-mapped cache with fallback preservation), plus pluggable trivial and
//! custom lookup callbacks for `ArchiveReadDisk` and `ArchiveWriteDisk`.

use std::borrow::Cow;
use std::ffi::OsStr;
use std::fmt;
#[cfg(unix)]
use std::os::unix::ffi::OsStrExt;

/// Default number of slots in a direct-mapped lookup cache.
///
/// Matches `name_cache_size = 127` in `archive_read_disk_set_standard_lookup.c`
/// and `cache_size = 127` in `archive_write_disk_set_standard_lookup.c`.
pub const DEFAULT_CACHE_SIZE: usize = 127;

/// Upper bound on caller-configured cache slot count to guarantee bounded
/// memory allocation.
pub const MAX_CACHE_SIZE: usize = 16_384;

/// Maximum username/groupname byte length eligible for caching or OS lookup.
///
/// Prevents hostile archive metadata with oversized names from bloating cache
/// memory.
pub const MAX_CACHED_NAME_LEN: usize = 4_096;

/// Distinguishes user vs. group database lookups.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LookupKind {
    /// User database (`getpwuid_r` / `getpwnam_r`).
    User,
    /// Group database (`getgrgid_r` / `getgrnam_r`).
    Group,
}

/// 32-bit Peter Weinberger (PJW) hash matching `hash()` in
/// `archive_write_disk_set_standard_lookup.c`.
#[inline]
pub(crate) fn pjw_hash(bytes: &[u8]) -> u32 {
    let mut h: u32 = 0;
    for &b in bytes {
        h = (h << 4).wrapping_add(u32::from(b));
        let g = h & 0xF000_0000;
        if g != 0 {
            h ^= g >> 24;
            h &= 0x0FFF_FFFF;
        }
    }
    h
}

/// Return the real user ID of the current process.
#[inline]
pub fn current_uid() -> i64 {
    i64::from(uzers::get_current_uid())
}

/// Return the real group ID of the current process.
#[inline]
pub fn current_gid() -> i64 {
    i64::from(uzers::get_current_gid())
}

/// Return the effective user ID of the current process.
#[inline]
pub fn effective_uid() -> i64 {
    i64::from(uzers::get_effective_uid())
}

/// Return the effective group ID of the current process.
#[inline]
pub fn effective_gid() -> i64 {
    i64::from(uzers::get_effective_gid())
}

/// Perform an uncached POSIX lookup from numeric UID to username via `uzers`.
///
/// Returns `None` if `uid` is outside the platform `uid_t` range or no matching
/// user exists in the system database.
pub fn system_lookup_uname(uid: i64) -> Option<String> {
    let uid = uzers::uid_t::try_from(uid).ok()?;
    let user = uzers::get_user_by_uid(uid)?;
    Some(user.name().to_string_lossy().into_owned())
}

/// Perform an uncached POSIX lookup from numeric GID to group name via `uzers`.
///
/// Returns `None` if `gid` is outside the platform `gid_t` range or no matching
/// group exists in the system database.
pub fn system_lookup_gname(gid: i64) -> Option<String> {
    let gid = uzers::gid_t::try_from(gid).ok()?;
    let group = uzers::get_group_by_gid(gid)?;
    Some(group.name().to_string_lossy().into_owned())
}

/// Perform an uncached POSIX lookup from username to numeric UID via `uzers`.
///
/// Returns `None` for empty names, names containing interior NUL bytes,
/// oversized names, or unknown users.
pub fn system_lookup_uid(uname: &str) -> Option<i64> {
    if uname.is_empty() || uname.len() > MAX_CACHED_NAME_LEN || uname.as_bytes().contains(&0) {
        return None;
    }
    let user = uzers::get_user_by_name(uname)?;
    Some(i64::from(user.uid()))
}

/// Perform an uncached POSIX lookup from group name to numeric GID via `uzers`.
///
/// Returns `None` for empty names, names containing interior NUL bytes,
/// oversized names, or unknown groups.
pub fn system_lookup_gid(gname: &str) -> Option<i64> {
    if gname.is_empty() || gname.len() > MAX_CACHED_NAME_LEN || gname.as_bytes().contains(&0) {
        return None;
    }
    let group = uzers::get_group_by_name(gname)?;
    Some(i64::from(group.gid()))
}

/// Perform an uncached POSIX lookup from raw username bytes to numeric UID.
#[cfg(unix)]
pub fn system_lookup_uid_bytes(uname: &[u8]) -> Option<i64> {
    if uname.is_empty() || uname.len() > MAX_CACHED_NAME_LEN || uname.contains(&0) {
        return None;
    }
    let user = uzers::get_user_by_name(OsStr::from_bytes(uname))?;
    Some(i64::from(user.uid()))
}

/// Perform an uncached POSIX lookup from raw group name bytes to numeric GID.
#[cfg(unix)]
pub fn system_lookup_gid_bytes(gname: &[u8]) -> Option<i64> {
    if gname.is_empty() || gname.len() > MAX_CACHED_NAME_LEN || gname.contains(&0) {
        return None;
    }
    let group = uzers::get_group_by_name(OsStr::from_bytes(gname))?;
    Some(i64::from(group.gid()))
}

// ---------------------------------------------------------------------------
// Direct-mapped ID -> Name cache (archive_read_disk_set_standard_lookup.c)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct IdSlot {
    id: i64,
    /// `None` caches a negative lookup (`NO_NAME` in C libarchive).
    name: Option<String>,
}

/// Bounded direct-mapped cache for numeric ID -> name lookups.
///
/// Mirrors `struct name_cache` in `archive_read_disk_set_standard_lookup.c`,
/// caching both positive and negative responses in O(1) fixed space.
#[derive(Debug, Clone)]
pub struct IdToNameCache {
    slots: Vec<Option<IdSlot>>,
    probes: u64,
    hits: u64,
}

impl Default for IdToNameCache {
    fn default() -> Self {
        Self::new()
    }
}

impl IdToNameCache {
    /// Create a cache with [`DEFAULT_CACHE_SIZE`] (127) slots.
    pub fn new() -> Self {
        Self::with_capacity(DEFAULT_CACHE_SIZE)
    }

    /// Create a cache with `size` slots, clamped to `1..=MAX_CACHE_SIZE`.
    pub fn with_capacity(size: usize) -> Self {
        let clamped = size.clamp(1, MAX_CACHE_SIZE);
        Self {
            slots: vec![None; clamped],
            probes: 0,
            hits: 0,
        }
    }

    /// Number of direct-mapped slots in this cache.
    #[inline]
    pub fn capacity(&self) -> usize {
        self.slots.len()
    }

    /// Total number of lookup probes executed against this cache.
    #[inline]
    pub const fn probes(&self) -> u64 {
        self.probes
    }

    /// Total number of cache hits (both positive and negative).
    #[inline]
    pub const fn hits(&self) -> u64 {
        self.hits
    }

    /// Clear all cached entries and reset statistics.
    pub fn clear(&mut self) {
        self.slots.fill(None);
        self.probes = 0;
        self.hits = 0;
    }

    /// Look up `id`, invoking `resolver(id)` on a cache miss and storing either
    /// a positive or negative result in the slot.
    pub fn lookup_with<F>(&mut self, id: i64, resolver: F) -> Option<&str>
    where
        F: FnOnce(i64) -> Option<String>,
    {
        self.probes = self.probes.saturating_add(1);
        let slot_idx = (id as u64 % self.slots.len() as u64) as usize;

        let is_hit = self.slots[slot_idx]
            .as_ref()
            .is_some_and(|entry| entry.id == id);
        if is_hit {
            self.hits = self.hits.saturating_add(1);
            return self.slots[slot_idx]
                .as_ref()
                .and_then(|entry| entry.name.as_deref());
        }

        let resolved = resolver(id);
        self.slots[slot_idx] = Some(IdSlot { id, name: resolved });
        self.slots[slot_idx]
            .as_ref()
            .and_then(|entry| entry.name.as_deref())
    }

    /// Cached POSIX UID -> username lookup via `uzers`.
    pub fn lookup_uname(&mut self, uid: i64) -> Option<&str> {
        self.lookup_with(uid, system_lookup_uname)
    }

    /// Cached POSIX GID -> group name lookup via `uzers`.
    pub fn lookup_gname(&mut self, gid: i64) -> Option<&str> {
        self.lookup_with(gid, system_lookup_gname)
    }
}

// ---------------------------------------------------------------------------
// Direct-mapped Name -> ID cache (archive_write_disk_set_standard_lookup.c)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct NameSlot {
    name: String,
    hash: u32,
    /// `None` caches a negative lookup so repeated lookups of unknown names
    /// return the caller's fallback ID without repeating OS queries.
    id: Option<i64>,
}

/// Bounded PJW-hashed direct-mapped cache for name -> numeric ID lookups.
///
/// Mirrors `struct bucket` and `hash()` in
/// `archive_write_disk_set_standard_lookup.c`, while storing `Option<i64>` so
/// cached negative lookups preserve each caller's fallback numeric ID.
#[derive(Debug, Clone)]
pub struct NameToIdCache {
    slots: Vec<Option<NameSlot>>,
    probes: u64,
    hits: u64,
}

impl Default for NameToIdCache {
    fn default() -> Self {
        Self::new()
    }
}

impl NameToIdCache {
    /// Create a cache with [`DEFAULT_CACHE_SIZE`] (127) buckets.
    pub fn new() -> Self {
        Self::with_capacity(DEFAULT_CACHE_SIZE)
    }

    /// Create a cache with `size` buckets, clamped to `1..=MAX_CACHE_SIZE`.
    pub fn with_capacity(size: usize) -> Self {
        let clamped = size.clamp(1, MAX_CACHE_SIZE);
        Self {
            slots: vec![None; clamped],
            probes: 0,
            hits: 0,
        }
    }

    /// Number of direct-mapped buckets in this cache.
    #[inline]
    pub fn capacity(&self) -> usize {
        self.slots.len()
    }

    /// Total number of cache probes executed (empty/invalid names bypass the
    /// cache and do not increment `probes`).
    #[inline]
    pub const fn probes(&self) -> u64 {
        self.probes
    }

    /// Total number of cache hits (both positive and negative).
    #[inline]
    pub const fn hits(&self) -> u64 {
        self.hits
    }

    /// Clear all cached buckets and reset statistics.
    pub fn clear(&mut self) {
        self.slots.fill(None);
        self.probes = 0;
        self.hits = 0;
    }

    /// Look up `name` using `resolver`, returning `Some(id)` if resolved or
    /// `None` if not found / invalid.
    pub fn lookup_opt_with<F>(&mut self, name: &str, resolver: F) -> Option<i64>
    where
        F: FnOnce(&str) -> Option<i64>,
    {
        if name.is_empty() || name.len() > MAX_CACHED_NAME_LEN || name.as_bytes().contains(&0) {
            return None;
        }

        self.probes = self.probes.saturating_add(1);
        let h = pjw_hash(name.as_bytes());
        let slot_idx = (h as usize) % self.slots.len();

        if let Some(entry) = self.slots[slot_idx].as_ref() {
            if entry.hash == h && entry.name == name {
                self.hits = self.hits.saturating_add(1);
                return entry.id;
            }
        }

        let resolved = resolver(name);
        self.slots[slot_idx] = Some(NameSlot {
            name: name.to_owned(),
            hash: h,
            id: resolved,
        });
        resolved
    }

    /// Look up `name` using `resolver`, falling back to `default_id` if `name`
    /// is empty, invalid, or not found.
    #[inline]
    pub fn lookup_with<F>(&mut self, name: &str, default_id: i64, resolver: F) -> i64
    where
        F: FnOnce(&str) -> Option<i64>,
    {
        self.lookup_opt_with(name, resolver).unwrap_or(default_id)
    }

    /// Cached POSIX username -> UID lookup via `uzers`, returning `None` if not
    /// found.
    pub fn lookup_uid_opt(&mut self, uname: &str) -> Option<i64> {
        self.lookup_opt_with(uname, system_lookup_uid)
    }

    /// Cached POSIX group name -> GID lookup via `uzers`, returning `None` if
    /// not found.
    pub fn lookup_gid_opt(&mut self, gname: &str) -> Option<i64> {
        self.lookup_opt_with(gname, system_lookup_gid)
    }

    /// Cached POSIX username -> UID lookup via `uzers`, falling back to
    /// `default_uid` when `uname` is empty or unknown.
    pub fn lookup_uid(&mut self, uname: &str, default_uid: i64) -> i64 {
        self.lookup_uid_opt(uname).unwrap_or(default_uid)
    }

    /// Cached POSIX group name -> GID lookup via `uzers`, falling back to
    /// `default_gid` when `gname` is empty or unknown.
    pub fn lookup_gid(&mut self, gname: &str, default_gid: i64) -> i64 {
        self.lookup_gid_opt(gname).unwrap_or(default_gid)
    }
}

// ---------------------------------------------------------------------------
// Pluggable read-side lookup (ArchiveReadDisk)
// ---------------------------------------------------------------------------

/// Callback type for custom UID/GID -> username/group name lookups.
pub type NameLookupFn = Box<dyn FnMut(i64) -> Option<String> + Send>;

/// Strategy for resolving numeric UID/GID to username/group name during disk
/// reads (`archive_read_disk_uname` / `archive_read_disk_gname`).
#[derive(Default)]
pub enum NameLookup {
    /// Trivial default: always returns `None` (`trivial_lookup_uname` /
    /// `trivial_lookup_gname`).
    #[default]
    Trivial,
    /// Standard cached POSIX lookup via `uzers`
    /// (`archive_read_disk_set_standard_lookup`).
    Standard {
        /// Whether this cache queries the user or group database.
        kind: LookupKind,
        /// Bounded direct-mapped cache.
        cache: IdToNameCache,
    },
    /// Caller-supplied custom callback
    /// (`archive_read_disk_set_uname_lookup` / `set_gname_lookup`).
    Custom(NameLookupFn),
}

impl fmt::Debug for NameLookup {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Trivial => f.write_str("NameLookup::Trivial"),
            Self::Standard { kind, cache } => f
                .debug_struct("NameLookup::Standard")
                .field("kind", kind)
                .field("capacity", &cache.capacity())
                .field("probes", &cache.probes())
                .field("hits", &cache.hits())
                .finish(),
            Self::Custom(_) => f.write_str("NameLookup::Custom(<fn>)"),
        }
    }
}

impl NameLookup {
    /// Create a standard cached lookup for `kind` with default capacity (127).
    pub fn standard(kind: LookupKind) -> Self {
        Self::Standard {
            kind,
            cache: IdToNameCache::new(),
        }
    }

    /// Create a custom callback-backed lookup.
    pub fn custom<F>(func: F) -> Self
    where
        F: FnMut(i64) -> Option<String> + Send + 'static,
    {
        Self::Custom(Box::new(func))
    }

    /// Returns `true` if this lookup is [`NameLookup::Trivial`].
    #[inline]
    pub const fn is_trivial(&self) -> bool {
        matches!(self, Self::Trivial)
    }

    /// Returns `true` if this lookup is [`NameLookup::Standard`].
    #[inline]
    pub const fn is_standard(&self) -> bool {
        matches!(self, Self::Standard { .. })
    }

    /// Returns `true` if this lookup is [`NameLookup::Custom`].
    #[inline]
    pub const fn is_custom(&self) -> bool {
        matches!(self, Self::Custom(_))
    }

    /// Resolve a numeric ID to a name according to the configured strategy.
    pub fn lookup(&mut self, id: i64) -> Option<Cow<'_, str>> {
        match self {
            Self::Trivial => None,
            Self::Standard { kind, cache } => match kind {
                LookupKind::User => cache.lookup_uname(id).map(Cow::Borrowed),
                LookupKind::Group => cache.lookup_gname(id).map(Cow::Borrowed),
            },
            Self::Custom(func) => func(id).map(Cow::Owned),
        }
    }

    /// Clear cached entries if this is a [`NameLookup::Standard`] lookup.
    pub fn clear_cache(&mut self) {
        if let Self::Standard { cache, .. } = self {
            cache.clear();
        }
    }

    /// Return cache `(probes, hits)` if this is [`NameLookup::Standard`].
    pub const fn cache_stats(&self) -> Option<(u64, u64)> {
        match self {
            Self::Standard { cache, .. } => Some((cache.probes(), cache.hits())),
            Self::Trivial | Self::Custom(_) => None,
        }
    }
}

/// Combined `uname` + `gname` lookup table owned by `ArchiveReadDisk`.
#[derive(Debug, Default)]
pub struct ReadLookupTable {
    uname: NameLookup,
    gname: NameLookup,
}

impl ReadLookupTable {
    /// Create a new table initialized to trivial (no-op) lookups, matching
    /// `archive_read_disk_new()`.
    pub fn new() -> Self {
        Self::default()
    }

    /// Create a new table with standard cached POSIX lookups pre-installed.
    pub fn standard() -> Self {
        Self {
            uname: NameLookup::standard(LookupKind::User),
            gname: NameLookup::standard(LookupKind::Group),
        }
    }

    /// Install standard cached POSIX `uname` and `gname` lookups
    /// (`archive_read_disk_set_standard_lookup`).
    pub fn set_standard_lookup(&mut self) {
        self.uname = NameLookup::standard(LookupKind::User);
        self.gname = NameLookup::standard(LookupKind::Group);
    }

    /// Install a custom `uname` lookup callback
    /// (`archive_read_disk_set_uname_lookup`).
    pub fn set_uname_lookup<F>(&mut self, func: F)
    where
        F: FnMut(i64) -> Option<String> + Send + 'static,
    {
        self.uname = NameLookup::custom(func);
    }

    /// Reset `uname` lookup to the trivial default (returns `None`).
    pub fn clear_uname_lookup(&mut self) {
        self.uname = NameLookup::Trivial;
    }

    /// Install a custom `gname` lookup callback
    /// (`archive_read_disk_set_gname_lookup`).
    pub fn set_gname_lookup<F>(&mut self, func: F)
    where
        F: FnMut(i64) -> Option<String> + Send + 'static,
    {
        self.gname = NameLookup::custom(func);
    }

    /// Reset `gname` lookup to the trivial default (returns `None`).
    pub fn clear_gname_lookup(&mut self) {
        self.gname = NameLookup::Trivial;
    }

    /// Look up username for `uid` (`archive_read_disk_uname`).
    pub fn uname(&mut self, uid: i64) -> Option<Cow<'_, str>> {
        self.uname.lookup(uid)
    }

    /// Look up group name for `gid` (`archive_read_disk_gname`).
    pub fn gname(&mut self, gid: i64) -> Option<Cow<'_, str>> {
        self.gname.lookup(gid)
    }

    /// Borrow the `uname` lookup configuration.
    #[inline]
    pub const fn uname_lookup(&self) -> &NameLookup {
        &self.uname
    }

    /// Borrow the `gname` lookup configuration.
    #[inline]
    pub const fn gname_lookup(&self) -> &NameLookup {
        &self.gname
    }

    /// Clear any cached entries in both standard caches.
    pub fn clear_caches(&mut self) {
        self.uname.clear_cache();
        self.gname.clear_cache();
    }
}

// ---------------------------------------------------------------------------
// Pluggable write-side lookup (ArchiveWriteDisk)
// ---------------------------------------------------------------------------

/// Callback type for custom username/group name -> UID/GID lookups.
pub type IdLookupFn = Box<dyn FnMut(Option<&str>, i64) -> i64 + Send>;

/// Strategy for resolving username/group name to numeric UID/GID during disk
/// extraction (`archive_write_disk_uid` / `archive_write_disk_gid`).
#[derive(Default)]
pub enum IdLookup {
    /// Trivial default: returns the fallback numeric ID unchanged.
    #[default]
    Trivial,
    /// Standard cached POSIX lookup via `uzers`
    /// (`archive_write_disk_set_standard_lookup`).
    Standard {
        /// Whether this cache queries the user or group database.
        kind: LookupKind,
        /// Bounded PJW-hashed direct-mapped cache.
        cache: NameToIdCache,
    },
    /// Caller-supplied custom callback
    /// (`archive_write_disk_set_user_lookup` / `set_group_lookup`).
    ///
    /// Receives `(name, fallback_id)` matching C's `archive_write_disk_uid` /
    /// `archive_write_disk_gid` semantics.
    Custom(IdLookupFn),
}

impl fmt::Debug for IdLookup {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Trivial => f.write_str("IdLookup::Trivial"),
            Self::Standard { kind, cache } => f
                .debug_struct("IdLookup::Standard")
                .field("kind", kind)
                .field("capacity", &cache.capacity())
                .field("probes", &cache.probes())
                .field("hits", &cache.hits())
                .finish(),
            Self::Custom(_) => f.write_str("IdLookup::Custom(<fn>)"),
        }
    }
}

impl IdLookup {
    /// Create a standard cached lookup for `kind` with default capacity (127).
    pub fn standard(kind: LookupKind) -> Self {
        Self::Standard {
            kind,
            cache: NameToIdCache::new(),
        }
    }

    /// Create a custom callback-backed lookup.
    pub fn custom<F>(func: F) -> Self
    where
        F: FnMut(Option<&str>, i64) -> i64 + Send + 'static,
    {
        Self::Custom(Box::new(func))
    }

    /// Returns `true` if this lookup is [`IdLookup::Trivial`].
    #[inline]
    pub const fn is_trivial(&self) -> bool {
        matches!(self, Self::Trivial)
    }

    /// Returns `true` if this lookup is [`IdLookup::Standard`].
    #[inline]
    pub const fn is_standard(&self) -> bool {
        matches!(self, Self::Standard { .. })
    }

    /// Returns `true` if this lookup is [`IdLookup::Custom`].
    #[inline]
    pub const fn is_custom(&self) -> bool {
        matches!(self, Self::Custom(_))
    }

    /// Resolve an optional name to a numeric ID, falling back to `default_id`.
    pub fn lookup(&mut self, name: Option<&str>, default_id: i64) -> i64 {
        match self {
            Self::Trivial => default_id,
            Self::Standard { kind, cache } => {
                let Some(name) = name else {
                    return default_id;
                };
                match kind {
                    LookupKind::User => cache.lookup_uid(name, default_id),
                    LookupKind::Group => cache.lookup_gid(name, default_id),
                }
            }
            Self::Custom(func) => func(name, default_id),
        }
    }

    /// Clear cached entries if this is an [`IdLookup::Standard`] lookup.
    pub fn clear_cache(&mut self) {
        if let Self::Standard { cache, .. } = self {
            cache.clear();
        }
    }

    /// Return cache `(probes, hits)` if this is [`IdLookup::Standard`].
    pub const fn cache_stats(&self) -> Option<(u64, u64)> {
        match self {
            Self::Standard { cache, .. } => Some((cache.probes(), cache.hits())),
            Self::Trivial | Self::Custom(_) => None,
        }
    }
}

/// Combined `user` + `group` ID lookup table owned by `ArchiveWriteDisk`.
#[derive(Debug, Default)]
pub struct WriteLookupTable {
    user: IdLookup,
    group: IdLookup,
}

impl WriteLookupTable {
    /// Create a new table initialized to trivial (pass-through) lookups,
    /// matching `archive_write_disk_new()`.
    pub fn new() -> Self {
        Self::default()
    }

    /// Create a new table with standard cached POSIX lookups pre-installed.
    pub fn standard() -> Self {
        Self {
            user: IdLookup::standard(LookupKind::User),
            group: IdLookup::standard(LookupKind::Group),
        }
    }

    /// Install standard cached POSIX `uid` and `gid` lookups
    /// (`archive_write_disk_set_standard_lookup`).
    pub fn set_standard_lookup(&mut self) {
        self.user = IdLookup::standard(LookupKind::User);
        self.group = IdLookup::standard(LookupKind::Group);
    }

    /// Install a custom user-lookup callback
    /// (`archive_write_disk_set_user_lookup`).
    pub fn set_user_lookup<F>(&mut self, func: F)
    where
        F: FnMut(Option<&str>, i64) -> i64 + Send + 'static,
    {
        self.user = IdLookup::custom(func);
    }

    /// Reset user lookup to the trivial default (returns `default_uid`).
    pub fn clear_user_lookup(&mut self) {
        self.user = IdLookup::Trivial;
    }

    /// Install a custom group-lookup callback
    /// (`archive_write_disk_set_group_lookup`).
    pub fn set_group_lookup<F>(&mut self, func: F)
    where
        F: FnMut(Option<&str>, i64) -> i64 + Send + 'static,
    {
        self.group = IdLookup::custom(func);
    }

    /// Reset group lookup to the trivial default (returns `default_gid`).
    pub fn clear_group_lookup(&mut self) {
        self.group = IdLookup::Trivial;
    }

    /// Resolve `uname` to a numeric UID, falling back to `default_uid`
    /// (`archive_write_disk_uid`).
    pub fn uid(&mut self, uname: Option<&str>, default_uid: i64) -> i64 {
        self.user.lookup(uname, default_uid)
    }

    /// Resolve `gname` to a numeric GID, falling back to `default_gid`
    /// (`archive_write_disk_gid`).
    pub fn gid(&mut self, gname: Option<&str>, default_gid: i64) -> i64 {
        self.group.lookup(gname, default_gid)
    }

    /// Borrow the user lookup configuration.
    #[inline]
    pub const fn user_lookup(&self) -> &IdLookup {
        &self.user
    }

    /// Borrow the group lookup configuration.
    #[inline]
    pub const fn group_lookup(&self) -> &IdLookup {
        &self.group
    }

    /// Clear any cached entries in both standard caches.
    pub fn clear_caches(&mut self) {
        self.user.clear_cache();
        self.group.clear_cache();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pjw_hash_is_deterministic_and_within_28_bits() {
        assert_eq!(pjw_hash(b""), 0);
        let h_root = pjw_hash(b"root");
        let h_wheel = pjw_hash(b"wheel");
        assert_ne!(h_root, 0);
        assert_ne!(h_root, h_wheel);
        // PJW hash masks high 4 bits after folding whenever g != 0.
        for sample in [
            b"a".as_slice(),
            b"root",
            b"nobody",
            b"very_long_username_that_triggers_pjw_folding_many_times_0123456789",
            &[0xFF; 64],
        ] {
            assert_eq!(pjw_hash(sample) & 0xF000_0000, 0);
        }
    }

    #[test]
    fn id_to_name_cache_positive_negative_and_eviction() {
        let mut cache = IdToNameCache::with_capacity(4);
        assert_eq!(cache.capacity(), 4);
        let mut calls = 0usize;

        // First lookup: miss -> positive result cached.
        let r1 = cache
            .lookup_with(10, |id| {
                calls += 1;
                Some(format!("user{id}"))
            })
            .map(str::to_owned);
        assert_eq!(r1.as_deref(), Some("user10"));
        assert_eq!(calls, 1);
        assert_eq!(cache.probes(), 1);
        assert_eq!(cache.hits(), 0);

        // Second lookup for same ID: cache hit, resolver not invoked.
        let r2 = cache
            .lookup_with(10, |_| {
                calls += 1;
                panic!("should hit cache");
            })
            .map(str::to_owned);
        assert_eq!(r2.as_deref(), Some("user10"));
        assert_eq!(calls, 1);
        assert_eq!(cache.probes(), 2);
        assert_eq!(cache.hits(), 1);

        // Negative lookup: miss -> negative result cached.
        let r3 = cache.lookup_with(11, |_| {
            calls += 1;
            None
        });
        assert_eq!(r3, None);
        assert_eq!(calls, 2);

        // Repeat negative lookup: cache hit, resolver not invoked.
        let r4 = cache.lookup_with(11, |_| {
            calls += 1;
            panic!("should hit negative cache");
        });
        assert_eq!(r4, None);
        assert_eq!(calls, 2);
        assert_eq!(cache.probes(), 4);
        assert_eq!(cache.hits(), 2);

        // Slot collision (10 % 4 == 14 % 4 == 2): evicts 10.
        let r5 = cache
            .lookup_with(14, |id| {
                calls += 1;
                Some(format!("user{id}"))
            })
            .map(str::to_owned);
        assert_eq!(r5.as_deref(), Some("user14"));
        assert_eq!(calls, 3);
        assert_eq!(cache.probes(), 5);
        assert_eq!(cache.hits(), 2);

        // Re-querying evicted ID 10 triggers a miss.
        let r6 = cache
            .lookup_with(10, |id| {
                calls += 1;
                Some(format!("user{id}"))
            })
            .map(str::to_owned);
        assert_eq!(r6.as_deref(), Some("user10"));
        assert_eq!(calls, 4);

        // Extreme negative / i64::MIN IDs never panic on modulo.
        assert_eq!(cache.lookup_with(i64::MIN, |_| None), None);
        assert_eq!(cache.lookup_with(-1, |_| None), None);

        cache.clear();
        assert_eq!(cache.probes(), 0);
        assert_eq!(cache.hits(), 0);
    }

    #[test]
    fn name_to_id_cache_positive_negative_and_fallback() {
        let mut cache = NameToIdCache::with_capacity(8);
        assert_eq!(cache.capacity(), 8);
        let mut calls = 0usize;

        // Empty name bypasses cache and returns fallback directly.
        assert_eq!(
            cache.lookup_with("", 999, |_| {
                calls += 1;
                Some(1)
            }),
            999
        );
        assert_eq!(calls, 0);
        assert_eq!(cache.probes(), 0);

        // Interior NUL bypasses cache and returns fallback directly.
        assert_eq!(
            cache.lookup_with("bad\0name", 777, |_| {
                calls += 1;
                Some(1)
            }),
            777
        );
        assert_eq!(calls, 0);
        assert_eq!(cache.probes(), 0);

        // Oversized name bypasses cache without allocation.
        let oversized = "x".repeat(MAX_CACHED_NAME_LEN + 1);
        assert_eq!(
            cache.lookup_with(&oversized, 555, |_| {
                calls += 1;
                Some(1)
            }),
            555
        );
        assert_eq!(calls, 0);
        assert_eq!(cache.probes(), 0);

        // Positive lookup and hit.
        assert_eq!(
            cache.lookup_with("alice", 42, |_| {
                calls += 1;
                Some(1001)
            }),
            1001
        );
        assert_eq!(calls, 1);
        assert_eq!(
            cache.lookup_with("alice", 99, |_| {
                calls += 1;
                panic!("should hit cache");
            }),
            1001
        );
        assert_eq!(calls, 1);
        assert_eq!(cache.probes(), 2);
        assert_eq!(cache.hits(), 1);

        // Negative lookup caches miss AND preserves distinct caller fallbacks.
        assert_eq!(
            cache.lookup_with("no_such_user", 1000, |_| {
                calls += 1;
                None
            }),
            1000
        );
        assert_eq!(calls, 2);
        assert_eq!(
            cache.lookup_with("no_such_user", 2000, |_| {
                calls += 1;
                panic!("should hit negative cache");
            }),
            2000
        );
        assert_eq!(calls, 2);
        assert_eq!(cache.probes(), 4);
        assert_eq!(cache.hits(), 2);

        cache.clear();
        assert_eq!(cache.probes(), 0);
        assert_eq!(cache.hits(), 0);
    }

    #[test]
    fn capacity_clamping_guards_against_zero_and_huge_sizes() {
        assert_eq!(IdToNameCache::with_capacity(0).capacity(), 1);
        assert_eq!(
            IdToNameCache::with_capacity(usize::MAX).capacity(),
            MAX_CACHE_SIZE
        );
        assert_eq!(NameToIdCache::with_capacity(0).capacity(), 1);
        assert_eq!(
            NameToIdCache::with_capacity(usize::MAX).capacity(),
            MAX_CACHE_SIZE
        );
    }

    #[test]
    fn system_posix_roundtrip_via_uzers_and_caching() {
        let uid = current_uid();
        let gid = current_gid();
        assert!(uid >= 0);
        assert!(gid >= 0);
        assert!(effective_uid() >= 0);
        assert!(effective_gid() >= 0);

        // Out-of-range IDs safely return None rather than truncating to root (0).
        assert_eq!(system_lookup_uname(-1), None);
        assert_eq!(system_lookup_uname(1_i64 << 32), None);
        assert_eq!(system_lookup_gname(-1), None);
        assert_eq!(system_lookup_gname(1_i64 << 32), None);

        // ReadLookupTable starts trivial, then switches to standard cached lookup.
        let mut read_tbl = ReadLookupTable::new();
        assert!(read_tbl.uname_lookup().is_trivial());
        assert!(read_tbl.gname_lookup().is_trivial());
        assert_eq!(read_tbl.uname(uid), None);
        assert_eq!(read_tbl.gname(gid), None);

        read_tbl.set_standard_lookup();
        assert!(read_tbl.uname_lookup().is_standard());
        assert!(read_tbl.gname_lookup().is_standard());

        let uname_first = read_tbl.uname(uid).map(Cow::into_owned);
        let uname_second = read_tbl.uname(uid).map(Cow::into_owned);
        assert_eq!(uname_first, uname_second);
        assert_eq!(read_tbl.uname_lookup().cache_stats(), Some((2, 1)));

        let gname_first = read_tbl.gname(gid).map(Cow::into_owned);
        let gname_second = read_tbl.gname(gid).map(Cow::into_owned);
        assert_eq!(gname_first, gname_second);
        assert_eq!(read_tbl.gname_lookup().cache_stats(), Some((2, 1)));

        // WriteLookupTable round-trip for current user/group (and root if present).
        let mut write_tbl = WriteLookupTable::standard();
        if let Some(ref uname) = uname_first {
            let resolved_uid = write_tbl.uid(Some(uname), -1);
            assert_eq!(resolved_uid, uid);
            // Second lookup hits cache.
            assert_eq!(write_tbl.uid(Some(uname), -1), uid);
            assert_eq!(write_tbl.user_lookup().cache_stats(), Some((2, 1)));
            assert_eq!(system_lookup_uid_bytes(uname.as_bytes()), Some(uid));
        }

        if let Some(ref gname) = gname_first {
            let resolved_gid = write_tbl.gid(Some(gname), -1);
            assert_eq!(resolved_gid, gid);
            assert_eq!(write_tbl.gid(Some(gname), -1), gid);
            assert_eq!(write_tbl.group_lookup().cache_stats(), Some((2, 1)));
            assert_eq!(system_lookup_gid_bytes(gname.as_bytes()), Some(gid));
        }

        // Nonexistent name falls back cleanly and caches the negative hit.
        let bogus = "__libarchive_rs_definitely_nonexistent_user_987654321__";
        assert_eq!(write_tbl.uid(Some(bogus), 4242), 4242);
        assert_eq!(write_tbl.uid(Some(bogus), 4343), 4343);
        assert_eq!(write_tbl.gid(Some(bogus), 5252), 5252);
        assert_eq!(write_tbl.gid(Some(bogus), 5353), 5353);
        assert_eq!(write_tbl.uid(None, 777), 777);
        assert_eq!(write_tbl.gid(None, 888), 888);
    }

    #[test]
    fn custom_read_and_write_lookup_callbacks() {
        let mut read_tbl = ReadLookupTable::new();
        read_tbl.set_uname_lookup(|uid| Some(format!("custom_u_{uid}")));
        read_tbl.set_gname_lookup(|gid| Some(format!("custom_g_{gid}")));
        assert!(read_tbl.uname_lookup().is_custom());
        assert!(read_tbl.gname_lookup().is_custom());
        assert_eq!(read_tbl.uname(42).as_deref(), Some("custom_u_42"));
        assert_eq!(read_tbl.gname(7).as_deref(), Some("custom_g_7"));
        read_tbl.clear_uname_lookup();
        read_tbl.clear_gname_lookup();
        assert_eq!(read_tbl.uname(42), None);
        assert_eq!(read_tbl.gname(7), None);

        let mut write_tbl = WriteLookupTable::new();
        assert!(write_tbl.user_lookup().is_trivial());
        assert_eq!(write_tbl.uid(Some("root"), 1234), 1234);

        write_tbl.set_user_lookup(|name, fallback| match name {
            Some("override") => 9001,
            None => fallback + 1,
            _ => fallback,
        });
        write_tbl.set_group_lookup(|name, fallback| match name {
            Some("staff_custom") => 9002,
            _ => fallback,
        });
        assert!(write_tbl.user_lookup().is_custom());
        assert!(write_tbl.group_lookup().is_custom());
        assert_eq!(write_tbl.uid(Some("override"), 10), 9001);
        assert_eq!(write_tbl.uid(None, 10), 11);
        assert_eq!(write_tbl.uid(Some("other"), 10), 10);
        assert_eq!(write_tbl.gid(Some("staff_custom"), 20), 9002);
        assert_eq!(write_tbl.gid(Some("other"), 20), 20);

        write_tbl.clear_user_lookup();
        write_tbl.clear_group_lookup();
        assert_eq!(write_tbl.uid(Some("override"), 10), 10);
        assert_eq!(write_tbl.gid(Some("staff_custom"), 20), 20);
    }
}
