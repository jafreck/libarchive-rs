//! Hardlink resolution cache matching `archive_entry_link_resolver.c`.
//!
//! Filters a stream of [`ArchiveEntry`] values to detect and mark hardlinks
//! according to the target archive format's strategy:
//!
//! - [`LinkStrategy::Tar`] (`tar`, `pax`, `iso9660`, `shar`, `xar`): emit the
//!   first link with its payload and mark subsequent links as zero-size
//!   hardlinks referencing the first pathname.
//! - [`LinkStrategy::Mtree`] (`mtree`): mark subsequent links as hardlinks
//!   referencing the first pathname while preserving each entry's file size.
//! - [`LinkStrategy::OldCpio`] (`odc`, `bin`, `pwb`, `zip`, `7zip`, `ar`):
//!   emit every link unmodified with its full payload.
//! - [`LinkStrategy::NewCpio`] (`newc`, `crc`): defer payload emission until
//!   the final link is seen (emitting earlier links as zero-size hardlinks),
//!   and flush any remaining pending entries at EOF via `linkify(None)`.

use crate::core::codes::{
    FormatCode, ARCHIVE_FORMAT_7ZIP, ARCHIVE_FORMAT_AR, ARCHIVE_FORMAT_BASE_MASK,
    ARCHIVE_FORMAT_CPIO, ARCHIVE_FORMAT_CPIO_SVR4_CRC, ARCHIVE_FORMAT_CPIO_SVR4_NOCRC,
    ARCHIVE_FORMAT_ISO9660, ARCHIVE_FORMAT_MTREE, ARCHIVE_FORMAT_SHAR, ARCHIVE_FORMAT_TAR,
    ARCHIVE_FORMAT_XAR, ARCHIVE_FORMAT_ZIP,
};

use crate::entry::entry::{ArchiveEntry, AE_IFBLK, AE_IFCHR, AE_IFDIR};

/// Initial bucket count for the link resolver hash table (positive power of two,
/// matching `links_cache_initial_size` in `archive_entry_link_resolver.c`).
const LINKS_CACHE_INITIAL_SIZE: usize = 1024;

/// Mode bitflags for [`LinkResolver::next_entry`] matching `NEXT_ENTRY_*`.
const NEXT_ENTRY_DEFERRED: u8 = 1;
const NEXT_ENTRY_PARTIAL: u8 = 2;

/// Alias for [`LinkResolver`] matching libarchive's `archive_entry_linkresolver` naming.
pub type ArchiveEntryLinkResolver = LinkResolver;

/// Hardlink emission strategy corresponding to archive format families.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum LinkStrategy {
    /// Store payload with the first link; emit subsequent links as zero-size hardlinks.
    #[default]
    Tar,
    /// Mtree metadata-only link tracking (sets hardlink without clearing size).
    Mtree,
    /// Old cpio / odc strategy: emit every link unmodified with its full payload.
    OldCpio,
    /// New cpio (`newc`/`crc`) strategy: defer payload to the last link seen (or EOF flush).
    NewCpio,
}

/// Single hash-table record matching `struct links_entry`.
#[derive(Debug)]
struct LinksEntry {
    canonical: ArchiveEntry,
    entry: Option<ArchiveEntry>,
    hash: usize,
    /// Number of links not yet seen.
    links: u32,
}

/// Result of looking up an entry in [`LinkResolver::find_entry`].
enum FoundEntry<'a> {
    /// Entry still has unseen links (`links > 0`) and remains in the hash table.
    InTable(&'a mut LinksEntry),
    /// Final link seen (`links == 0`); entry was already removed from the hash table.
    Removed(Box<LinksEntry>),
}

impl FoundEntry<'_> {
    #[inline]
    fn as_mut(&mut self) -> &mut LinksEntry {
        match self {
            Self::InTable(le) => le,
            Self::Removed(le) => le,
        }
    }
}

/// Hardlink resolver cache matching `struct archive_entry_linkresolver`.
#[derive(Debug, Default)]
pub struct LinkResolver {
    strategy: LinkStrategy,
    /// Power-of-two bucket table; allocated lazily on first insert.
    /// Within each bucket, the back of the `Vec` corresponds to the head of
    /// libarchive's linked list (most recently inserted first).
    buckets: Vec<Vec<LinksEntry>>,
    number_entries: usize,
    deferred_scan_start: usize,
    partial_scan_start: usize,
}

impl LinkResolver {
    /// Create a new [`LinkResolver`] defaulting to [`LinkStrategy::Tar`]
    /// (`archive_entry_linkresolver_new`).
    #[inline]
    pub const fn new() -> Self {
        Self {
            strategy: LinkStrategy::Tar,
            buckets: Vec::new(),
            number_entries: 0,
            deferred_scan_start: 0,
            partial_scan_start: 0,
        }
    }

    /// Create a new [`LinkResolver`] configured for the given [`FormatCode`].
    #[inline]
    pub fn with_strategy(format: FormatCode) -> Self {
        let mut res = Self::new();
        res.set_strategy(format);
        res
    }

    /// Create a new [`LinkResolver`] configured directly with a [`LinkStrategy`].
    #[inline]
    pub const fn with_link_strategy(strategy: LinkStrategy) -> Self {
        Self {
            strategy,
            buckets: Vec::new(),
            number_entries: 0,
            deferred_scan_start: 0,
            partial_scan_start: 0,
        }
    }

    /// Return the currently configured [`LinkStrategy`].
    #[inline]
    pub const fn strategy(&self) -> LinkStrategy {
        self.strategy
    }

    /// Return the number of link groups currently cached in the resolver.
    #[inline]
    pub const fn len(&self) -> usize {
        self.number_entries
    }

    /// Return `true` if no link groups are currently cached.
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.number_entries == 0
    }

    /// Clear all cached link entries while preserving the configured strategy.
    pub fn clear(&mut self) {
        for bucket in &mut self.buckets {
            bucket.clear();
        }
        self.number_entries = 0;
        self.deferred_scan_start = 0;
        self.partial_scan_start = 0;
    }

    /// Set the [`LinkStrategy`] directly.
    #[inline]
    pub fn set_link_strategy(&mut self, strategy: LinkStrategy) {
        self.strategy = strategy;
        self.deferred_scan_start = 0;
        self.partial_scan_start = 0;
    }

    /// Configure the strategy from a libarchive [`FormatCode`].
    #[inline]
    pub fn set_strategy(&mut self, format: FormatCode) {
        self.set_strategy_code(format.code());
    }

    /// Configure the strategy from a raw `ARCHIVE_FORMAT_*` numeric code
    /// (`archive_entry_linkresolver_set_strategy`).
    pub fn set_strategy_code(&mut self, format_code: u32) {
        let fmt_base = format_code & ARCHIVE_FORMAT_BASE_MASK;
        let strategy = match fmt_base {
            ARCHIVE_FORMAT_7ZIP | ARCHIVE_FORMAT_AR | ARCHIVE_FORMAT_ZIP => LinkStrategy::OldCpio,
            ARCHIVE_FORMAT_CPIO => match format_code {
                ARCHIVE_FORMAT_CPIO_SVR4_NOCRC | ARCHIVE_FORMAT_CPIO_SVR4_CRC => {
                    LinkStrategy::NewCpio
                }
                _ => LinkStrategy::OldCpio,
            },
            ARCHIVE_FORMAT_MTREE => LinkStrategy::Mtree,
            ARCHIVE_FORMAT_ISO9660
            | ARCHIVE_FORMAT_SHAR
            | ARCHIVE_FORMAT_TAR
            | ARCHIVE_FORMAT_XAR => LinkStrategy::Tar,
            _ => LinkStrategy::OldCpio,
        };
        self.set_link_strategy(strategy);
    }

    /// Filter an entry through the link resolver (`archive_entry_linkify`).
    ///
    /// Returns zero, one, or two entries ready to be written to the archive:
    /// - `(None, None)`: entry was deferred internally (first sighting under
    ///   [`LinkStrategy::NewCpio`]), or no more deferred entries remain at EOF.
    /// - `(Some(first), None)`: single entry to emit.
    /// - `(Some(first), Some(second))`: final link seen under
    ///   [`LinkStrategy::NewCpio`]; emit `first` (zero-size hardlink) followed
    ///   by `second` (carrying the payload).
    ///
    /// Pass `None` at EOF repeatedly until `(None, None)` is returned to flush
    /// all pending deferred entries.
    pub fn linkify(
        &mut self,
        entry: Option<ArchiveEntry>,
    ) -> (Option<ArchiveEntry>, Option<ArchiveEntry>) {
        let Some(mut entry) = entry else {
            let flushed = self
                .next_entry(NEXT_ENTRY_DEFERRED)
                .and_then(|mut le| le.entry.take());
            return (flushed, None);
        };

        // If it has only one link, then we're done.
        if entry.nlink() == 1 {
            return (Some(entry), None);
        }

        // Directories and character/block devices never have hardlinks.
        if matches!(entry.filetype(), AE_IFDIR | AE_IFBLK | AE_IFCHR) {
            return (Some(entry), None);
        }

        match self.strategy {
            LinkStrategy::Tar => {
                if let Some(mut found) = self.find_entry(&entry) {
                    let le = found.as_mut();
                    entry.unset_size();
                    copy_canonical_hardlink(&mut entry, &mut le.canonical);
                } else {
                    let _ = self.insert_entry(&entry);
                }
                (Some(entry), None)
            }
            LinkStrategy::Mtree => {
                if let Some(mut found) = self.find_entry(&entry) {
                    let le = found.as_mut();
                    copy_canonical_hardlink(&mut entry, &mut le.canonical);
                } else {
                    let _ = self.insert_entry(&entry);
                }
                (Some(entry), None)
            }
            LinkStrategy::OldCpio => {
                // Old cpio stores body with each link; nothing to track.
                (Some(entry), None)
            }
            LinkStrategy::NewCpio => {
                if let Some(mut found) = self.find_entry(&entry) {
                    let le = found.as_mut();
                    if let Some(mut old) = le.entry.replace(entry) {
                        // Put the new entry in `le`, return the old entry as a hardlink.
                        old.unset_size();
                        copy_canonical_hardlink(&mut old, &mut le.canonical);
                        // If we ran out of links, return the final entry as well.
                        let second = if le.links == 0 { le.entry.take() } else { None };
                        (Some(old), second)
                    } else if le.links == 0 {
                        // Entry was originally inserted under a non-deferred strategy.
                        (le.entry.take(), None)
                    } else {
                        (None, None)
                    }
                } else if let Some(le) = self.insert_entry(&entry) {
                    // First sighting: tuck it away for future use.
                    le.entry = Some(entry);
                    (None, None)
                } else {
                    // Missing dev or ino: cannot track, emit unmodified.
                    (Some(entry), None)
                }
            }
        }
    }

    /// Flush the next pending deferred entry at EOF (convenience wrapper for
    /// `self.linkify(None).0`).
    #[inline]
    pub fn flush(&mut self) -> Option<ArchiveEntry> {
        self.linkify(None).0
    }

    /// Drain all remaining pending deferred entries at EOF in deterministic
    /// `linkify(None)` order.
    pub fn flush_all(&mut self) -> Vec<ArchiveEntry> {
        let mut flushed = Vec::new();
        while let (Some(entry), _) = self.linkify(None) {
            flushed.push(entry);
        }
        flushed
    }

    /// Pop the next partially-resolved link entry and its remaining unseen link
    /// count (`archive_entry_partial_links`).
    ///
    /// Returns only entries without a deferred payload (e.g., incomplete
    /// [`LinkStrategy::Tar`] or [`LinkStrategy::Mtree`] link groups).
    pub fn partial_links(&mut self) -> Option<(ArchiveEntry, u32)> {
        self.next_entry(NEXT_ENTRY_PARTIAL)
            .map(|le| (le.canonical, le.links))
    }

    /// Look up `(dev, ino)` in the hash table, decrement its remaining link
    /// count, and remove it once `links` reaches `0`.
    fn find_entry(&mut self, entry: &ArchiveEntry) -> Option<FoundEntry<'_>> {
        if !entry.ino_is_set() || !entry.dev_is_set() || self.buckets.is_empty() {
            return None;
        }

        let dev = entry.dev();
        let ino = entry.ino64();
        let hash = entry_hash(dev, ino);
        let bucket_idx = hash & (self.buckets.len() - 1);

        // Scan from back to front (matching head-to-tail linked-list scan in C).
        let pos = self.buckets[bucket_idx].iter().rposition(|le| {
            le.hash == hash && dev == le.canonical.dev() && ino == le.canonical.ino64()
        })?;

        let remaining = {
            let le = &mut self.buckets[bucket_idx][pos];
            le.links = le.links.wrapping_sub(1);
            le.links
        };

        if remaining > 0 {
            Some(FoundEntry::InTable(&mut self.buckets[bucket_idx][pos]))
        } else {
            let removed = self.buckets[bucket_idx].remove(pos);
            self.number_entries = self.number_entries.saturating_sub(1);
            Some(FoundEntry::Removed(Box::new(removed)))
        }
    }

    /// Insert a new link group into the hash table.
    fn insert_entry(&mut self, entry: &ArchiveEntry) -> Option<&mut LinksEntry> {
        if !entry.ino_is_set() || !entry.dev_is_set() {
            return None;
        }

        if self.buckets.is_empty() {
            self.buckets.resize_with(LINKS_CACHE_INITIAL_SIZE, Vec::new);
        }

        // If the links cache is getting too full, enlarge the hash table.
        if self.number_entries / 2 > self.buckets.len() {
            self.grow_hash();
        }

        let dev = entry.dev();
        let ino = entry.ino64();
        let hash = entry_hash(dev, ino);
        let bucket_idx = hash & (self.buckets.len() - 1);

        let le = LinksEntry {
            canonical: entry.clone(),
            entry: None,
            hash,
            // Matches C's `unsigned int`: `nlink == 0` wraps to `u32::MAX` so
            // entries with unknown link count stay cached until drained.
            links: entry.nlink().wrapping_sub(1),
        };

        self.buckets[bucket_idx].push(le);
        self.number_entries = self.number_entries.saturating_add(1);
        if bucket_idx < self.deferred_scan_start {
            self.deferred_scan_start = bucket_idx;
        }
        if bucket_idx < self.partial_scan_start {
            self.partial_scan_start = bucket_idx;
        }

        self.buckets[bucket_idx].last_mut()
    }

    /// Double the hash table bucket count and rehash all live entries.
    fn grow_hash(&mut self) {
        let Some(new_size) = self.buckets.len().checked_mul(2) else {
            return;
        };

        let mut new_buckets = Vec::new();
        if new_buckets.try_reserve_exact(new_size).is_err() {
            return;
        }
        new_buckets.resize_with(new_size, Vec::new);

        let old_buckets = std::mem::replace(&mut self.buckets, new_buckets);
        for mut old_bucket in old_buckets {
            // Pop from back (head of old list) and push to back (head of new list)
            // to match C's `grow_hash` bucket ordering.
            while let Some(le) = old_bucket.pop() {
                let bucket_idx = le.hash & (new_size - 1);
                self.buckets[bucket_idx].push(le);
            }
        }
        self.deferred_scan_start = 0;
        self.partial_scan_start = 0;
    }

    /// Pop the next matching entry from the hash table (deferred or partial).
    fn next_entry(&mut self, mode: u8) -> Option<LinksEntry> {
        if self.number_entries == 0 || self.buckets.is_empty() {
            return None;
        }

        let start = match mode {
            NEXT_ENTRY_DEFERRED => self.deferred_scan_start,
            NEXT_ENTRY_PARTIAL => self.partial_scan_start,
            _ => 0,
        };

        for bucket_idx in start..self.buckets.len() {
            let bucket = &mut self.buckets[bucket_idx];
            if let Some(pos) = bucket.iter().rposition(|le| {
                let is_deferred = le.entry.is_some();
                if is_deferred {
                    (mode & NEXT_ENTRY_DEFERRED) != 0
                } else {
                    (mode & NEXT_ENTRY_PARTIAL) != 0
                }
            }) {
                let removed = bucket.remove(pos);
                self.number_entries = self.number_entries.saturating_sub(1);
                match mode {
                    NEXT_ENTRY_DEFERRED => self.deferred_scan_start = bucket_idx,
                    NEXT_ENTRY_PARTIAL => self.partial_scan_start = bucket_idx,
                    _ => {}
                }
                return Some(removed);
            }
        }

        match mode {
            NEXT_ENTRY_DEFERRED => self.deferred_scan_start = self.buckets.len(),
            NEXT_ENTRY_PARTIAL => self.partial_scan_start = self.buckets.len(),
            _ => {}
        }
        None
    }
}

#[inline]
const fn entry_hash(dev: u64, ino: i64) -> usize {
    (dev ^ (ino as u64)) as usize
}

/// Copy `canonical`'s pathname into `target`'s hardlink field, preserving raw
/// non-UTF-8 bytes, UTF-8 strings, or wide-character pathnames cleanly.
fn copy_canonical_hardlink(target: &mut ArchiveEntry, canonical: &mut ArchiveEntry) {
    if canonical.pathname_mstring().has_mbs() {
        target.copy_hardlink(canonical.pathname_bytes());
    } else if canonical.pathname_mstring().has_utf8() {
        target.copy_hardlink_utf8(canonical.pathname());
    } else if canonical.pathname_mstring().has_wcs() {
        if let Ok(Some(utf8)) = canonical.pathname_utf8(None) {
            target.copy_hardlink_utf8(Some(utf8));
        } else if let Ok(Some(bytes)) = canonical.pathname_mbs(None) {
            target.copy_hardlink(Some(bytes));
        } else {
            target.copy_hardlink(None);
        }
    } else {
        target.copy_hardlink(None);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::codes::FormatCode;
    use crate::core::pack_dev::native_makedev;
    use crate::entry::entry::{AE_IFIFO, AE_IFLNK, AE_IFREG, AE_IFSOCK};

    fn make_reg(path: &str, dev: u64, ino: i64, nlink: u32, size: i64) -> ArchiveEntry {
        let mut e = ArchiveEntry::new();
        e.set_pathname(path);
        e.set_filetype(AE_IFREG);
        e.set_dev(dev);
        e.set_ino(ino);
        e.set_nlink(nlink);
        e.set_size(size);
        e
    }

    #[test]
    fn set_strategy_matches_libarchive_format_mapping() {
        let mut res = LinkResolver::new();
        assert_eq!(res.strategy(), LinkStrategy::Tar);

        res.set_strategy(FormatCode::TAR);
        assert_eq!(res.strategy(), LinkStrategy::Tar);

        res.set_strategy(FormatCode::TAR_USTAR);
        assert_eq!(res.strategy(), LinkStrategy::Tar);

        res.set_strategy(FormatCode::TAR_PAX_INTERCHANGE);
        assert_eq!(res.strategy(), LinkStrategy::Tar);

        res.set_strategy(FormatCode::TAR_PAX_RESTRICTED);
        assert_eq!(res.strategy(), LinkStrategy::Tar);

        res.set_strategy(FormatCode::TAR_GNUTAR);
        assert_eq!(res.strategy(), LinkStrategy::Tar);

        res.set_strategy(FormatCode::ISO9660_ROCKRIDGE);
        assert_eq!(res.strategy(), LinkStrategy::Tar);

        res.set_strategy(FormatCode::SHAR_BASE);
        assert_eq!(res.strategy(), LinkStrategy::Tar);

        res.set_strategy(FormatCode::XAR);
        assert_eq!(res.strategy(), LinkStrategy::Tar);

        res.set_strategy(FormatCode::MTREE);
        assert_eq!(res.strategy(), LinkStrategy::Mtree);

        res.set_strategy(FormatCode::CPIO_SVR4_NOCRC);
        assert_eq!(res.strategy(), LinkStrategy::NewCpio);

        res.set_strategy(FormatCode::CPIO_SVR4_CRC);
        assert_eq!(res.strategy(), LinkStrategy::NewCpio);

        res.set_strategy(FormatCode::CPIO_POSIX);
        assert_eq!(res.strategy(), LinkStrategy::OldCpio);

        res.set_strategy(FormatCode::CPIO_BIN_LE);
        assert_eq!(res.strategy(), LinkStrategy::OldCpio);

        res.set_strategy(FormatCode::CPIO_PWB);
        assert_eq!(res.strategy(), LinkStrategy::OldCpio);

        res.set_strategy(FormatCode::ZIP);
        assert_eq!(res.strategy(), LinkStrategy::OldCpio);

        res.set_strategy(FormatCode::SEVEN_ZIP);
        assert_eq!(res.strategy(), LinkStrategy::OldCpio);

        res.set_strategy(FormatCode::AR_GNU);
        assert_eq!(res.strategy(), LinkStrategy::OldCpio);

        res.set_strategy(FormatCode::RAW);
        assert_eq!(res.strategy(), LinkStrategy::OldCpio);
    }

    #[test]
    fn tar_strategy_emits_payload_on_first_link_and_zero_size_hardlinks_after() {
        let mut res = LinkResolver::with_strategy(FormatCode::TAR_PAX_INTERCHANGE);

        // 3-link file: first link keeps payload, second and third become zero-size hardlinks.
        let (e1, f1) = res.linkify(Some(make_reg("a", 1, 100, 3, 4096)));
        assert!(f1.is_none());
        let e1 = e1.unwrap();
        assert_eq!(e1.pathname(), Some("a"));
        assert_eq!(e1.hardlink(), None);
        assert!(e1.size_is_set());
        assert_eq!(e1.size(), 4096);
        assert_eq!(res.len(), 1);

        let (e2, f2) = res.linkify(Some(make_reg("b", 1, 100, 3, 4096)));
        assert!(f2.is_none());
        let e2 = e2.unwrap();
        assert_eq!(e2.pathname(), Some("b"));
        assert_eq!(e2.hardlink(), Some("a"));
        assert!(!e2.size_is_set());
        assert_eq!(e2.size(), 0);
        assert_eq!(res.len(), 1);

        let (e3, f3) = res.linkify(Some(make_reg("c", 1, 100, 3, 4096)));
        assert!(f3.is_none());
        let e3 = e3.unwrap();
        assert_eq!(e3.pathname(), Some("c"));
        assert_eq!(e3.hardlink(), Some("a"));
        assert!(!e3.size_is_set());
        assert_eq!(e3.size(), 0);
        assert!(res.is_empty());

        // EOF flush and partial_links both return None once all links are seen.
        assert_eq!(res.linkify(None), (None, None));
        assert_eq!(res.partial_links(), None);
    }

    #[test]
    fn tar_strategy_partial_links_tracks_unseen_link_count() {
        let mut res = LinkResolver::with_strategy(FormatCode::TAR_USTAR);

        let _ = res.linkify(Some(make_reg("only_one", 2, 10, 4, 512)));
        let _ = res.linkify(Some(make_reg("two_a", 2, 20, 3, 256)));
        let _ = res.linkify(Some(make_reg("two_b", 2, 20, 3, 256)));

        assert_eq!(res.len(), 2);

        // `linkify(None)` only flushes deferred entries (not partial Tar entries).
        assert_eq!(res.linkify(None), (None, None));
        assert_eq!(res.len(), 2);

        let mut partials = Vec::new();
        while let Some((entry, remaining)) = res.partial_links() {
            partials.push((entry.pathname().unwrap().to_owned(), remaining));
        }
        assert!(res.is_empty());
        assert_eq!(partials.len(), 2);
        assert!(partials.contains(&("only_one".to_owned(), 3)));
        assert!(partials.contains(&("two_a".to_owned(), 1)));
    }

    #[test]
    fn tar_strategy_extra_sighting_after_completion_starts_fresh_group() {
        let mut res = LinkResolver::with_strategy(FormatCode::TAR);

        let (e1, _) = res.linkify(Some(make_reg("first", 1, 5, 2, 100)));
        assert_eq!(e1.unwrap().hardlink(), None);

        let (e2, _) = res.linkify(Some(make_reg("second", 1, 5, 2, 100)));
        let e2 = e2.unwrap();
        assert_eq!(e2.hardlink(), Some("first"));
        assert_eq!(e2.size(), 0);
        assert!(res.is_empty());

        // A third entry with the same (dev, ino) is treated as a fresh group.
        let (e3, _) = res.linkify(Some(make_reg("third", 1, 5, 2, 100)));
        let e3 = e3.unwrap();
        assert_eq!(e3.hardlink(), None);
        assert_eq!(e3.size(), 100);
        assert_eq!(res.len(), 1);
    }

    #[test]
    fn mtree_strategy_sets_hardlink_without_clearing_size() {
        let mut res = LinkResolver::with_strategy(FormatCode::MTREE);

        let (e1, f1) = res.linkify(Some(make_reg("m1", 3, 77, 2, 1234)));
        assert!(f1.is_none());
        let e1 = e1.unwrap();
        assert_eq!(e1.hardlink(), None);
        assert!(e1.size_is_set());
        assert_eq!(e1.size(), 1234);

        let (e2, f2) = res.linkify(Some(make_reg("m2", 3, 77, 2, 1234)));
        assert!(f2.is_none());
        let e2 = e2.unwrap();
        assert_eq!(e2.pathname(), Some("m2"));
        assert_eq!(e2.hardlink(), Some("m1"));
        assert!(e2.size_is_set());
        assert_eq!(e2.size(), 1234);
        assert!(res.is_empty());
    }

    #[test]
    fn old_cpio_odc_strategy_emits_all_links_unmodified() {
        let mut res = LinkResolver::with_strategy(FormatCode::CPIO_POSIX);
        assert_eq!(res.strategy(), LinkStrategy::OldCpio);

        for name in ["odc_a", "odc_b", "odc_c"] {
            let (e, f) = res.linkify(Some(make_reg(name, 7, 42, 3, 999)));
            assert!(f.is_none());
            let e = e.unwrap();
            assert_eq!(e.pathname(), Some(name));
            assert_eq!(e.hardlink(), None);
            assert!(e.size_is_set());
            assert_eq!(e.size(), 999);
        }

        assert!(res.is_empty());
        assert_eq!(res.linkify(None), (None, None));
        assert_eq!(res.partial_links(), None);
    }

    #[test]
    fn new_cpio_defers_payload_to_last_link_for_two_and_three_links() {
        let mut res = LinkResolver::with_strategy(FormatCode::CPIO_SVR4_NOCRC);

        // Two-link file: link 1 deferred, link 2 emits (link 1 as hardlink, link 2 with payload).
        assert_eq!(
            res.linkify(Some(make_reg("x1", 1, 10, 2, 300))),
            (None, None)
        );
        assert_eq!(res.len(), 1);

        let (e1, e2) = res.linkify(Some(make_reg("x2", 1, 10, 2, 300)));
        let e1 = e1.unwrap();
        let e2 = e2.unwrap();
        assert_eq!(e1.pathname(), Some("x1"));
        assert_eq!(e1.hardlink(), Some("x1"));
        assert!(!e1.size_is_set());
        assert_eq!(e1.size(), 0);
        assert_eq!(e2.pathname(), Some("x2"));
        assert_eq!(e2.hardlink(), None);
        assert!(e2.size_is_set());
        assert_eq!(e2.size(), 300);
        assert!(res.is_empty());

        // Three-link file:
        // linkify(l1) => (None, None)
        // linkify(l2) => (Some(l1 [size=0, hardlink="l1"]), None)
        // linkify(l3) => (Some(l2 [size=0, hardlink="l1"]), Some(l3 [size=500, hardlink=None]))
        assert_eq!(
            res.linkify(Some(make_reg("l1", 1, 20, 3, 500))),
            (None, None)
        );

        let (out1, extra1) = res.linkify(Some(make_reg("l2", 1, 20, 3, 500)));
        assert!(extra1.is_none());
        let out1 = out1.unwrap();
        assert_eq!(out1.pathname(), Some("l1"));
        assert_eq!(out1.hardlink(), Some("l1"));
        assert!(!out1.size_is_set());
        assert_eq!(out1.size(), 0);

        let (out2, out3) = res.linkify(Some(make_reg("l3", 1, 20, 3, 500)));
        let out2 = out2.unwrap();
        let out3 = out3.unwrap();
        assert_eq!(out2.pathname(), Some("l2"));
        assert_eq!(out2.hardlink(), Some("l1"));
        assert!(!out2.size_is_set());
        assert_eq!(out2.size(), 0);
        assert_eq!(out3.pathname(), Some("l3"));
        assert_eq!(out3.hardlink(), None);
        assert!(out3.size_is_set());
        assert_eq!(out3.size(), 500);
        assert!(res.is_empty());
        assert_eq!(res.linkify(None), (None, None));
    }

    #[test]
    fn new_cpio_eof_flush_emits_pending_entries_with_payload() {
        let mut res = LinkResolver::with_strategy(FormatCode::CPIO_SVR4_CRC);

        // Group A: nlink=3, only 2 seen -> a1 emitted as hardlink, a2 pending at EOF.
        assert_eq!(
            res.linkify(Some(make_reg("a1", 1, 10, 3, 700))),
            (None, None)
        );
        let (a1, extra) = res.linkify(Some(make_reg("a2", 1, 10, 3, 700)));
        assert!(extra.is_none());
        let a1 = a1.unwrap();
        assert_eq!(a1.pathname(), Some("a1"));
        assert_eq!(a1.hardlink(), Some("a1"));
        assert_eq!(a1.size(), 0);

        // Group B: nlink=2, only 1 seen -> b1 pending at EOF.
        assert_eq!(
            res.linkify(Some(make_reg("b1", 1, 20, 2, 800))),
            (None, None)
        );

        // Deferred entries are NOT returned by `partial_links()`.
        assert_eq!(res.partial_links(), None);
        assert_eq!(res.len(), 2);

        // Flush at EOF: hash(1, 10) = 11 < hash(1, 20) = 21, so a2 flushes before b1.
        let flushed = res.flush_all();
        assert_eq!(flushed.len(), 2);

        assert_eq!(flushed[0].pathname(), Some("a2"));
        assert_eq!(flushed[0].hardlink(), None);
        assert!(flushed[0].size_is_set());
        assert_eq!(flushed[0].size(), 700);

        assert_eq!(flushed[1].pathname(), Some("b1"));
        assert_eq!(flushed[1].hardlink(), None);
        assert!(flushed[1].size_is_set());
        assert_eq!(flushed[1].size(), 800);

        assert!(res.is_empty());
        assert_eq!(res.flush(), None);
    }

    #[test]
    fn bypasses_single_link_dirs_devices_and_missing_dev_ino() {
        for strategy in [
            LinkStrategy::Tar,
            LinkStrategy::Mtree,
            LinkStrategy::NewCpio,
        ] {
            let mut res = LinkResolver::with_link_strategy(strategy);

            // nlink == 1 bypasses cache.
            let (e, f) = res.linkify(Some(make_reg("single", 1, 1, 1, 50)));
            assert!(f.is_none());
            assert_eq!(e.unwrap().size(), 50);
            assert!(res.is_empty());

            // Directories, block devices, and char devices bypass cache even with nlink > 1.
            for ft in [AE_IFDIR, AE_IFBLK, AE_IFCHR] {
                let mut e = make_reg("special", 1, 2, 4, 0);
                e.set_filetype(ft);
                let (out, extra) = res.linkify(Some(e));
                assert!(extra.is_none());
                assert_eq!(out.unwrap().filetype(), ft);
                assert!(res.is_empty());
            }

            // Missing ino -> bypasses cache.
            let mut no_ino = ArchiveEntry::new();
            no_ino.set_pathname("no_ino");
            no_ino.set_filetype(AE_IFREG);
            no_ino.set_dev(1);
            no_ino.set_nlink(2);
            no_ino.set_size(12);
            let (out, extra) = res.linkify(Some(no_ino));
            assert!(extra.is_none());
            assert_eq!(out.unwrap().size(), 12);
            assert!(res.is_empty());

            // Missing dev -> bypasses cache.
            let mut no_dev = ArchiveEntry::new();
            no_dev.set_pathname("no_dev");
            no_dev.set_filetype(AE_IFREG);
            no_dev.set_ino(99);
            no_dev.set_nlink(2);
            no_dev.set_size(13);
            let (out, extra) = res.linkify(Some(no_dev));
            assert!(extra.is_none());
            assert_eq!(out.unwrap().size(), 13);
            assert!(res.is_empty());
        }
    }

    #[test]
    fn non_dir_non_device_filetypes_and_zero_dev_ino_are_linkified() {
        let mut res = LinkResolver::with_strategy(FormatCode::TAR);

        // Symlinks, FIFOs, sockets, and unset filetype (0) can be linkified.
        for (idx, ft) in [AE_IFLNK, AE_IFIFO, AE_IFSOCK, 0u32]
            .into_iter()
            .enumerate()
        {
            let ino = idx as i64;
            let mut first = ArchiveEntry::new();
            first.set_pathname("first");
            if ft != 0 {
                first.set_filetype(ft);
            }
            first.set_dev(0);
            first.set_ino(ino);
            first.set_nlink(2);
            first.set_size(10);

            let mut second = first.clone();
            second.set_pathname("second");

            let (o1, _) = res.linkify(Some(first));
            assert_eq!(o1.unwrap().hardlink(), None);
            let (o2, _) = res.linkify(Some(second));
            let o2 = o2.unwrap();
            assert_eq!(o2.hardlink(), Some("first"));
            assert_eq!(o2.size(), 0);
        }
        assert!(res.is_empty());
    }

    #[test]
    fn broken_down_devmajor_devminor_matches_combined_dev() {
        let mut res = LinkResolver::with_strategy(FormatCode::TAR);

        let mut first = ArchiveEntry::new();
        first.set_pathname("dev_a");
        first.set_filetype(AE_IFREG);
        first.set_devmajor(3);
        first.set_devminor(7);
        first.set_ino(55);
        first.set_nlink(2);
        first.set_size(42);

        let mut second = ArchiveEntry::new();
        second.set_pathname("dev_b");
        second.set_filetype(AE_IFREG);
        second.set_dev(native_makedev(3, 7));
        second.set_ino(55);
        second.set_nlink(2);
        second.set_size(42);

        let (o1, _) = res.linkify(Some(first));
        assert_eq!(o1.unwrap().hardlink(), None);
        let (o2, _) = res.linkify(Some(second));
        let o2 = o2.unwrap();
        assert_eq!(o2.hardlink(), Some("dev_a"));
        assert_eq!(o2.size(), 0);
    }

    #[test]
    fn nlink_zero_tracks_indefinitely_without_underflow() {
        // Tar mode with nlink == 0.
        let mut tar = LinkResolver::with_strategy(FormatCode::TAR);
        let (e1, _) = tar.linkify(Some(make_reg("z1", 1, 1, 0, 100)));
        assert_eq!(e1.unwrap().hardlink(), None);

        let (e2, _) = tar.linkify(Some(make_reg("z2", 1, 1, 0, 100)));
        let e2 = e2.unwrap();
        assert_eq!(e2.hardlink(), Some("z1"));
        assert_eq!(e2.size(), 0);

        let (e3, _) = tar.linkify(Some(make_reg("z3", 1, 1, 0, 100)));
        let e3 = e3.unwrap();
        assert_eq!(e3.hardlink(), Some("z1"));
        assert_eq!(e3.size(), 0);

        let (partial, remaining) = tar.partial_links().unwrap();
        assert_eq!(partial.pathname(), Some("z1"));
        assert_eq!(remaining, u32::MAX - 2);

        // NewCpio mode with nlink == 0.
        let mut newc = LinkResolver::with_strategy(FormatCode::CPIO_SVR4_NOCRC);
        assert_eq!(
            newc.linkify(Some(make_reg("n1", 1, 1, 0, 200))),
            (None, None)
        );
        let (o1, f1) = newc.linkify(Some(make_reg("n2", 1, 1, 0, 200)));
        assert!(f1.is_none());
        let o1 = o1.unwrap();
        assert_eq!(o1.pathname(), Some("n1"));
        assert_eq!(o1.hardlink(), Some("n1"));
        assert_eq!(o1.size(), 0);

        let (o2, f2) = newc.linkify(Some(make_reg("n3", 1, 1, 0, 200)));
        assert!(f2.is_none());
        let o2 = o2.unwrap();
        assert_eq!(o2.pathname(), Some("n2"));
        assert_eq!(o2.hardlink(), Some("n1"));
        assert_eq!(o2.size(), 0);

        let flushed = newc.flush().unwrap();
        assert_eq!(flushed.pathname(), Some("n3"));
        assert_eq!(flushed.hardlink(), None);
        assert_eq!(flushed.size(), 200);
        assert!(newc.is_empty());
    }

    #[test]
    fn hash_collisions_distinct_dev_ino_and_table_growth() {
        let mut res = LinkResolver::with_strategy(FormatCode::TAR);

        // Same XOR hash (1 ^ 10 == 11 == 2 ^ 9), distinct (dev, ino).
        let (a1, _) = res.linkify(Some(make_reg("col_a1", 1, 10, 2, 10)));
        let (b1, _) = res.linkify(Some(make_reg("col_b1", 2, 9, 2, 20)));
        assert_eq!(a1.unwrap().hardlink(), None);
        assert_eq!(b1.unwrap().hardlink(), None);

        let (b2, _) = res.linkify(Some(make_reg("col_b2", 2, 9, 2, 20)));
        let (a2, _) = res.linkify(Some(make_reg("col_a2", 1, 10, 2, 10)));
        assert_eq!(b2.unwrap().hardlink(), Some("col_b1"));
        assert_eq!(a2.unwrap().hardlink(), Some("col_a1"));
        assert!(res.is_empty());

        // Trigger grow_hash (> 2 * 1024 entries).
        let count: i64 = 2500;
        for i in 0..count {
            let name = format!("file_{i}_first");
            let (out, extra) = res.linkify(Some(make_reg(&name, 5, i, 2, 64)));
            assert!(extra.is_none());
            assert_eq!(out.unwrap().hardlink(), None);
        }
        assert_eq!(res.len(), count as usize);
        assert!(res.buckets.len() > LINKS_CACHE_INITIAL_SIZE);

        for i in 0..count {
            let name = format!("file_{i}_second");
            let expected = format!("file_{i}_first");
            let (out, extra) = res.linkify(Some(make_reg(&name, 5, i, 2, 64)));
            assert!(extra.is_none());
            let out = out.unwrap();
            assert_eq!(out.hardlink(), Some(expected.as_str()));
            assert_eq!(out.size(), 0);
        }
        assert!(res.is_empty());
    }

    #[test]
    fn preserves_raw_non_utf8_and_wide_pathnames() {
        let mut res = LinkResolver::with_strategy(FormatCode::TAR);

        // Raw non-UTF-8 bytes.
        let mut raw1 = ArchiveEntry::new();
        raw1.set_pathname_bytes(b"raw/\xff\xfe/a");
        raw1.set_filetype(AE_IFREG);
        raw1.set_dev(1);
        raw1.set_ino(101);
        raw1.set_nlink(2);
        raw1.set_size(10);

        let mut raw2 = raw1.clone();
        raw2.set_pathname_bytes(b"raw/\xff\xfe/b");

        let _ = res.linkify(Some(raw1));
        let (out, _) = res.linkify(Some(raw2));
        let out = out.unwrap();
        assert_eq!(out.hardlink_bytes(), Some(&b"raw/\xff\xfe/a"[..]));
        assert_eq!(out.size(), 0);

        // Wide-character-only pathname.
        let mut w1 = ArchiveEntry::new();
        let wname: Vec<char> = "wide_café".chars().collect();
        w1.copy_pathname_w(Some(&wname));
        w1.set_filetype(AE_IFREG);
        w1.set_dev(1);
        w1.set_ino(102);
        w1.set_nlink(2);
        w1.set_size(10);

        let mut w2 = ArchiveEntry::new();
        w2.set_pathname("wide_link");
        w2.set_filetype(AE_IFREG);
        w2.set_dev(1);
        w2.set_ino(102);
        w2.set_nlink(2);
        w2.set_size(10);

        let _ = res.linkify(Some(w1));
        let (out, _) = res.linkify(Some(w2));
        let out = out.unwrap();
        assert_eq!(out.hardlink(), Some("wide_café"));
        assert_eq!(out.size(), 0);

        // Canonical entry with unset pathname does not panic and leaves hardlink unset.
        let mut u1 = ArchiveEntry::new();
        u1.set_filetype(AE_IFREG);
        u1.set_dev(1);
        u1.set_ino(103);
        u1.set_nlink(2);
        u1.set_size(10);
        let u2 = u1.clone();

        let _ = res.linkify(Some(u1));
        let (out, _) = res.linkify(Some(u2));
        let out = out.unwrap();
        assert_eq!(out.hardlink(), None);
        assert!(!out.hardlink_is_set());
        assert_eq!(out.size(), 0);
    }

    #[test]
    fn clear_and_reinsert_after_eof_flush_resets_scan_cursors() {
        let mut res = LinkResolver::with_strategy(FormatCode::CPIO_SVR4_NOCRC);

        assert_eq!(
            res.linkify(Some(make_reg("p1", 1, 50, 2, 10))),
            (None, None)
        );
        assert_eq!(res.flush().unwrap().pathname(), Some("p1"));
        assert_eq!(res.flush(), None);

        // Insert into an earlier bucket after EOF flush exhausted all buckets.
        assert_eq!(res.linkify(Some(make_reg("p0", 1, 2, 2, 20))), (None, None));
        let flushed = res.flush().unwrap();
        assert_eq!(flushed.pathname(), Some("p0"));
        assert_eq!(flushed.size(), 20);

        // `clear()` drops cached entries while keeping the configured strategy.
        assert_eq!(
            res.linkify(Some(make_reg("p2", 1, 60, 2, 30))),
            (None, None)
        );
        assert_eq!(res.len(), 1);
        res.clear();
        assert!(res.is_empty());
        assert_eq!(res.strategy(), LinkStrategy::NewCpio);
        assert_eq!(res.flush(), None);
    }
}
