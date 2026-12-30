//! Extended attribute (xattr) storage and iteration for [`crate::entry::entry::ArchiveEntry`],
//! matching `libarchive/archive_entry_xattr.c` with strict allocation and validation bounds.

use crate::core::error::{ArchiveError, ArchiveResult, ArchiveStatus, ARCHIVE_ERRNO_MISC};
use crate::core::string::ArchiveString;

/// Default maximum number of extended attributes permitted on a single entry.
pub const DEFAULT_MAX_XATTR_ENTRIES: usize = 16_384;

/// Default maximum byte length of a single extended attribute name (64 KiB).
pub const DEFAULT_MAX_XATTR_NAME_BYTES: usize = 64 * 1024;

/// Default maximum byte length of a single extended attribute value (16 MiB,
/// matching `xattr_limit` in `archive_read_support_format_tar.c`).
pub const DEFAULT_MAX_XATTR_VALUE_BYTES: usize = 16 * 1024 * 1024;

/// Default maximum combined byte size of all extended attribute names and values
/// stored on a single entry (64 MiB).
pub const DEFAULT_MAX_XATTR_TOTAL_BYTES: usize = 64 * 1024 * 1024;

/// Allocation bounds enforced by [`XattrList`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct XattrLimits {
    /// Maximum number of extended attribute entries.
    pub max_entries: usize,
    /// Maximum byte length of a single attribute name.
    pub max_name_bytes: usize,
    /// Maximum byte length of a single attribute value.
    pub max_value_bytes: usize,
    /// Maximum total bytes across all attribute names and values on one entry.
    pub max_total_bytes: usize,
}

impl XattrLimits {
    /// Default conservative limits preventing unbounded xattr allocation.
    pub const DEFAULT: Self = Self {
        max_entries: DEFAULT_MAX_XATTR_ENTRIES,
        max_name_bytes: DEFAULT_MAX_XATTR_NAME_BYTES,
        max_value_bytes: DEFAULT_MAX_XATTR_VALUE_BYTES,
        max_total_bytes: DEFAULT_MAX_XATTR_TOTAL_BYTES,
    };
}

impl Default for XattrLimits {
    #[inline]
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// Borrowed `(name, value)` byte-slice pair returned while iterating extended attributes.
pub type XattrPair<'a> = (&'a [u8], &'a [u8]);

/// A single extended attribute name/value pair.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XattrEntry {
    /// Attribute name (raw byte-preserving string without embedded NUL bytes).
    pub name: ArchiveString,
    /// Raw binary attribute value (may be empty or contain arbitrary bytes including NUL).
    pub value: Vec<u8>,
}

impl XattrEntry {
    /// Construct a new [`XattrEntry`] from raw name and value byte slices.
    #[inline]
    pub fn new(name: &[u8], value: &[u8]) -> Self {
        Self {
            name: ArchiveString::from_bytes(name),
            value: value.to_vec(),
        }
    }

    /// Borrow the raw attribute name bytes.
    #[inline]
    pub fn name_bytes(&self) -> &[u8] {
        self.name.as_bytes()
    }

    /// Borrow the attribute name as UTF-8 if it is valid UTF-8.
    #[inline]
    pub fn name_str(&self) -> Option<&str> {
        std::str::from_utf8(self.name.as_bytes()).ok()
    }

    /// Borrow the raw binary attribute value.
    #[inline]
    pub fn value(&self) -> &[u8] {
        &self.value
    }

    /// Return the byte length of the attribute value.
    #[inline]
    pub fn value_len(&self) -> usize {
        self.value.len()
    }

    /// Return the combined byte length of this attribute's name and value.
    #[inline]
    pub fn encoded_byte_size(&self) -> usize {
        self.name.len().saturating_add(self.value.len())
    }
}

/// Ordered, bounded list of extended attributes attached to an
/// [`crate::entry::entry::ArchiveEntry`].
///
/// Preserves insertion order and raw byte names/values while enforcing configurable
/// limits on entry count, per-entry sizes, and total stored bytes.
///
/// Equality compares stored entries only (ignoring ephemeral iteration cursor state
/// and limits), and cloning produces a deep copy with a reset iteration cursor,
/// matching `archive_entry_clone`.
#[derive(Debug)]
pub struct XattrList {
    entries: Vec<XattrEntry>,
    cursor: usize,
    total_bytes: usize,
    limits: XattrLimits,
}

impl Default for XattrList {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

impl Clone for XattrList {
    fn clone(&self) -> Self {
        Self {
            entries: self.entries.clone(),
            cursor: 0,
            total_bytes: self.total_bytes,
            limits: self.limits,
        }
    }
}

impl PartialEq for XattrList {
    #[inline]
    fn eq(&self, other: &Self) -> bool {
        self.entries == other.entries
    }
}

impl Eq for XattrList {}

impl XattrList {
    /// Create an empty extended attribute list with [`XattrLimits::DEFAULT`].
    #[inline]
    pub const fn new() -> Self {
        Self {
            entries: Vec::new(),
            cursor: 0,
            total_bytes: 0,
            limits: XattrLimits::DEFAULT,
        }
    }

    /// Create an empty extended attribute list with custom [`XattrLimits`].
    #[inline]
    pub const fn with_limits(limits: XattrLimits) -> Self {
        Self {
            entries: Vec::new(),
            cursor: 0,
            total_bytes: 0,
            limits,
        }
    }

    /// Return the active allocation limits.
    #[inline]
    pub const fn limits(&self) -> XattrLimits {
        self.limits
    }

    /// Update the active allocation limits for subsequent insertions.
    #[inline]
    pub fn set_limits(&mut self, limits: XattrLimits) {
        self.limits = limits;
    }

    /// Remove all extended attributes and reset the iteration cursor
    /// (`archive_entry_xattr_clear`).
    pub fn clear(&mut self) {
        self.entries.clear();
        self.cursor = 0;
        self.total_bytes = 0;
    }

    /// Add an extended attribute entry (`archive_entry_xattr_add_entry`).
    ///
    /// Invalid names (empty or containing NUL) and entries exceeding [`XattrLimits`]
    /// are rejected without panicking; callers requiring structured diagnostics
    /// should use [`Self::try_add_entry`].
    #[inline]
    pub fn add_entry(&mut self, name: &[u8], value: &[u8]) {
        let _ = self.try_add_entry(name, value);
    }

    /// Validate and append an extended attribute entry, returning an [`ArchiveError`]
    /// if the name is malformed or any allocation bound is exceeded.
    pub fn try_add_entry(&mut self, name: &[u8], value: &[u8]) -> ArchiveResult<()> {
        if name.is_empty() {
            return Err(ArchiveError::failed(
                ARCHIVE_ERRNO_MISC,
                "Extended attribute name must not be empty",
            ));
        }
        if name.contains(&0) {
            return Err(ArchiveError::failed(
                ARCHIVE_ERRNO_MISC,
                "Extended attribute name contains NUL byte",
            ));
        }
        if self.entries.len() >= self.limits.max_entries {
            return Err(ArchiveError::failed(
                ARCHIVE_ERRNO_MISC,
                "Too many extended attributes",
            ));
        }
        if name.len() > self.limits.max_name_bytes {
            return Err(ArchiveError::failed(
                ARCHIVE_ERRNO_MISC,
                "Extended attribute name exceeds maximum allowed length",
            ));
        }
        if value.len() > self.limits.max_value_bytes {
            return Err(ArchiveError::failed(
                ARCHIVE_ERRNO_MISC,
                "Extended attribute value exceeds maximum allowed length",
            ));
        }
        let entry_bytes = name.len().checked_add(value.len()).ok_or_else(|| {
            ArchiveError::failed(ARCHIVE_ERRNO_MISC, "Extended attribute size overflow")
        })?;
        let new_total = self.total_bytes.checked_add(entry_bytes).ok_or_else(|| {
            ArchiveError::failed(ARCHIVE_ERRNO_MISC, "Extended attribute total size overflow")
        })?;
        if new_total > self.limits.max_total_bytes {
            return Err(ArchiveError::failed(
                ARCHIVE_ERRNO_MISC,
                "Extended attributes exceed maximum total size",
            ));
        }

        self.entries.push(XattrEntry::new(name, value));
        self.total_bytes = new_total;
        Ok(())
    }

    /// Return the number of stored extended attributes (`archive_entry_xattr_count`).
    #[inline]
    pub fn count(&self) -> usize {
        self.entries.len()
    }

    /// Return `true` if no extended attributes are stored.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Return the total combined byte count of all stored attribute names and values.
    #[inline]
    pub fn total_bytes(&self) -> usize {
        self.total_bytes
    }

    /// Reset the iteration cursor and return the attribute count
    /// (`archive_entry_xattr_reset`).
    #[inline]
    pub fn reset(&mut self) -> usize {
        self.cursor = 0;
        self.entries.len()
    }

    /// Return the next extended attribute `(name, value)` (`archive_entry_xattr_next`).
    pub fn next_entry(&mut self) -> Option<(&[u8], &[u8])> {
        let entry = self.entries.get(self.cursor)?;
        self.cursor += 1;
        Some((entry.name.as_bytes(), &entry.value))
    }

    /// Advance the iterator with exact C libarchive status semantics:
    /// returns `(ArchiveStatus::Ok, Some((name, value)))` while entries remain,
    /// or `(ArchiveStatus::Warn, None)` at the end of the list.
    pub fn next_entry_status(&mut self) -> (ArchiveStatus, Option<XattrPair<'_>>) {
        match self.next_entry() {
            Some(pair) => (ArchiveStatus::Ok, Some(pair)),
            None => (ArchiveStatus::Warn, None),
        }
    }

    /// Borrow all stored extended attributes.
    #[inline]
    pub fn entries(&self) -> &[XattrEntry] {
        &self.entries
    }

    /// Return a non-mutating iterator over stored extended attributes.
    #[inline]
    pub fn iter(&self) -> std::slice::Iter<'_, XattrEntry> {
        self.entries.iter()
    }

    /// Return the value of the first extended attribute matching `name`, if any.
    pub fn get(&self, name: &[u8]) -> Option<&[u8]> {
        self.entries
            .iter()
            .find(|entry| entry.name.as_bytes() == name)
            .map(|entry| entry.value.as_slice())
    }

    /// Return the value of the last extended attribute matching `name`, if any.
    pub fn get_last(&self, name: &[u8]) -> Option<&[u8]> {
        self.entries
            .iter()
            .rev()
            .find(|entry| entry.name.as_bytes() == name)
            .map(|entry| entry.value.as_slice())
    }

    /// Return `true` if any stored extended attribute has exact name `name`.
    pub fn contains(&self, name: &[u8]) -> bool {
        self.entries
            .iter()
            .any(|entry| entry.name.as_bytes() == name)
    }

    /// Remove all extended attributes matching `name`, returning how many were removed.
    ///
    /// Adjusts `total_bytes` and keeps the iteration cursor pointing at the same
    /// logical next element.
    pub fn remove_by_name(&mut self, name: &[u8]) -> usize {
        let mut removed = 0usize;
        let mut removed_before_cursor = 0usize;
        let mut idx = 0usize;
        let old_cursor = self.cursor;
        let mut new_total = 0usize;

        self.entries.retain(|entry| {
            let current_idx = idx;
            idx += 1;
            if entry.name.as_bytes() == name {
                removed += 1;
                if current_idx < old_cursor {
                    removed_before_cursor += 1;
                }
                false
            } else {
                new_total = new_total.saturating_add(entry.encoded_byte_size());
                true
            }
        });

        self.cursor = old_cursor
            .saturating_sub(removed_before_cursor)
            .min(self.entries.len());
        self.total_bytes = new_total;
        removed
    }
}

impl<'a> IntoIterator for &'a XattrList {
    type Item = &'a XattrEntry;
    type IntoIter = std::slice::Iter<'a, XattrEntry>;

    #[inline]
    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

impl IntoIterator for XattrList {
    type Item = XattrEntry;
    type IntoIter = std::vec::IntoIter<XattrEntry>;

    #[inline]
    fn into_iter(self) -> Self::IntoIter {
        self.entries.into_iter()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_list_defaults_and_eof_status() {
        let mut list = XattrList::new();
        assert!(list.is_empty());
        assert_eq!(list.count(), 0);
        assert_eq!(list.total_bytes(), 0);
        assert_eq!(list.reset(), 0);
        assert_eq!(list.next_entry(), None);
        assert_eq!(list.next_entry_status(), (ArchiveStatus::Warn, None));
        assert_eq!(list.get(b"user.missing"), None);
        assert!(!list.contains(b"user.missing"));
    }

    #[test]
    fn storage_order_binary_values_non_utf8_names_and_duplicates() {
        let mut list = XattrList::new();
        list.try_add_entry(b"user.first", b"\x00\x01\x02\xff")
            .unwrap();
        list.try_add_entry(b"user.empty", b"").unwrap();
        list.try_add_entry(b"user.raw.\xff\xfe", b"rawval").unwrap();
        list.try_add_entry(b"user.first", b"second-value").unwrap();

        assert_eq!(list.count(), 4);
        assert!(!list.is_empty());
        assert_eq!(list.total_bytes(), (10 + 4) + 10 + (11 + 6) + (10 + 12));

        assert_eq!(list.get(b"user.first"), Some(&b"\x00\x01\x02\xff"[..]));
        assert_eq!(list.get_last(b"user.first"), Some(&b"second-value"[..]));
        assert_eq!(list.get(b"user.empty"), Some(&b""[..]));
        assert!(list.contains(b"user.raw.\xff\xfe"));
        assert_eq!(list.entries()[0].name_str(), Some("user.first"));
        assert_eq!(list.entries()[2].name_str(), None);
        assert_eq!(list.entries()[2].name_bytes(), b"user.raw.\xff\xfe");
        assert_eq!(list.entries()[2].value(), b"rawval");
        assert_eq!(list.entries()[2].value_len(), 6);

        // Cursor-based iteration preserves FIFO order and returns Warn at EOF.
        assert_eq!(list.reset(), 4);
        assert_eq!(
            list.next_entry_status(),
            (
                ArchiveStatus::Ok,
                Some((&b"user.first"[..], &b"\x00\x01\x02\xff"[..]))
            )
        );
        assert_eq!(list.next_entry(), Some((&b"user.empty"[..], &b""[..])));
        assert_eq!(
            list.next_entry(),
            Some((&b"user.raw.\xff\xfe"[..], &b"rawval"[..]))
        );
        assert_eq!(
            list.next_entry(),
            Some((&b"user.first"[..], &b"second-value"[..]))
        );
        assert_eq!(list.next_entry(), None);
        assert_eq!(list.next_entry_status(), (ArchiveStatus::Warn, None));

        // Reset replays from the start.
        assert_eq!(list.reset(), 4);
        assert_eq!(
            list.next_entry(),
            Some((&b"user.first"[..], &b"\x00\x01\x02\xff"[..]))
        );
    }

    #[test]
    fn equality_ignores_cursor_and_clone_resets_cursor() {
        let mut a = XattrList::new();
        a.add_entry(b"user.k1", b"v1");
        a.add_entry(b"user.k2", b"v2");

        let mut b = a.clone();
        assert_eq!(a, b);

        // Advance `a`'s cursor; lists must still compare equal.
        assert_eq!(a.reset(), 2);
        assert_eq!(a.next_entry(), Some((&b"user.k1"[..], &b"v1"[..])));
        assert_eq!(a, b);

        // Cloning an already-iterated list starts the clone's cursor at 0.
        let mut c = a.clone();
        assert_eq!(c.next_entry(), Some((&b"user.k1"[..], &b"v1"[..])));
        assert_eq!(c.next_entry(), Some((&b"user.k2"[..], &b"v2"[..])));

        // Clearing `b` resets everything without affecting `a`.
        b.clear();
        assert!(b.is_empty());
        assert_eq!(b.total_bytes(), 0);
        assert_eq!(b.next_entry(), None);
        assert_eq!(a.count(), 2);
        assert_ne!(a, b);
    }

    #[test]
    fn remove_by_name_updates_total_bytes_and_cursor() {
        let mut list = XattrList::new();
        list.add_entry(b"user.a", b"111");
        list.add_entry(b"user.b", b"22");
        list.add_entry(b"user.a", b"3333");
        list.add_entry(b"user.c", b"4");

        assert_eq!(list.reset(), 4);
        assert_eq!(list.next_entry(), Some((&b"user.a"[..], &b"111"[..])));
        assert_eq!(list.next_entry(), Some((&b"user.b"[..], &b"22"[..])));

        // Cursor was at index 2 (second `user.a`). Removing all `user.a` removes
        // index 0 (before cursor) and index 2 (at cursor), leaving cursor at `user.c`.
        assert_eq!(list.remove_by_name(b"user.a"), 2);
        assert_eq!(list.count(), 2);
        assert_eq!(list.total_bytes(), (6 + 2) + (6 + 1));
        assert_eq!(list.next_entry(), Some((&b"user.c"[..], &b"4"[..])));
        assert_eq!(list.next_entry(), None);
        assert_eq!(list.remove_by_name(b"user.nonexistent"), 0);
    }

    #[test]
    fn validation_and_allocation_bounds() {
        let limits = XattrLimits {
            max_entries: 2,
            max_name_bytes: 16,
            max_value_bytes: 8,
            max_total_bytes: 20,
        };
        let mut list = XattrList::with_limits(limits);

        // Empty name and embedded NUL rejected.
        assert!(list.try_add_entry(b"", b"v").is_err());
        assert!(list.try_add_entry(b"user.\0bad", b"v").is_err());
        list.add_entry(b"", b"ignored");
        list.add_entry(b"user\0bad", b"ignored");
        assert!(list.is_empty());

        // Per-name and per-value limits enforced.
        assert!(list.try_add_entry(&[b'a'; 17], b"v").is_err());
        assert!(list.try_add_entry(b"user.ok", &[0u8; 9]).is_err());
        assert!(list.is_empty());

        // Valid insert consuming 10 bytes (6 + 4).
        list.try_add_entry(b"user.a", b"1234").unwrap();
        assert_eq!(list.total_bytes(), 10);

        // Total-bytes limit enforced: 10 + (6 + 5) = 21 > 20.
        assert!(list.try_add_entry(b"user.b", b"12345").is_err());
        assert_eq!(list.count(), 1);
        assert_eq!(list.total_bytes(), 10);

        // Exact total-bytes boundary succeeds: 10 + (6 + 4) = 20 <= 20.
        list.try_add_entry(b"user.b", b"1234").unwrap();
        assert_eq!(list.count(), 2);
        assert_eq!(list.total_bytes(), 20);

        // Entry-count limit enforced even when raising total-bytes limit.
        list.set_limits(XattrLimits {
            max_total_bytes: 1024,
            ..limits
        });
        assert!(list.try_add_entry(b"user.c", b"x").is_err());
        assert_eq!(list.count(), 2);
    }

    #[test]
    fn into_iterator_borrowed_and_owned() {
        let mut list = XattrList::new();
        list.add_entry(b"user.x", b"1");
        list.add_entry(b"user.y", b"2");

        let borrowed_names: Vec<&[u8]> = (&list).into_iter().map(|e| e.name_bytes()).collect();
        assert_eq!(borrowed_names, vec![&b"user.x"[..], &b"user.y"[..]]);

        let owned_values: Vec<Vec<u8>> = list.into_iter().map(|e| e.value).collect();
        assert_eq!(owned_values, vec![b"1".to_vec(), b"2".to_vec()]);
    }
}
