//! Bounded sparse data segment maps for [`crate::entry::entry::ArchiveEntry`],
//! matching `libarchive/archive_entry_sparse.c` with strict non-overlapping,
//! overflow-safe validation (CVE-2026-15028) and effective-size helpers.

use crate::core::error::{ArchiveError, ArchiveResult, ArchiveStatus, ARCHIVE_ERRNO_MISC};

/// Default upper bound on sparse segments per entry (CVE-2026-15028 mitigation).
pub const DEFAULT_MAX_SPARSE_ENTRIES: usize = 65_536;

/// A single non-hole data segment in a sparse file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SparseEntry {
    /// Byte offset of the data segment from start of file.
    pub offset: i64,
    /// Length in bytes of the data segment.
    pub length: i64,
}

impl SparseEntry {
    /// Construct a new sparse data segment.
    #[inline]
    pub const fn new(offset: i64, length: i64) -> Self {
        Self { offset, length }
    }

    /// Return the exclusive end offset `offset + length`, or `None` on overflow.
    #[inline]
    pub const fn end(self) -> Option<i64> {
        self.offset.checked_add(self.length)
    }

    /// Return `true` if the segment has zero length.
    #[inline]
    pub const fn is_empty(self) -> bool {
        self.length == 0
    }

    /// Return `true` if `offset >= 0`, `length >= 0`, and `offset + length` does
    /// not overflow `i64`.
    #[inline]
    pub const fn is_valid(self) -> bool {
        self.offset >= 0 && self.length >= 0 && self.offset.checked_add(self.length).is_some()
    }

    /// Return `true` if this segment is valid and lies completely within
    /// `[0, entry_size]`.
    #[inline]
    pub const fn within_size(self, entry_size: i64) -> bool {
        if entry_size < 0 || self.offset < 0 || self.length < 0 {
            return false;
        }
        match self.offset.checked_add(self.length) {
            Some(end) => end <= entry_size,
            None => false,
        }
    }

    /// Return `true` if the half-open byte ranges `[offset, offset + length)` of
    /// two valid segments overlap.
    ///
    /// Zero-length segments do not share any positive-width byte range with another
    /// segment; ordering constraints for zero-length segments are enforced separately
    /// by [`SparseList::try_add_entry`] and [`SparseList::validate`].
    #[inline]
    pub const fn overlaps(self, other: Self) -> bool {
        if !self.is_valid() || !other.is_valid() {
            return false;
        }
        let (Some(self_end), Some(other_end)) = (self.end(), other.end()) else {
            return false;
        };
        self.offset < other_end && other.offset < self_end
    }

    /// Return `true` if `next` starts immediately where `self` ends (`self.end() == Some(next.offset)`).
    #[inline]
    pub const fn is_adjacent_to(self, next: Self) -> bool {
        match self.end() {
            Some(end) => end == next.offset,
            None => false,
        }
    }
}

/// A contiguous span of a sparse file: either stored data or an implicit
/// zero-filled hole.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SparseSpan {
    /// Stored data bytes covering `[offset, offset + length)`.
    Data(SparseEntry),
    /// Implicit zero-filled hole covering `[offset, offset + length)`.
    Hole(SparseEntry),
}

impl SparseSpan {
    /// Return the underlying [`SparseEntry`] describing this span's offset and length.
    #[inline]
    pub const fn segment(self) -> SparseEntry {
        match self {
            Self::Data(seg) | Self::Hole(seg) => seg,
        }
    }

    /// Return the starting byte offset of this span.
    #[inline]
    pub const fn offset(self) -> i64 {
        self.segment().offset
    }

    /// Return the byte length of this span.
    #[inline]
    pub const fn length(self) -> i64 {
        self.segment().length
    }

    /// Return the exclusive end byte offset of this span.
    #[inline]
    pub const fn end(self) -> Option<i64> {
        self.segment().end()
    }

    /// Return `true` if this span represents an implicit zero-filled hole.
    #[inline]
    pub const fn is_hole(self) -> bool {
        matches!(self, Self::Hole(_))
    }

    /// Return `true` if this span represents stored data.
    #[inline]
    pub const fn is_data(self) -> bool {
        matches!(self, Self::Data(_))
    }
}

/// O(1)-memory iterator yielding alternating [`SparseSpan::Hole`] and
/// [`SparseSpan::Data`] spans covering `[0, entry_size)`.
#[derive(Debug, Clone)]
pub struct SparseSpanIter<'a> {
    entries: &'a [SparseEntry],
    entry_size: i64,
    pos: i64,
    idx: usize,
    non_sparse: bool,
}

impl Iterator for SparseSpanIter<'_> {
    type Item = SparseSpan;

    fn next(&mut self) -> Option<Self::Item> {
        if self.non_sparse {
            if self.pos < self.entry_size {
                let length = self.entry_size - self.pos;
                let offset = self.pos;
                self.pos = self.entry_size;
                return Some(SparseSpan::Data(SparseEntry { offset, length }));
            }
            return None;
        }

        while let Some(&seg) = self.entries.get(self.idx) {
            if seg.length == 0 {
                self.idx += 1;
                continue;
            }
            if seg.offset > self.pos {
                let hole = SparseEntry {
                    offset: self.pos,
                    length: seg.offset - self.pos,
                };
                self.pos = seg.offset;
                return Some(SparseSpan::Hole(hole));
            }
            self.idx += 1;
            self.pos = seg.offset + seg.length;
            return Some(SparseSpan::Data(seg));
        }

        if self.pos < self.entry_size {
            let hole = SparseEntry {
                offset: self.pos,
                length: self.entry_size - self.pos,
            };
            self.pos = self.entry_size;
            return Some(SparseSpan::Hole(hole));
        }

        None
    }
}

/// Ordered, bounded list of sparse file data segments attached to an
/// [`crate::entry::entry::ArchiveEntry`].
///
/// Enforces ascending non-overlapping offsets, adjacent segment coalescing,
/// checked `i64` arithmetic, and an upper bound on segment count
/// (`max_entries`, defaulting to [`DEFAULT_MAX_SPARSE_ENTRIES`]) to prevent
/// sparse-map denial-of-service attacks (CVE-2026-15028).
///
/// Equality compares stored segments only (ignoring ephemeral iteration cursor
/// state and `max_entries`), and cloning produces a deep copy with a reset cursor,
/// matching `archive_entry_clone`.
#[derive(Debug)]
pub struct SparseList {
    entries: Vec<SparseEntry>,
    cursor: usize,
    max_entries: usize,
}

impl Default for SparseList {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

impl Clone for SparseList {
    fn clone(&self) -> Self {
        Self {
            entries: self.entries.clone(),
            cursor: 0,
            max_entries: self.max_entries,
        }
    }
}

impl PartialEq for SparseList {
    #[inline]
    fn eq(&self, other: &Self) -> bool {
        self.entries == other.entries
    }
}

impl Eq for SparseList {}

impl SparseList {
    /// Create an empty sparse segment list bounded by [`DEFAULT_MAX_SPARSE_ENTRIES`].
    #[inline]
    pub const fn new() -> Self {
        Self {
            entries: Vec::new(),
            cursor: 0,
            max_entries: DEFAULT_MAX_SPARSE_ENTRIES,
        }
    }

    /// Create an empty sparse segment list with a custom maximum segment count.
    #[inline]
    pub const fn with_max_entries(max_entries: usize) -> Self {
        Self {
            entries: Vec::new(),
            cursor: 0,
            max_entries,
        }
    }

    /// Return the configured maximum number of sparse segments.
    #[inline]
    pub const fn max_entries(&self) -> usize {
        self.max_entries
    }

    /// Update the configured maximum number of sparse segments.
    #[inline]
    pub fn set_max_entries(&mut self, max_entries: usize) {
        self.max_entries = max_entries;
    }

    /// Remove all sparse segments and reset the iteration cursor
    /// (`archive_entry_sparse_clear`).
    pub fn clear(&mut self) {
        self.entries.clear();
        self.cursor = 0;
    }

    /// Add a sparse data segment, coalescing adjacent segments and enforcing strict
    /// bounds (`archive_entry_sparse_add_entry`).
    ///
    /// Returns `true` if the segment was accepted (or coalesced into the tail segment),
    /// or `false` if invalid, overlapping, out-of-order, overflowing, or over the
    /// segment count limit. Callers requiring structured error details should use
    /// [`Self::try_add_entry`].
    #[inline]
    pub fn add_entry(&mut self, offset: i64, length: i64, entry_size: i64) -> bool {
        self.try_add_entry(offset, length, entry_size).is_ok()
    }

    /// Validate and add a sparse data segment, coalescing adjacent segments and
    /// enforcing non-overlapping ascending offsets, checked arithmetic, entry-size
    /// bounds, and `max_entries` (CVE-2026-15028).
    pub fn try_add_entry(
        &mut self,
        offset: i64,
        length: i64,
        entry_size: i64,
    ) -> ArchiveResult<()> {
        if entry_size < 0 {
            return Err(ArchiveError::failed(
                ARCHIVE_ERRNO_MISC,
                "Sparse entry size must not be negative",
            ));
        }
        if offset < 0 || length < 0 {
            return Err(ArchiveError::failed(
                ARCHIVE_ERRNO_MISC,
                "Sparse segment offset and length must not be negative",
            ));
        }
        let end = offset.checked_add(length).ok_or_else(|| {
            ArchiveError::failed(
                ARCHIVE_ERRNO_MISC,
                "Sparse segment offset + length overflows i64",
            )
        })?;
        if end > entry_size {
            return Err(ArchiveError::failed(
                ARCHIVE_ERRNO_MISC,
                "Sparse segment extends past entry size",
            ));
        }

        if let Some(last) = self.entries.last_mut() {
            let last_end = last.offset.checked_add(last.length).ok_or_else(|| {
                ArchiveError::failed(ARCHIVE_ERRNO_MISC, "Existing sparse segment overflows i64")
            })?;
            if last_end > offset {
                return Err(ArchiveError::failed(
                    ARCHIVE_ERRNO_MISC,
                    "Sparse segments must be non-overlapping and in ascending offset order",
                ));
            }
            if last_end == offset {
                let new_len = last.length.checked_add(length).ok_or_else(|| {
                    ArchiveError::failed(
                        ARCHIVE_ERRNO_MISC,
                        "Coalesced sparse segment length overflows i64",
                    )
                })?;
                if last.offset.checked_add(new_len).is_none() {
                    return Err(ArchiveError::failed(
                        ARCHIVE_ERRNO_MISC,
                        "Coalesced sparse segment end overflows i64",
                    ));
                }
                last.length = new_len;
                return Ok(());
            }
        }

        if self.entries.len() >= self.max_entries {
            return Err(ArchiveError::failed(
                ARCHIVE_ERRNO_MISC,
                "Too many sparse segments",
            ));
        }

        self.entries.push(SparseEntry { offset, length });
        Ok(())
    }

    /// Return the raw number of stored segments without clearing degenerate entries.
    #[inline]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Return `true` if no sparse segments are currently stored.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Non-mutating check for whether this list represents a genuinely sparse file
    /// of logical size `entry_size`.
    ///
    /// Returns `false` if the list is empty or consists solely of a single segment
    /// covering `[0, entry_size)`.
    #[inline]
    pub fn is_sparse(&self, entry_size: i64) -> bool {
        match self.entries.as_slice() {
            [] => false,
            [only] if only.offset == 0 && only.length >= entry_size => false,
            _ => true,
        }
    }

    /// Return the sparse segment count, clearing a degenerate single full-file
    /// segment (`archive_entry_sparse_count`).
    pub fn count(&mut self, entry_size: i64) -> usize {
        if self.entries.len() == 1 {
            let only = self.entries[0];
            if only.offset == 0 && only.length >= entry_size {
                self.clear();
                return 0;
            }
        }
        self.entries.len()
    }

    /// Reset iteration cursor and return the sparse segment count
    /// (`archive_entry_sparse_reset`).
    pub fn reset(&mut self, entry_size: i64) -> usize {
        let count = self.count(entry_size);
        self.cursor = 0;
        count
    }

    /// Advance and return the next `(offset, length)` pair
    /// (`archive_entry_sparse_next`).
    pub fn next_entry(&mut self) -> Option<(i64, i64)> {
        let seg = *self.entries.get(self.cursor)?;
        self.cursor += 1;
        Some((seg.offset, seg.length))
    }

    /// Advance the iterator with exact C libarchive status semantics:
    /// returns `(ArchiveStatus::Ok, (offset, length))` while segments remain,
    /// or `(ArchiveStatus::Warn, (0, 0))` at the end of the list.
    pub fn next_entry_status(&mut self) -> (ArchiveStatus, (i64, i64)) {
        match self.next_entry() {
            Some(pair) => (ArchiveStatus::Ok, pair),
            None => (ArchiveStatus::Warn, (0, 0)),
        }
    }

    /// Borrow all stored sparse segments without mutating.
    #[inline]
    pub fn entries(&self) -> &[SparseEntry] {
        &self.entries
    }

    /// Return a non-mutating iterator over stored sparse segments.
    #[inline]
    pub fn iter(&self) -> std::slice::Iter<'_, SparseEntry> {
        self.entries.iter()
    }

    /// Validate all stored sparse segments against `entry_size` and `max_entries`.
    ///
    /// Useful after an entry's logical size is modified or before serializing or
    /// extracting a sparse map.
    pub fn validate(&self, entry_size: i64) -> ArchiveResult<()> {
        if entry_size < 0 {
            return Err(ArchiveError::failed(
                ARCHIVE_ERRNO_MISC,
                "Sparse entry size must not be negative",
            ));
        }
        if self.entries.len() > self.max_entries {
            return Err(ArchiveError::failed(
                ARCHIVE_ERRNO_MISC,
                "Sparse segment count exceeds maximum allowed entries",
            ));
        }

        let mut prev_end: Option<i64> = None;
        let mut total_data: i64 = 0;

        for &seg in &self.entries {
            if seg.offset < 0 || seg.length < 0 {
                return Err(ArchiveError::failed(
                    ARCHIVE_ERRNO_MISC,
                    "Sparse segment has negative offset or length",
                ));
            }
            let seg_end = seg.offset.checked_add(seg.length).ok_or_else(|| {
                ArchiveError::failed(
                    ARCHIVE_ERRNO_MISC,
                    "Sparse segment offset + length overflows i64",
                )
            })?;
            if seg_end > entry_size {
                return Err(ArchiveError::failed(
                    ARCHIVE_ERRNO_MISC,
                    "Sparse segment extends past entry size",
                ));
            }
            if let Some(pe) = prev_end {
                if pe > seg.offset {
                    return Err(ArchiveError::failed(
                        ARCHIVE_ERRNO_MISC,
                        "Sparse segments overlap or are out of order",
                    ));
                }
            }
            total_data = total_data.checked_add(seg.length).ok_or_else(|| {
                ArchiveError::failed(ARCHIVE_ERRNO_MISC, "Sparse data byte total overflows i64")
            })?;
            prev_end = Some(seg_end);
        }

        if total_data > entry_size {
            return Err(ArchiveError::failed(
                ARCHIVE_ERRNO_MISC,
                "Total sparse data bytes exceed entry size",
            ));
        }

        Ok(())
    }

    /// Return the checked sum of lengths of all stored sparse segments (`0` if empty).
    pub fn data_bytes(&self) -> ArchiveResult<i64> {
        let mut total: i64 = 0;
        for &seg in &self.entries {
            if seg.length < 0 {
                return Err(ArchiveError::failed(
                    ARCHIVE_ERRNO_MISC,
                    "Sparse segment has negative length",
                ));
            }
            total = total.checked_add(seg.length).ok_or_else(|| {
                ArchiveError::failed(ARCHIVE_ERRNO_MISC, "Sparse data byte total overflows i64")
            })?;
        }
        Ok(total)
    }

    /// Return the effective stored (on-wire) data size for an entry of logical size
    /// `entry_size`.
    ///
    /// - For non-sparse files (no stored segments), this equals `entry_size`.
    /// - For sparse files (including all-hole files represented by `[(0, 0)]`),
    ///   this equals the checked sum of all sparse segment lengths.
    pub fn effective_data_size(&self, entry_size: i64) -> ArchiveResult<i64> {
        self.validate(entry_size)?;
        if self.entries.is_empty() {
            return Ok(entry_size);
        }
        self.data_bytes()
    }

    /// Return the total number of implicit zero-filled hole bytes in an entry of
    /// logical size `entry_size` (`entry_size - effective_data_size`).
    pub fn hole_bytes(&self, entry_size: i64) -> ArchiveResult<i64> {
        let data = self.effective_data_size(entry_size)?;
        entry_size.checked_sub(data).ok_or_else(|| {
            ArchiveError::failed(ARCHIVE_ERRNO_MISC, "Sparse hole byte calculation overflow")
        })
    }

    /// Return the trailing hole length after the final non-empty data segment up to
    /// `entry_size`.
    ///
    /// Returns `0` for non-sparse entries, and `entry_size` for all-hole sparse
    /// entries (e.g. `[(0, 0)]`).
    pub fn trailing_hole_bytes(&self, entry_size: i64) -> ArchiveResult<i64> {
        self.validate(entry_size)?;
        if self.entries.is_empty() {
            return Ok(0);
        }
        let last_data_end = self
            .entries
            .iter()
            .rev()
            .find(|seg| seg.length > 0)
            .map(|seg| seg.offset + seg.length)
            .unwrap_or(0);
        Ok(entry_size - last_data_end)
    }

    /// Return the effective logical (expanded) file size.
    ///
    /// When `entry_size` is `Some(size)`, validates the sparse map against `size`
    /// and returns `size`. When `entry_size` is `None`, validates segment ordering
    /// and overflow safety and returns the highest segment end offset (`0` if empty).
    pub fn effective_logical_size(&self, entry_size: Option<i64>) -> ArchiveResult<i64> {
        if let Some(size) = entry_size {
            self.validate(size)?;
            return Ok(size);
        }

        if self.entries.len() > self.max_entries {
            return Err(ArchiveError::failed(
                ARCHIVE_ERRNO_MISC,
                "Sparse segment count exceeds maximum allowed entries",
            ));
        }
        let mut max_end: i64 = 0;
        let mut prev_end: Option<i64> = None;
        for &seg in &self.entries {
            if seg.offset < 0 || seg.length < 0 {
                return Err(ArchiveError::failed(
                    ARCHIVE_ERRNO_MISC,
                    "Sparse segment has negative offset or length",
                ));
            }
            let seg_end = seg.offset.checked_add(seg.length).ok_or_else(|| {
                ArchiveError::failed(
                    ARCHIVE_ERRNO_MISC,
                    "Sparse segment offset + length overflows i64",
                )
            })?;
            if let Some(pe) = prev_end {
                if pe > seg.offset {
                    return Err(ArchiveError::failed(
                        ARCHIVE_ERRNO_MISC,
                        "Sparse segments overlap or are out of order",
                    ));
                }
            }
            prev_end = Some(seg_end);
            max_end = seg_end;
        }
        Ok(max_end)
    }

    /// Validate the sparse map against `entry_size` and ensure expanding implicit
    /// holes up to `entry_size` does not exceed `max_expand_bytes`.
    pub fn check_expand_limit(&self, entry_size: i64, max_expand_bytes: u64) -> ArchiveResult<u64> {
        self.validate(entry_size)?;
        let logical = u64::try_from(entry_size).map_err(|_| {
            ArchiveError::failed(ARCHIVE_ERRNO_MISC, "Sparse entry size must not be negative")
        })?;
        if logical > max_expand_bytes {
            return Err(ArchiveError::failed(
                ARCHIVE_ERRNO_MISC,
                format!(
                    "Sparse entry expanded size ({logical} bytes) exceeds limit ({max_expand_bytes} bytes)"
                ),
            ));
        }
        Ok(logical)
    }

    /// Return a streaming O(1)-memory iterator of [`SparseSpan::Hole`] and
    /// [`SparseSpan::Data`] spans covering `[0, entry_size)`.
    pub fn spans(&self, entry_size: i64) -> ArchiveResult<SparseSpanIter<'_>> {
        self.validate(entry_size)?;
        Ok(SparseSpanIter {
            entries: &self.entries,
            entry_size,
            pos: 0,
            idx: 0,
            non_sparse: self.entries.is_empty(),
        })
    }
}

impl<'a> IntoIterator for &'a SparseList {
    type Item = &'a SparseEntry;
    type IntoIter = std::slice::Iter<'a, SparseEntry>;

    #[inline]
    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

impl IntoIterator for SparseList {
    type Item = SparseEntry;
    type IntoIter = std::vec::IntoIter<SparseEntry>;

    #[inline]
    fn into_iter(self) -> Self::IntoIter {
        self.entries.into_iter()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_list_defaults_and_non_sparse_effective_sizes() {
        let mut list = SparseList::new();
        assert!(list.is_empty());
        assert_eq!(list.len(), 0);
        assert_eq!(list.max_entries(), DEFAULT_MAX_SPARSE_ENTRIES);
        assert!(!list.is_sparse(4096));
        assert_eq!(list.count(4096), 0);
        assert_eq!(list.reset(4096), 0);
        assert_eq!(list.next_entry(), None);
        assert_eq!(list.next_entry_status(), (ArchiveStatus::Warn, (0, 0)));

        assert_eq!(list.data_bytes().unwrap(), 0);
        assert_eq!(list.effective_data_size(4096).unwrap(), 4096);
        assert_eq!(list.hole_bytes(4096).unwrap(), 0);
        assert_eq!(list.trailing_hole_bytes(4096).unwrap(), 0);
        assert_eq!(list.effective_logical_size(Some(4096)).unwrap(), 4096);
        assert_eq!(list.effective_logical_size(None).unwrap(), 0);

        let spans: Vec<SparseSpan> = list.spans(4096).unwrap().collect();
        assert_eq!(spans, vec![SparseSpan::Data(SparseEntry::new(0, 4096))]);

        let empty_spans: Vec<SparseSpan> = list.spans(0).unwrap().collect();
        assert!(empty_spans.is_empty());
    }

    #[test]
    fn add_coalesce_iterate_and_status() {
        let mut list = SparseList::new();
        let size = 8192;

        // Adjacent segments coalesce into (0, 1024).
        list.try_add_entry(0, 512, size).unwrap();
        list.try_add_entry(512, 512, size).unwrap();
        // Zero-length segment immediately adjacent also coalesces without adding an entry.
        list.try_add_entry(1024, 0, size).unwrap();
        // Non-adjacent segment added separately.
        list.try_add_entry(4096, 1024, size).unwrap();

        assert_eq!(list.len(), 2);
        assert!(list.is_sparse(size));
        assert_eq!(list.reset(size), 2);
        assert_eq!(list.next_entry_status(), (ArchiveStatus::Ok, (0, 1024)));
        assert_eq!(list.next_entry_status(), (ArchiveStatus::Ok, (4096, 1024)));
        assert_eq!(list.next_entry_status(), (ArchiveStatus::Warn, (0, 0)));
        assert_eq!(list.next_entry(), None);

        assert_eq!(list.data_bytes().unwrap(), 2048);
        assert_eq!(list.effective_data_size(size).unwrap(), 2048);
        assert_eq!(list.hole_bytes(size).unwrap(), 6144);
        assert_eq!(list.trailing_hole_bytes(size).unwrap(), 3072);
        assert_eq!(list.effective_logical_size(Some(size)).unwrap(), 8192);
        assert_eq!(list.effective_logical_size(None).unwrap(), 5120);
    }

    #[test]
    fn degenerate_single_full_segment_cleared_but_all_hole_preserved() {
        let mut list = SparseList::new();
        assert!(list.add_entry(0, 1024, 4096));
        assert!(list.add_entry(1024, 3072, 4096));
        // Coalesced to (0, 4096) which spans the entire file.
        assert!(!list.is_sparse(4096));
        assert_eq!(list.count(4096), 0);
        assert!(list.is_empty());

        // Zero-length file with (0, 0) is also cleared as non-sparse.
        assert!(list.add_entry(0, 0, 0));
        assert!(!list.is_sparse(0));
        assert_eq!(list.count(0), 0);
        assert!(list.is_empty());

        // All-hole non-empty file represented as [(0, 0)] with size 4096 is sparse!
        assert!(list.add_entry(0, 0, 4096));
        assert!(list.is_sparse(4096));
        assert_eq!(list.count(4096), 1);
        assert_eq!(list.effective_data_size(4096).unwrap(), 0);
        assert_eq!(list.hole_bytes(4096).unwrap(), 4096);
        assert_eq!(list.trailing_hole_bytes(4096).unwrap(), 4096);

        let spans: Vec<SparseSpan> = list.spans(4096).unwrap().collect();
        assert_eq!(spans, vec![SparseSpan::Hole(SparseEntry::new(0, 4096))]);

        // Leading hole with single data segment reaching EOF is genuinely sparse.
        list.clear();
        assert!(list.add_entry(512, 3584, 4096));
        assert!(list.is_sparse(4096));
        assert_eq!(list.count(4096), 1);
        assert_eq!(list.effective_data_size(4096).unwrap(), 3584);
        assert_eq!(list.hole_bytes(4096).unwrap(), 512);
        assert_eq!(list.trailing_hole_bytes(4096).unwrap(), 0);
    }

    #[test]
    fn rejects_negative_overlapping_out_of_order_and_overflow_cve_2026_15028() {
        let mut list = SparseList::new();

        // Negative values and i64::MIN rejected.
        assert!(list.try_add_entry(-1, 10, 4096).is_err());
        assert!(list.try_add_entry(0, -1, 4096).is_err());
        assert!(list.try_add_entry(i64::MIN, 1, 4096).is_err());
        assert!(list.try_add_entry(0, i64::MIN, 4096).is_err());
        assert!(list.try_add_entry(0, 10, -1).is_err());
        assert!(list.try_add_entry(0, 0, i64::MIN).is_err());

        // Offset + length overflow rejected without panicking.
        assert!(list.try_add_entry(i64::MAX, 1, i64::MAX).is_err());
        assert!(list.try_add_entry(i64::MAX - 5, 10, i64::MAX).is_err());
        assert!(list.try_add_entry(1, i64::MAX, i64::MAX).is_err());

        // Past entry_size rejected.
        assert!(list.try_add_entry(4000, 200, 4096).is_err());
        assert!(list.try_add_entry(4097, 0, 4096).is_err());

        // Valid baseline segment [1000, 1500).
        list.try_add_entry(1000, 500, 4096).unwrap();

        // Overlapping, duplicate, out-of-order, and interior zero-length rejected.
        assert!(list.try_add_entry(1499, 10, 4096).is_err());
        assert!(list.try_add_entry(1000, 500, 4096).is_err());
        assert!(list.try_add_entry(500, 100, 4096).is_err());
        assert!(list.try_add_entry(1200, 0, 4096).is_err());
        assert_eq!(list.len(), 1);

        // Trailing zero-length marker at entry_size is valid (GNU tar convention).
        list.try_add_entry(4096, 0, 4096).unwrap();
        assert_eq!(list.len(), 2);
        assert_eq!(list.trailing_hole_bytes(4096).unwrap(), 4096 - 1500);

        // Exact i64::MAX boundary handled safely without overflow.
        let mut huge = SparseList::new();
        huge.try_add_entry(0, i64::MAX - 10, i64::MAX).unwrap();
        huge.try_add_entry(i64::MAX, 0, i64::MAX).unwrap();
        assert!(huge.try_add_entry(i64::MAX, 1, i64::MAX).is_err());
        assert_eq!(huge.effective_data_size(i64::MAX).unwrap(), i64::MAX - 10);
        assert_eq!(huge.hole_bytes(i64::MAX).unwrap(), 10);
    }

    #[test]
    fn max_entries_bound_enforced_and_allows_tail_coalescing() {
        let mut list = SparseList::with_max_entries(3);
        let size = 100_000;

        assert!(list.add_entry(0, 100, size));
        assert!(list.add_entry(1000, 100, size));
        assert!(list.add_entry(2000, 100, size));
        assert_eq!(list.len(), 3);

        // Coalescing onto the 3rd segment does not grow entry count, so it succeeds.
        assert!(list.add_entry(2100, 100, size));
        assert_eq!(list.len(), 3);
        assert_eq!(list.entries()[2], SparseEntry::new(2000, 200));

        // Adding a 4th disjoint segment is rejected.
        assert!(list.try_add_entry(4000, 100, size).is_err());
        assert!(!list.add_entry(4000, 100, size));
        assert_eq!(list.len(), 3);

        // Zero max_entries rejects every insertion.
        let mut zero = SparseList::with_max_entries(0);
        assert!(zero.try_add_entry(0, 10, 100).is_err());
    }

    #[test]
    fn validate_catches_shrunk_entry_size_and_expand_limit() {
        let mut list = SparseList::new();
        list.try_add_entry(0, 512, 8192).unwrap();
        list.try_add_entry(4096, 1024, 8192).unwrap();

        assert!(list.validate(8192).is_ok());
        assert!(list.validate(5120).is_ok());
        // Shrinking entry_size below last segment end invalidates the map.
        assert!(list.validate(5119).is_err());
        assert!(list.effective_data_size(5119).is_err());
        assert!(list.validate(-1).is_err());

        // Expansion limit enforcement prevents sparse expansion bombs.
        assert_eq!(list.check_expand_limit(8192, 8192).unwrap(), 8192);
        assert!(list.check_expand_limit(8192, 8191).is_err());

        let mut bomb = SparseList::new();
        let huge_size = 1024_i64 * 1024 * 1024 * 1024; // 1 TiB
        bomb.try_add_entry(0, 0, huge_size).unwrap();
        assert_eq!(bomb.effective_data_size(huge_size).unwrap(), 0);
        assert!(bomb
            .check_expand_limit(huge_size, 64 * 1024 * 1024)
            .is_err());
    }

    #[test]
    fn spans_cover_leading_middle_trailing_holes_and_coalesce_across_zero_segments() {
        let mut list = SparseList::new();
        let size = 8192;
        list.try_add_entry(1024, 512, size).unwrap();
        list.try_add_entry(2048, 0, size).unwrap(); // interior zero-length marker
        list.try_add_entry(4096, 1024, size).unwrap();
        list.try_add_entry(8192, 0, size).unwrap(); // trailing zero-length marker

        let spans: Vec<SparseSpan> = list.spans(size).unwrap().collect();
        assert_eq!(
            spans,
            vec![
                SparseSpan::Hole(SparseEntry::new(0, 1024)),
                SparseSpan::Data(SparseEntry::new(1024, 512)),
                SparseSpan::Hole(SparseEntry::new(1536, 2560)),
                SparseSpan::Data(SparseEntry::new(4096, 1024)),
                SparseSpan::Hole(SparseEntry::new(5120, 3072)),
            ]
        );

        let covered: i64 = spans.iter().map(|s| s.length()).sum();
        assert_eq!(covered, size);
        assert!(spans[0].is_hole());
        assert!(spans[1].is_data());
        assert_eq!(spans[1].offset(), 1024);
        assert_eq!(spans[1].end(), Some(1536));
    }

    #[test]
    fn sparse_entry_helpers_and_equality_clone_semantics() {
        let a = SparseEntry::new(100, 50);
        let b = SparseEntry::new(150, 50);
        let c = SparseEntry::new(125, 50);
        let invalid = SparseEntry::new(i64::MAX, 10);

        assert!(a.is_valid());
        assert!(!a.is_empty());
        assert_eq!(a.end(), Some(150));
        assert!(a.within_size(150));
        assert!(!a.within_size(149));
        assert!(a.is_adjacent_to(b));
        assert!(!a.overlaps(b));
        assert!(a.overlaps(c));
        assert!(c.overlaps(a));
        assert!(!invalid.is_valid());
        assert!(!invalid.within_size(i64::MAX));
        assert!(!invalid.overlaps(a));

        let mut l1 = SparseList::new();
        l1.add_entry(0, 100, 1000);
        l1.add_entry(500, 100, 1000);
        let mut l2 = l1.clone();
        assert_eq!(l1, l2);

        assert_eq!(l1.reset(1000), 2);
        assert_eq!(l1.next_entry(), Some((0, 100)));
        // Equality ignores iteration cursor.
        assert_eq!(l1, l2);

        // Clone resets iteration cursor to 0.
        let mut l3 = l1.clone();
        assert_eq!(l3.next_entry(), Some((0, 100)));
        assert_eq!(l3.next_entry(), Some((500, 100)));

        l2.clear();
        assert_ne!(l1, l2);
        assert_eq!(l2.next_entry(), None);
    }
}
