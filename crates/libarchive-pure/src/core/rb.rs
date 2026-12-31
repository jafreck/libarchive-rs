//! BTree-backed ordered map and set helpers replacing the intrusive red-black
//! tree in `archive_rb.c` and `archive_rb.h`.
//!
//! Provides exact semantic equivalents for every `__archive_rb_tree_*` operation
//! (`insert_node`, `find_node`, `find_node_geq`, `find_node_leq`, `remove_node`,
//! `iterate` / min / max / next / prev) in 100% safe Rust.

use std::borrow::Borrow;
use std::collections::btree_map::{self, BTreeMap, Entry};
use std::ops::{Bound, RangeBounds};

/// Traversal direction mirroring `ARCHIVE_RB_DIR_LEFT` and `ARCHIVE_RB_DIR_RIGHT`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RbDirection {
    /// Towards smaller keys (`ARCHIVE_RB_DIR_LEFT` / min / prev).
    Left = 0,
    /// Towards larger keys (`ARCHIVE_RB_DIR_RIGHT` / max / next).
    Right = 1,
}

/// Safe `BTreeMap`-backed ordered tree providing the full `archive_rb` API.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RbTree<K, V> {
    inner: BTreeMap<K, V>,
}

/// Convenience alias emphasizing the ordered-map role.
pub type OrderedMap<K, V> = RbTree<K, V>;

impl<K, V> Default for RbTree<K, V> {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

impl<K, V> RbTree<K, V> {
    /// Create a new empty ordered tree (`__archive_rb_tree_init`).
    #[inline]
    pub const fn new() -> Self {
        Self {
            inner: BTreeMap::new(),
        }
    }

    /// Number of entries currently stored in the tree.
    #[inline]
    pub fn len(&self) -> usize {
        self.inner.len()
    }

    /// Returns `true` if the tree contains no entries.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }

    /// Remove all entries from the tree.
    #[inline]
    pub fn clear(&mut self) {
        self.inner.clear();
    }

    /// Iterate over all `(key, value)` pairs in ascending key order
    /// (`ARCHIVE_RB_TREE_FOREACH`).
    #[inline]
    pub fn iter(&self) -> btree_map::Iter<'_, K, V> {
        self.inner.iter()
    }

    /// Iterate mutably over all `(key, value)` pairs in ascending key order.
    #[inline]
    pub fn iter_mut(&mut self) -> btree_map::IterMut<'_, K, V> {
        self.inner.iter_mut()
    }

    /// Iterate over all `(key, value)` pairs in descending key order
    /// (`ARCHIVE_RB_TREE_FOREACH_REVERSE`).
    #[inline]
    pub fn iter_rev(&self) -> std::iter::Rev<btree_map::Iter<'_, K, V>> {
        self.inner.iter().rev()
    }

    /// Iterate over keys in ascending order.
    #[inline]
    pub fn keys(&self) -> btree_map::Keys<'_, K, V> {
        self.inner.keys()
    }

    /// Iterate over values in ascending key order.
    #[inline]
    pub fn values(&self) -> btree_map::Values<'_, K, V> {
        self.inner.values()
    }

    /// Iterate mutably over values in ascending key order.
    #[inline]
    pub fn values_mut(&mut self) -> btree_map::ValuesMut<'_, K, V> {
        self.inner.values_mut()
    }

    /// Access the underlying [`BTreeMap`].
    #[inline]
    pub const fn as_btree(&self) -> &BTreeMap<K, V> {
        &self.inner
    }

    /// Mutably access the underlying [`BTreeMap`].
    #[inline]
    pub fn as_btree_mut(&mut self) -> &mut BTreeMap<K, V> {
        &mut self.inner
    }

    /// Consume the tree and return the underlying [`BTreeMap`].
    #[inline]
    pub fn into_btree(self) -> BTreeMap<K, V> {
        self.inner
    }
}

impl<K: Ord, V> RbTree<K, V> {
    /// Insert `(key, value)` only if `key` is not already present, matching
    /// `__archive_rb_tree_insert_node` (returns `true` if inserted, `false` if
    /// duplicate and left unchanged).
    #[inline]
    pub fn insert_unique(&mut self, key: K, value: V) -> bool {
        match self.inner.entry(key) {
            Entry::Vacant(slot) => {
                slot.insert(value);
                true
            }
            Entry::Occupied(_) => false,
        }
    }

    /// Insert `(key, value)`, replacing and returning any previous value for `key`.
    #[inline]
    pub fn insert(&mut self, key: K, value: V) -> Option<V> {
        self.inner.insert(key, value)
    }

    /// Get the [`Entry`] API for `key`.
    #[inline]
    pub fn entry(&mut self, key: K) -> Entry<'_, K, V> {
        self.inner.entry(key)
    }

    /// Returns `true` if `key` exists in the tree.
    #[inline]
    pub fn contains_key<Q>(&self, key: &Q) -> bool
    where
        K: Borrow<Q>,
        Q: Ord + ?Sized,
    {
        self.inner.contains_key(key)
    }

    /// Find the value matching `key` (`__archive_rb_tree_find_node`).
    #[inline]
    pub fn find<Q>(&self, key: &Q) -> Option<&V>
    where
        K: Borrow<Q>,
        Q: Ord + ?Sized,
    {
        self.inner.get(key)
    }

    /// Find a mutable reference to the value matching `key`.
    #[inline]
    pub fn find_mut<Q>(&mut self, key: &Q) -> Option<&mut V>
    where
        K: Borrow<Q>,
        Q: Ord + ?Sized,
    {
        self.inner.get_mut(key)
    }

    /// Find the smallest entry with key `>= key` (`__archive_rb_tree_find_node_geq`).
    #[inline]
    pub fn find_geq<Q>(&self, key: &Q) -> Option<(&K, &V)>
    where
        K: Borrow<Q>,
        Q: Ord + ?Sized,
    {
        self.inner
            .range((Bound::Included(key), Bound::Unbounded))
            .next()
    }

    /// Find a mutable reference to the smallest entry with key `>= key`.
    #[inline]
    pub fn find_geq_mut<Q>(&mut self, key: &Q) -> Option<(&K, &mut V)>
    where
        K: Borrow<Q>,
        Q: Ord + ?Sized,
    {
        self.inner
            .range_mut((Bound::Included(key), Bound::Unbounded))
            .next()
    }

    /// Find the largest entry with key `<= key` (`__archive_rb_tree_find_node_leq`).
    #[inline]
    pub fn find_leq<Q>(&self, key: &Q) -> Option<(&K, &V)>
    where
        K: Borrow<Q>,
        Q: Ord + ?Sized,
    {
        self.inner
            .range((Bound::Unbounded, Bound::Included(key)))
            .next_back()
    }

    /// Find a mutable reference to the largest entry with key `<= key`.
    #[inline]
    pub fn find_leq_mut<Q>(&mut self, key: &Q) -> Option<(&K, &mut V)>
    where
        K: Borrow<Q>,
        Q: Ord + ?Sized,
    {
        self.inner
            .range_mut((Bound::Unbounded, Bound::Included(key)))
            .next_back()
    }

    /// Remove and return the value associated with `key` (`__archive_rb_tree_remove_node`).
    #[inline]
    pub fn remove<Q>(&mut self, key: &Q) -> Option<V>
    where
        K: Borrow<Q>,
        Q: Ord + ?Sized,
    {
        self.inner.remove(key)
    }

    /// Return the entry with the minimum key (`ARCHIVE_RB_TREE_MIN`).
    #[inline]
    pub fn min(&self) -> Option<(&K, &V)> {
        self.inner.first_key_value()
    }

    /// Return the entry with the maximum key (`ARCHIVE_RB_TREE_MAX`).
    #[inline]
    pub fn max(&self) -> Option<(&K, &V)> {
        self.inner.last_key_value()
    }

    /// Remove and return the entry with the minimum key.
    #[inline]
    pub fn pop_min(&mut self) -> Option<(K, V)> {
        self.inner.pop_first()
    }

    /// Remove and return the entry with the maximum key.
    #[inline]
    pub fn pop_max(&mut self) -> Option<(K, V)> {
        self.inner.pop_last()
    }

    /// Return the smallest entry strictly greater than `key` (`ARCHIVE_RB_TREE_NEXT`).
    #[inline]
    pub fn next<Q>(&self, key: &Q) -> Option<(&K, &V)>
    where
        K: Borrow<Q>,
        Q: Ord + ?Sized,
    {
        self.inner
            .range((Bound::Excluded(key), Bound::Unbounded))
            .next()
    }

    /// Return the largest entry strictly less than `key` (`ARCHIVE_RB_TREE_PREV`).
    #[inline]
    pub fn prev<Q>(&self, key: &Q) -> Option<(&K, &V)>
    where
        K: Borrow<Q>,
        Q: Ord + ?Sized,
    {
        self.inner
            .range((Bound::Unbounded, Bound::Excluded(key)))
            .next_back()
    }

    /// Unified directional stepper matching `__archive_rb_tree_iterate`:
    /// - `(None, Left)` -> minimum entry
    /// - `(None, Right)` -> maximum entry
    /// - `(Some(k), Right)` -> next entry (`> k`)
    /// - `(Some(k), Left)` -> previous entry (`< k`)
    #[inline]
    pub fn iterate<Q>(&self, current: Option<&Q>, direction: RbDirection) -> Option<(&K, &V)>
    where
        K: Borrow<Q>,
        Q: Ord + ?Sized,
    {
        match (current, direction) {
            (None, RbDirection::Left) => self.min(),
            (None, RbDirection::Right) => self.max(),
            (Some(k), RbDirection::Right) => self.next(k),
            (Some(k), RbDirection::Left) => self.prev(k),
        }
    }

    /// Return a double-ended iterator over a sub-range of entries.
    #[inline]
    pub fn range<Q, R>(&self, range: R) -> btree_map::Range<'_, K, V>
    where
        K: Borrow<Q>,
        Q: Ord + ?Sized,
        R: RangeBounds<Q>,
    {
        self.inner.range(range)
    }
}

impl<K: Ord, V> FromIterator<(K, V)> for RbTree<K, V> {
    fn from_iter<T: IntoIterator<Item = (K, V)>>(iter: T) -> Self {
        Self {
            inner: BTreeMap::from_iter(iter),
        }
    }
}

impl<K, V> IntoIterator for RbTree<K, V> {
    type Item = (K, V);
    type IntoIter = btree_map::IntoIter<K, V>;

    #[inline]
    fn into_iter(self) -> Self::IntoIter {
        self.inner.into_iter()
    }
}

impl<'a, K, V> IntoIterator for &'a RbTree<K, V> {
    type Item = (&'a K, &'a V);
    type IntoIter = btree_map::Iter<'a, K, V>;

    #[inline]
    fn into_iter(self) -> Self::IntoIter {
        self.inner.iter()
    }
}

impl<'a, K, V> IntoIterator for &'a mut RbTree<K, V> {
    type Item = (&'a K, &'a mut V);
    type IntoIter = btree_map::IterMut<'a, K, V>;

    #[inline]
    fn into_iter(self) -> Self::IntoIter {
        self.inner.iter_mut()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn insert_unique_find_geq_leq_and_remove() {
        let mut tree = RbTree::new();
        assert!(tree.is_empty());

        assert!(tree.insert_unique(20, "twenty"));
        assert!(tree.insert_unique(10, "ten"));
        assert!(tree.insert_unique(30, "thirty"));
        // Duplicate key must not overwrite existing value.
        assert!(!tree.insert_unique(20, "TWENTY"));
        assert_eq!(tree.find(&20), Some(&"twenty"));
        assert_eq!(tree.len(), 3);

        // GEQ queries
        assert_eq!(tree.find_geq(&5), Some((&10, &"ten")));
        assert_eq!(tree.find_geq(&10), Some((&10, &"ten")));
        assert_eq!(tree.find_geq(&15), Some((&20, &"twenty")));
        assert_eq!(tree.find_geq(&30), Some((&30, &"thirty")));
        assert_eq!(tree.find_geq(&31), None);

        // LEQ queries
        assert_eq!(tree.find_leq(&5), None);
        assert_eq!(tree.find_leq(&10), Some((&10, &"ten")));
        assert_eq!(tree.find_leq(&25), Some((&20, &"twenty")));
        assert_eq!(tree.find_leq(&30), Some((&30, &"thirty")));
        assert_eq!(tree.find_leq(&99), Some((&30, &"thirty")));

        // Remove
        assert_eq!(tree.remove(&20), Some("twenty"));
        assert_eq!(tree.remove(&20), None);
        assert_eq!(tree.find_geq(&15), Some((&30, &"thirty")));
        assert_eq!(tree.find_leq(&25), Some((&10, &"ten")));
    }

    #[test]
    fn iterate_matches_archive_rb_tree_iterate_semantics() {
        let mut tree = RbTree::new();
        for k in [50, 10, 40, 20, 30] {
            assert!(tree.insert_unique(k, k * 2));
        }

        // Forward traversal using iterate
        let mut forward = Vec::new();
        let mut cur = tree.iterate(None::<&i32>, RbDirection::Left);
        while let Some((&k, &v)) = cur {
            forward.push((k, v));
            cur = tree.iterate(Some(&k), RbDirection::Right);
        }
        assert_eq!(
            forward,
            vec![(10, 20), (20, 40), (30, 60), (40, 80), (50, 100)]
        );

        // Reverse traversal using iterate
        let mut backward = Vec::new();
        let mut cur = tree.iterate(None::<&i32>, RbDirection::Right);
        while let Some((&k, &v)) = cur {
            backward.push((k, v));
            cur = tree.iterate(Some(&k), RbDirection::Left);
        }
        assert_eq!(
            backward,
            vec![(50, 100), (40, 80), (30, 60), (20, 40), (10, 20)]
        );

        assert_eq!(tree.pop_min(), Some((10, 20)));
        assert_eq!(tree.pop_max(), Some((50, 100)));
        assert_eq!(tree.len(), 3);
    }
}
