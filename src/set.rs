//! Generic copy-on-write prefix set, parameterized over key type `K`.
//!
//! This module is not intended for direct use; import from `ipv4` or `ipv6`.

use crate::trie::{Arena, ArenaInner, NodeIdx, PrefixKey};

// ── MutableSet ────────────────────────────────────────────────────────────────────

/// A mutable prefix set.
///
/// Stores the minimal set of maximal disjoint prefixes that covers the same
/// addresses as the logical set (the "flat" invariant).
pub struct MutableSet<K: PrefixKey> {
    pub(crate) arena: Arena<K, ()>,
    pub(crate) root: Option<NodeIdx>,
}

impl<K: PrefixKey> MutableSet<K> {
    /// Creates a new empty `MutableSet`.
    pub fn new() -> Self {
        MutableSet {
            arena: Arena::new(Box::new(|_, _| true)),
            root: None,
        }
    }

    fn borrow_mut(&self) -> std::cell::RefMut<'_, ArenaInner<K, ()>> {
        self.arena.0.borrow_mut()
    }

    fn borrow(&self) -> std::cell::Ref<'_, ArenaInner<K, ()>> {
        self.arena.0.borrow()
    }

    /// Take an immutable snapshot. Future mutations do not affect the snapshot.
    pub fn set(&self) -> Set<K> {
        Set {
            arena: self.arena.clone_handle(),
            root: self.root,
        }
    }

    /// Create a `MutableSet` seeded from a `Set`.
    pub fn from_set(s: &Set<K>) -> Self {
        MutableSet {
            arena: s.arena.clone_handle(),
            root: s.root,
        }
    }

    /// Insert all prefixes from `other` (in-place union).
    pub fn insert(&mut self, other: &Set<K>) {
        let mut prefixes = Vec::new();
        other.walk_prefixes(|k| {
            prefixes.push(k);
            true
        });
        for key in prefixes {
            self.insert_prefix(key);
        }
    }

    /// Remove all prefixes in `other` from this set (in-place difference).
    pub fn remove(&mut self, other: &Set<K>) {
        let mut prefixes = Vec::new();
        other.walk_prefixes(|k| {
            prefixes.push(k);
            true
        });
        for key in prefixes {
            self.remove_prefix(key);
        }
    }

    /// Insert a single prefix (with flattening: removes any contained prefixes).
    pub fn insert_prefix(&mut self, key: K) {
        let root = self.root;
        let new_root = self.borrow_mut().set_insert_prefix(root, key);
        self.root = new_root;
    }

    /// Remove a single prefix and all more-specific prefixes that fall within it.
    pub fn remove_prefix(&mut self, key: K) {
        let root = self.root;
        let new_root = self.borrow_mut().set_remove_prefix(root, key);
        self.root = new_root;
    }

    pub fn is_empty(&self) -> bool {
        self.root.map_or(0, |i| self.borrow().get(i).size) == 0
    }

    /// Total number of IP addresses covered.
    pub fn num_addresses(&self) -> u128 {
        self.borrow().set_num_addresses(self.root)
    }

    /// Number of prefixes of `target_length` covered by this set.
    ///
    /// Returns `Err(LengthExceedsMax)` if `target_length > K::MAX_LEN`.
    /// Returns `Err(Overflow)` if the total count would not fit in a `u64`.
    pub fn count_prefixes(&self, target_length: u32) -> Result<u64, crate::CountPrefixesError> {
        if target_length > K::MAX_LEN {
            return Err(crate::CountPrefixesError::LengthExceedsMax {
                length: target_length,
                max: K::MAX_LEN,
            });
        }
        let mut count = 0u64;
        let mut overflow = false;
        self.walk_prefixes(|key| {
            match key.count_prefixes(target_length) {
                Ok(n) => match count.checked_add(n) {
                    Some(new) => count = new,
                    None => overflow = true,
                },
                Err(crate::CountPrefixesError::Overflow) => overflow = true,
                Err(_) => {}
            }
            !overflow
        });
        if overflow {
            Err(crate::CountPrefixesError::Overflow)
        } else {
            Ok(count)
        }
    }

    /// Returns true if this prefix is entirely covered by some prefix in the set.
    pub fn contains_prefix(&self, key: K) -> bool {
        self.borrow().match_prefix(self.root, key).is_some()
    }

    /// Returns true if every address in `other` is in this set.
    pub fn contains(&self, other: &Set<K>) -> bool {
        other.difference(&self.set()).is_empty()
    }

    /// Returns true if this set and `other` cover exactly the same addresses.
    pub fn equal(&self, other: &MutableSet<K>) -> bool {
        self.set().equal(&other.set())
    }

    /// Returns a new `Set` that is the union of this set and `other`.
    pub fn union(&self, other: &Set<K>) -> Set<K> {
        self.set().union(other)
    }

    /// Returns a new `Set` with addresses in both this set and `other`.
    pub fn intersection(&self, other: &Set<K>) -> Set<K> {
        self.set().intersection(other)
    }

    /// Returns a new `Set` with addresses in this set but not in `other`.
    pub fn difference(&self, other: &Set<K>) -> Set<K> {
        self.set().difference(other)
    }

    /// Walk all stored prefixes in lexicographic order.
    /// Returns false if the callback stopped iteration early.
    pub fn walk_prefixes(&self, mut callback: impl FnMut(K) -> bool) -> bool {
        self.borrow().set_walk(self.root, &mut callback)
    }

    #[cfg(test)]
    pub fn is_valid(&self) -> bool {
        self.borrow().set_is_valid(self.root)
    }
}

impl<K: PrefixKey> Default for MutableSet<K> {
    fn default() -> Self {
        Self::new()
    }
}

// ── Set ───────────────────────────────────────────────────────────────────────

/// An immutable snapshot of a prefix set.
pub struct Set<K: PrefixKey> {
    pub(crate) arena: Arena<K, ()>,
    pub(crate) root: Option<NodeIdx>,
}

impl<K: PrefixKey> Set<K> {
    /// Creates a new empty `Set`.
    pub fn new() -> Self {
        Set {
            arena: Arena::new(Box::new(|_, _| true)),
            root: None,
        }
    }

    /// Creates a set containing exactly one prefix.
    pub fn from_prefix(key: K) -> Self {
        let mut s = MutableSet::new();
        s.insert_prefix(key);
        s.set()
    }

    fn borrow(&self) -> std::cell::Ref<'_, ArenaInner<K, ()>> {
        self.arena.0.borrow()
    }

    /// Creates a mutable copy of this set, sharing the arena.
    pub fn set_mut(&self) -> MutableSet<K> {
        MutableSet::from_set(self)
    }

    /// Build a new set by applying `builder` to a mutable clone of this set.
    /// If `builder` returns `false`, the original set is returned unchanged.
    pub fn build(&self, builder: impl FnOnce(&mut MutableSet<K>) -> bool) -> Self {
        let mut s = self.set_mut();
        if builder(&mut s) {
            s.set()
        } else {
            self.clone_ref()
        }
    }

    fn clone_ref(&self) -> Self {
        Set {
            arena: self.arena.clone_handle(),
            root: self.root,
        }
    }

    pub fn is_empty(&self) -> bool {
        self.root.map_or(0, |i| self.borrow().get(i).size) == 0
    }

    /// Total number of IP addresses covered.
    pub fn num_addresses(&self) -> u128 {
        self.borrow().set_num_addresses(self.root)
    }

    /// Number of prefixes of `target_length` covered by this set.
    ///
    /// Returns `Err(LengthExceedsMax)` if `target_length > K::MAX_LEN`.
    /// Returns `Err(Overflow)` if the total count would not fit in a `u64`.
    pub fn count_prefixes(&self, target_length: u32) -> Result<u64, crate::CountPrefixesError> {
        if target_length > K::MAX_LEN {
            return Err(crate::CountPrefixesError::LengthExceedsMax {
                length: target_length,
                max: K::MAX_LEN,
            });
        }
        let mut count = 0u64;
        let mut overflow = false;
        self.walk_prefixes(|key| {
            match key.count_prefixes(target_length) {
                Ok(n) => match count.checked_add(n) {
                    Some(new) => count = new,
                    None => overflow = true,
                },
                Err(crate::CountPrefixesError::Overflow) => overflow = true,
                Err(_) => {}
            }
            !overflow
        });
        if overflow {
            Err(crate::CountPrefixesError::Overflow)
        } else {
            Ok(count)
        }
    }

    /// Returns true if this prefix is entirely covered by some prefix in the set.
    pub fn contains_prefix(&self, key: K) -> bool {
        self.borrow().match_prefix(self.root, key).is_some()
    }

    /// Returns true if every address in `other` is in this set.
    pub fn contains(&self, other: &Set<K>) -> bool {
        other.difference(self).is_empty()
    }

    /// Returns true if this set and `other` cover exactly the same addresses.
    pub fn equal(&self, other: &Set<K>) -> bool {
        // Walk both in order and compare the sorted prefix lists.
        let mut a = Vec::new();
        self.walk_prefixes(|k| {
            a.push(k);
            true
        });
        let mut b = Vec::new();
        other.walk_prefixes(|k| {
            b.push(k);
            true
        });
        a == b
    }

    /// Returns a new `Set` that is the union of this set and `other`.
    pub fn union(&self, other: &Set<K>) -> Set<K> {
        let mut result = self.set_mut();
        let mut prefixes = Vec::new();
        other.walk_prefixes(|k| {
            prefixes.push(k);
            true
        });
        for key in prefixes {
            result.insert_prefix(key);
        }
        result.set()
    }

    /// Returns a new `Set` with addresses in both this set and `other`.
    pub fn intersection(&self, other: &Set<K>) -> Set<K> {
        // A ∩ B  =  A - (A - B)
        let a_minus_b = self.difference(other);
        self.difference(&a_minus_b)
    }

    /// Returns a new `Set` with addresses in this set but not in `other`.
    pub fn difference(&self, other: &Set<K>) -> Set<K> {
        let mut result = self.set_mut();
        let mut prefixes = Vec::new();
        other.walk_prefixes(|k| {
            prefixes.push(k);
            true
        });
        for key in prefixes {
            result.remove_prefix(key);
        }
        result.set()
    }

    /// Walk all stored prefixes in lexicographic order.
    /// Returns false if the callback stopped iteration early.
    pub fn walk_prefixes(&self, mut callback: impl FnMut(K) -> bool) -> bool {
        self.borrow().set_walk(self.root, &mut callback)
    }

    #[cfg(test)]
    pub fn is_valid(&self) -> bool {
        self.borrow().set_is_valid(self.root)
    }
}

impl<K: PrefixKey> Default for Set<K> {
    fn default() -> Self {
        Self::new()
    }
}
