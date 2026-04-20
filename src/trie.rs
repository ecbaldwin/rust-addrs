//! Arena-allocated copy-on-write Patricia trie, generic over a prefix key type.
//!
//! All nodes live in a single `Vec` inside `ArenaInner`. Nodes are never
//! modified after they are pushed; mutations allocate a fresh node.
//! `NodeIdx` is `NonZeroU32`, so `Option<NodeIdx>` is the same size as a
//! plain `u32` thanks to the niche optimization.

use std::cell::RefCell;
use std::num::NonZeroU32;
use std::rc::Rc;

// ── CountPrefixesError ───────────────────────────────────────────────────────

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum CountPrefixesError {
    #[error("length {length} exceeds maximum {max}")]
    LengthExceedsMax { length: u32, max: u32 },
    #[error("count overflows u64")]
    Overflow,
}

// ── PrefixKey trait ──────────────────────────────────────────────────────────

/// Result of comparing two prefix keys.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum CompareResult {
    Same,
    /// `a` contains `b` (b is longer / more specific).
    Contains,
    /// `a` is contained by `b` (b is shorter / less specific).
    IsContained,
    Disjoint,
}

/// A key type for use in a Patricia trie.
///
/// Both `ipv4::Prefix` and `ipv6::Prefix` implement this.
pub trait PrefixKey: Copy + Clone + PartialEq + Eq + std::fmt::Debug {
    /// Number of significant bits in this key.
    fn length(self) -> u32;

    /// Return a copy of this key with all bits after `bits` zeroed and
    /// `length` set to `bits`.
    fn truncate(self, bits: u32) -> Self;

    /// Check whether `shorter` is a prefix of `longer`.
    ///
    /// Precondition: `shorter.length() <= longer.length()`
    ///
    /// Returns `(matches, exact, common, child)`:
    /// - `matches`: all bits in `shorter` match the corresponding bits in `longer`
    /// - `exact`: `matches` is true and the lengths are equal
    /// - `common`: number of leading bits in common
    /// - `child`: routing direction (0 or 1) of the first differing bit in `longer`
    fn contains_key(shorter: Self, longer: Self) -> (bool, bool, u32, usize);

    /// Split into two sub-prefixes of length()+1 that together cover this prefix.
    /// Panics if length() equals the type's maximum bit width.
    fn halves(self) -> (Self, Self);

    /// Maximum prefix length for this key type (32 for IPv4, 128 for IPv6).
    const MAX_LEN: u32;

    /// Returns the number of prefixes of `target_length` contained in this prefix.
    ///
    /// Returns `Err(LengthExceedsMax)` if `target_length > Self::MAX_LEN`.
    /// Returns `Err(Overflow)` if the count would not fit in a `u64`.
    /// Returns `Ok(0)` if `target_length < self.length()`.
    fn count_prefixes(self, target_length: u32) -> Result<u64, CountPrefixesError> {
        if target_length > Self::MAX_LEN {
            return Err(CountPrefixesError::LengthExceedsMax {
                length: target_length,
                max: Self::MAX_LEN,
            });
        }
        if target_length < self.length() {
            return Ok(0);
        }
        let shift = target_length - self.length();
        if shift >= 64 {
            return Err(CountPrefixesError::Overflow);
        }
        Ok(1u64 << shift)
    }

    /// Total number of IP addresses covered by this prefix.
    fn num_addresses(self) -> u128 {
        let shift = Self::MAX_LEN - self.length();
        if shift >= 128 {
            u128::MAX
        } else {
            1u128 << shift
        }
    }

    /// Compare two keys.
    ///
    /// Returns `(result, reversed, common, child)`:
    /// - `reversed`: `b` is the shorter key
    /// - `common`: number of leading bits in common
    /// - `child`: routing direction of the longer key's first differing bit
    fn compare_keys(a: Self, b: Self) -> (CompareResult, bool, u32, usize) {
        let reversed = b.length() < a.length();
        let (a_match, b_match, common, child) = if reversed {
            let (bm, am, c, ch) = Self::contains_key(b, a);
            (am, bm, c, ch)
        } else {
            Self::contains_key(a, b)
        };
        let result = match (a_match, b_match) {
            (true, true) => CompareResult::Same,
            (true, false) => CompareResult::Contains,
            (false, true) => CompareResult::IsContained,
            (false, false) => CompareResult::Disjoint,
        };
        (result, reversed, common, child)
    }
}

// ── NodeIdx ──────────────────────────────────────────────────────────────────

/// An index into the arena. Uses `NonZeroU32` so `Option<NodeIdx>` stays 4 bytes.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct NodeIdx(NonZeroU32);

impl NodeIdx {
    fn new(idx: usize) -> Self {
        // Arena indices start at 0; add 1 to stay nonzero.
        NodeIdx(NonZeroU32::new((idx + 1) as u32).expect("arena index overflow"))
    }

    pub fn as_usize(self) -> usize {
        (self.0.get() - 1) as usize
    }
}

// ── TrieNode ─────────────────────────────────────────────────────────────────

#[derive(Clone, Debug)]
pub struct TrieNode<K, T> {
    pub key: K,
    pub data: Option<T>,
    pub is_active: bool,
    pub size: u32,
    pub h: u16,
    pub children: [Option<NodeIdx>; 2],
}

// ── ArenaInner ────────────────────────────────────────────────────────────────

pub type Comparator<T> = Box<dyn Fn(&T, &T) -> bool>;

pub struct ArenaInner<K, T> {
    nodes: Vec<TrieNode<K, T>>,
    pub eq: Comparator<T>,
}

impl<K: PrefixKey, T: Clone> ArenaInner<K, T> {
    pub fn new(eq: Comparator<T>) -> Self {
        ArenaInner {
            nodes: Vec::new(),
            eq,
        }
    }

    pub fn get(&self, idx: NodeIdx) -> &TrieNode<K, T> {
        &self.nodes[idx.as_usize()]
    }

    fn push(&mut self, node: TrieNode<K, T>) -> NodeIdx {
        let idx = self.nodes.len();
        self.nodes.push(node);
        NodeIdx::new(idx)
    }

    fn recompute_stats(&self, node: &mut TrieNode<K, T>) {
        let left_size = node.children[0].map_or(0, |i| self.get(i).size);
        let right_size = node.children[1].map_or(0, |i| self.get(i).size);
        let left_h = node.children[0].map_or(0, |i| self.get(i).h);
        let right_h = node.children[1].map_or(0, |i| self.get(i).h);
        node.size = left_size + right_size + if node.is_active { 1 } else { 0 };
        node.h = 1 + left_h.max(right_h);
    }

    /// Clone the node at `src`, apply `mutator`, recompute stats, push as new node.
    fn copy_mutate(&mut self, src: NodeIdx, mutator: impl FnOnce(&mut TrieNode<K, T>)) -> NodeIdx {
        let mut node = self.nodes[src.as_usize()].clone();
        mutator(&mut node);
        self.recompute_stats(&mut node);
        self.push(node)
    }

    fn push_with_stats(&mut self, mut node: TrieNode<K, T>) -> NodeIdx {
        self.recompute_stats(&mut node);
        self.push(node)
    }

    // ── trie operations ──────────────────────────────────────────────────────

    pub fn insert(
        &mut self,
        root: Option<NodeIdx>,
        key: K,
        data: T,
        opts: InsertOpts,
    ) -> Result<Option<NodeIdx>, InsertError> {
        match root {
            None => {
                if !opts.insert {
                    return Err(InsertError::NotFound);
                }
                let node = TrieNode {
                    key,
                    data: Some(data),
                    is_active: true,
                    size: 1,
                    h: 1,
                    children: [None, None],
                };
                Ok(Some(self.push(node)))
            }
            Some(me_idx) => self.insert_at(me_idx, key, data, opts),
        }
    }

    fn insert_at(
        &mut self,
        me_idx: NodeIdx,
        key: K,
        data: T,
        opts: InsertOpts,
    ) -> Result<Option<NodeIdx>, InsertError> {
        let me_key = self.get(me_idx).key;
        let (result, reversed, common, child) = K::compare_keys(me_key, key);

        match result {
            CompareResult::Same => {
                let me_active = self.get(me_idx).is_active;
                if me_active && !opts.update {
                    return Err(InsertError::AlreadyExists);
                }
                if !me_active && !opts.insert {
                    return Err(InsertError::NotFound);
                }
                // If updating and old == new, keep old data pointer.
                let final_data = if me_active && opts.update {
                    if let Some(old) = self.get(me_idx).data.clone() {
                        if (self.eq)(&old, &data) {
                            old
                        } else {
                            data
                        }
                    } else {
                        data
                    }
                } else {
                    data
                };
                let me_children = self.get(me_idx).children;
                let node = TrieNode {
                    key,
                    data: Some(final_data),
                    is_active: true,
                    size: 0,
                    h: 0,
                    children: me_children,
                };
                Ok(Some(self.push_with_stats(node)))
            }

            CompareResult::Contains => {
                // me contains new key → recurse into child
                let child_root = self.get(me_idx).children[child];
                let new_child = self.insert(child_root, key, data, opts)?;
                let new_me = self.copy_mutate(me_idx, |n| {
                    n.children[child] = new_child;
                });
                Ok(Some(new_me))
            }

            CompareResult::IsContained => {
                // New key contains me → new node becomes parent of me
                if !opts.insert {
                    return Err(InsertError::NotFound);
                }
                let node = TrieNode {
                    key,
                    data: Some(data),
                    is_active: true,
                    size: 0,
                    h: 0,
                    children: {
                        let mut ch = [None, None];
                        ch[child] = Some(me_idx);
                        ch
                    },
                };
                Ok(Some(self.push_with_stats(node)))
            }

            CompareResult::Disjoint => {
                // Keys are disjoint → create inactive intermediate parent
                if !opts.insert {
                    return Err(InsertError::NotFound);
                }
                let new_leaf = TrieNode {
                    key,
                    data: Some(data),
                    is_active: true,
                    size: 1,
                    h: 1,
                    children: [None, None],
                };
                let new_leaf_idx = self.push(new_leaf);

                // `child` is the slot for the key that won the routing comparison
                // with respect to the intermediate node's prefix.
                // `reversed` means b (the new key) was treated as shorter in
                // `compare_keys`, so XOR with reversed to get the right assignment.
                let new_goes_right = (child == 1) != reversed;
                let (left, right) = if new_goes_right {
                    (Some(me_idx), Some(new_leaf_idx))
                } else {
                    (Some(new_leaf_idx), Some(me_idx))
                };

                let intermediate_key = me_key.truncate(common);
                let left_size = left.map_or(0, |i| self.get(i).size);
                let right_size = right.map_or(0, |i| self.get(i).size);
                let left_h = left.map_or(0, |i| self.get(i).h);
                let right_h = right.map_or(0, |i| self.get(i).h);

                let parent = TrieNode {
                    key: intermediate_key,
                    data: None,
                    is_active: false,
                    size: left_size + right_size,
                    h: 1 + left_h.max(right_h),
                    children: [left, right],
                };
                Ok(Some(self.push(parent)))
            }
        }
    }

    pub fn delete(
        &mut self,
        root: Option<NodeIdx>,
        key: K,
    ) -> Result<Option<NodeIdx>, DeleteError> {
        match root {
            None => Err(DeleteError::NotFound),
            Some(me_idx) => self.delete_at(me_idx, key),
        }
    }

    fn delete_at(&mut self, me_idx: NodeIdx, key: K) -> Result<Option<NodeIdx>, DeleteError> {
        let me_key = self.get(me_idx).key;
        let (result, _reversed, _common, child) = K::compare_keys(me_key, key);

        match result {
            CompareResult::Same => {
                if !self.get(me_idx).is_active {
                    return Err(DeleteError::NotFound);
                }
                let [left, right] = self.get(me_idx).children;
                match (left, right) {
                    (None, r) => Ok(r),
                    (l, None) => Ok(l),
                    _ => {
                        // Both children exist; keep as inactive node.
                        let new_me = self.copy_mutate(me_idx, |n| {
                            n.is_active = false;
                            n.data = None;
                        });
                        Ok(Some(new_me))
                    }
                }
            }

            CompareResult::Contains => {
                let child_root = self.get(me_idx).children[child];
                let new_child = self.delete(child_root, key)?;

                let me_active = self.get(me_idx).is_active;
                if new_child.is_none() && !me_active {
                    // Promote the other child.
                    return Ok(self.get(me_idx).children[1 - child]);
                }

                let new_me = self.copy_mutate(me_idx, |n| {
                    n.children[child] = new_child;
                });
                Ok(Some(new_me))
            }

            CompareResult::IsContained | CompareResult::Disjoint => Err(DeleteError::NotFound),
        }
    }

    /// Longest-prefix match: the most specific stored prefix that contains `key`.
    pub fn match_prefix(&self, root: Option<NodeIdx>, key: K) -> Option<NodeIdx> {
        let me_idx = root?;
        let me_key = self.get(me_idx).key;

        if key.length() < me_key.length() {
            return None;
        }

        let (matches, exact, _, child) = K::contains_key(me_key, key);
        if !matches {
            return None;
        }

        if !exact {
            if let Some(better) = self.match_prefix(self.get(me_idx).children[child], key) {
                return Some(better);
            }
        }

        if self.get(me_idx).is_active {
            Some(me_idx)
        } else {
            None
        }
    }

    /// Exact match.
    pub fn exact_match(&self, root: Option<NodeIdx>, key: K) -> Option<NodeIdx> {
        let me_idx = root?;
        let me_key = self.get(me_idx).key;

        if key.length() < me_key.length() {
            return None;
        }

        let (matches, exact, _, child) = K::contains_key(me_key, key);
        if !matches {
            return None;
        }
        if exact {
            if self.get(me_idx).is_active {
                Some(me_idx)
            } else {
                None
            }
        } else {
            self.exact_match(self.get(me_idx).children[child], key)
        }
    }

    /// Walk the trie in lexicographic order (pre-order: parent before children,
    /// left before right). Returns `false` if the callback stopped early.
    pub fn walk<F>(&self, root: Option<NodeIdx>, callback: &mut F) -> bool
    where
        F: FnMut(K, &T) -> bool,
    {
        let me_idx = match root {
            None => return true,
            Some(i) => i,
        };
        let node = self.get(me_idx);
        let key = node.key;
        let is_active = node.is_active;
        let [left, right] = node.children;

        if is_active {
            if let Some(data) = node.data.as_ref() {
                if !callback(key, data) {
                    return false;
                }
            }
        }

        if !self.walk(left, callback) {
            return false;
        }
        self.walk(right, callback)
    }

    /// Map all values (T → T) through `mapper`, returning a new root.
    pub fn map<F>(&mut self, root: Option<NodeIdx>, mapper: &F) -> Option<NodeIdx>
    where
        F: Fn(K, &T) -> T,
    {
        let me_idx = root?;
        let key = self.get(me_idx).key;
        let is_active = self.get(me_idx).is_active;
        let old_data = self.get(me_idx).data.clone();
        let [left, right] = self.get(me_idx).children;

        let new_left = self.map(left, mapper);
        let new_right = self.map(right, mapper);

        let new_data: Option<T> = if is_active {
            old_data.as_ref().map(|d| mapper(key, d))
        } else {
            None
        };

        let data_same = match (&old_data, &new_data) {
            (Some(old), Some(new)) => (self.eq)(old, new),
            (None, None) => true,
            _ => false,
        };

        if data_same && new_left == left && new_right == right {
            return Some(me_idx);
        }

        let mut node = self.get(me_idx).clone();
        node.data = new_data;
        node.children = [new_left, new_right];
        self.recompute_stats(&mut node);
        Some(self.push(node))
    }

    // ── validation ───────────────────────────────────────────────────────────

    #[cfg(test)]
    pub fn is_valid(&self, root: Option<NodeIdx>) -> bool {
        self.is_valid_at(root, 0)
    }

    #[cfg(test)]
    fn is_valid_at(&self, root: Option<NodeIdx>, min_len: u32) -> bool {
        let me_idx = match root {
            None => return true,
            Some(i) => i,
        };
        let node = self.get(me_idx);
        let [left, right] = node.children;

        if !node.is_active && (left.is_none() || right.is_none()) {
            return false;
        }

        let expected_size = left.map_or(0, |i| self.get(i).size)
            + right.map_or(0, |i| self.get(i).size)
            + if node.is_active { 1 } else { 0 };
        if node.size != expected_size {
            return false;
        }

        let left_h = left.map_or(0, |i| self.get(i).h);
        let right_h = right.map_or(0, |i| self.get(i).h);
        if node.h != 1 + left_h.max(right_h) {
            return false;
        }

        if node.key.length() < min_len {
            return false;
        }

        self.is_valid_at(left, node.key.length() + 1)
            && self.is_valid_at(right, node.key.length() + 1)
    }
}

// ── Set operations ────────────────────────────────────────────────────────────
//
// Sets store prefixes as active leaf nodes with data=None. No active node has
// children ("flat" invariant). Inactive nodes are always internal trie structure.

impl<K: PrefixKey, T: Clone> ArenaInner<K, T> {
    pub(crate) fn set_make_leaf(&mut self, key: K) -> NodeIdx {
        self.push(TrieNode {
            key,
            data: None,
            is_active: true,
            size: 1,
            h: 1,
            children: [None, None],
        })
    }

    fn set_make_internal(
        &mut self,
        key: K,
        left: Option<NodeIdx>,
        right: Option<NodeIdx>,
    ) -> NodeIdx {
        let mut node = TrieNode {
            key,
            data: None,
            is_active: false,
            size: 0,
            h: 0,
            children: [left, right],
        };
        self.recompute_stats(&mut node);
        self.push(node)
    }

    /// Flattened union of two set tries.
    pub fn set_union(&mut self, a: Option<NodeIdx>, b: Option<NodeIdx>) -> Option<NodeIdx> {
        let a_idx = match a {
            None => return b,
            Some(i) => i,
        };
        let b_idx = match b {
            None => return a,
            Some(i) => i,
        };
        if a_idx == b_idx {
            return a;
        }

        let a_key = self.get(a_idx).key;
        let a_active = self.get(a_idx).is_active;
        let a_children = self.get(a_idx).children;
        let b_key = self.get(b_idx).key;
        let b_active = self.get(b_idx).is_active;
        let b_children = self.get(b_idx).children;
        let (result, reversed, common, child) = K::compare_keys(a_key, b_key);

        match result {
            CompareResult::Same => {
                if a_active {
                    return Some(a_idx);
                }
                if b_active {
                    return Some(b_idx);
                }
                let [a_left, a_right] = a_children;
                let [b_left, b_right] = b_children;
                let new_left = self.set_union(a_left, b_left);
                let new_right = self.set_union(a_right, b_right);
                if new_left == a_left && new_right == a_right {
                    return Some(a_idx);
                }
                Some(self.set_make_internal(a_key, new_left, new_right))
            }
            CompareResult::Contains => {
                // a contains b; b goes into child side of a
                if a_active {
                    return Some(a_idx);
                }
                let [a_left, a_right] = a_children;
                let (new_left, new_right) = if child == 1 {
                    (a_left, self.set_union(a_right, Some(b_idx)))
                } else {
                    (self.set_union(a_left, Some(b_idx)), a_right)
                };
                Some(self.set_make_internal(a_key, new_left, new_right))
            }
            CompareResult::IsContained => {
                // b contains a; a goes into child side of b
                if b_active {
                    return Some(b_idx);
                }
                let [b_left, b_right] = b_children;
                let (new_left, new_right) = if child == 1 {
                    (b_left, self.set_union(b_right, Some(a_idx)))
                } else {
                    (self.set_union(b_left, Some(a_idx)), b_right)
                };
                Some(self.set_make_internal(b_key, new_left, new_right))
            }
            CompareResult::Disjoint => {
                // Create a new inactive parent; b goes right iff (child==1) XOR reversed
                let b_goes_right = (child == 1) != reversed;
                let (left, right) = if b_goes_right {
                    (Some(a_idx), Some(b_idx))
                } else {
                    (Some(b_idx), Some(a_idx))
                };
                let common_key = a_key.truncate(common);
                Some(self.set_make_internal(common_key, left, right))
            }
        }
    }

    /// Flattened intersection of two set tries.
    pub fn set_intersect(&mut self, a: Option<NodeIdx>, b: Option<NodeIdx>) -> Option<NodeIdx> {
        let a_idx = match a {
            None => return None,
            Some(i) => i,
        };
        let b_idx = match b {
            None => return None,
            Some(i) => i,
        };

        let a_key = self.get(a_idx).key;
        let a_active = self.get(a_idx).is_active;
        let a_children = self.get(a_idx).children;
        let b_key = self.get(b_idx).key;
        let b_active = self.get(b_idx).is_active;
        let b_children = self.get(b_idx).children;
        let (result, reversed, _, _) = K::compare_keys(a_key, b_key);

        if result == CompareResult::Disjoint {
            return None;
        }

        if !a_active {
            let [a_left, a_right] = a_children;
            let li = self.set_intersect(a_left, b);
            let ri = self.set_intersect(a_right, b);
            return self.set_union(li, ri);
        }
        if !b_active {
            let [b_left, b_right] = b_children;
            let li = self.set_intersect(a, b_left);
            let ri = self.set_intersect(a, b_right);
            return self.set_union(li, ri);
        }
        // Both active — return the more specific (longer) prefix.
        // reversed=true means b.length < a.length, so a is more specific.
        if reversed {
            Some(a_idx)
        } else {
            Some(b_idx)
        }
    }

    /// Flattened difference: a minus b.
    pub fn set_difference(&mut self, a: Option<NodeIdx>, b: Option<NodeIdx>) -> Option<NodeIdx> {
        let a_idx = match a {
            None => return None,
            Some(i) => i,
        };
        let b_idx = match b {
            None => return a,
            Some(i) => i,
        };

        let a_key = self.get(a_idx).key;
        let a_active = self.get(a_idx).is_active;
        let a_children = self.get(a_idx).children;
        let b_key = self.get(b_idx).key;
        let b_active = self.get(b_idx).is_active;
        let b_children = self.get(b_idx).children;
        let (result, _reversed, _common, child) = K::compare_keys(a_key, b_key);

        match result {
            CompareResult::IsContained => {
                // b contains a: if b is active it covers all of a
                if b_active {
                    return None;
                }
                let b_child = b_children[child];
                self.set_difference(a, b_child)
            }
            CompareResult::Disjoint => Some(a_idx),
            _ => {
                // Same or Contains (a == b or a contains b)
                if !a_active {
                    let [a_left, a_right] = a_children;
                    let new_left = self.set_difference(a_left, b);
                    let new_right = self.set_difference(a_right, b);
                    if new_left == a_left && new_right == a_right {
                        return Some(a_idx);
                    }
                    self.set_union(new_left, new_right)
                } else {
                    // a is active — split into halves then recurse
                    let (hl_key, hr_key) = a_key.halves();
                    if result == CompareResult::Same {
                        if b_active {
                            return None;
                        }
                        let [b_left, b_right] = b_children;
                        let hl = self.set_make_leaf(hl_key);
                        let hr = self.set_make_leaf(hr_key);
                        let dl = self.set_difference(Some(hl), b_left);
                        let dr = self.set_difference(Some(hr), b_right);
                        self.set_union(dl, dr)
                    } else {
                        // Contains: a contains b; child is the side b falls into
                        let hl = self.set_make_leaf(hl_key);
                        let hr = self.set_make_leaf(hr_key);
                        let halves = [hl, hr];
                        let whole = Some(halves[(child + 1) % 2]);
                        let partial = self.set_difference(Some(halves[child]), b);
                        self.set_union(whole, partial)
                    }
                }
            }
        }
    }

    /// Insert a single prefix into a set trie (union with a leaf).
    pub fn set_insert_prefix(&mut self, root: Option<NodeIdx>, key: K) -> Option<NodeIdx> {
        let leaf = self.set_make_leaf(key);
        self.set_union(root, Some(leaf))
    }

    /// Remove a single prefix (and all more-specific prefixes) from a set trie.
    pub fn set_remove_prefix(&mut self, root: Option<NodeIdx>, key: K) -> Option<NodeIdx> {
        let leaf = self.set_make_leaf(key);
        self.set_difference(root, Some(leaf))
    }

    /// Walk active nodes in lexicographic order.
    pub fn set_walk<F>(&self, root: Option<NodeIdx>, callback: &mut F) -> bool
    where
        F: FnMut(K) -> bool,
    {
        let me_idx = match root {
            None => return true,
            Some(i) => i,
        };
        let key = self.get(me_idx).key;
        let is_active = self.get(me_idx).is_active;
        let [left, right] = self.get(me_idx).children;
        if is_active && !callback(key) {
            return false;
        }
        if !self.set_walk(left, callback) {
            return false;
        }
        self.set_walk(right, callback)
    }

    /// Total addresses covered by active nodes.
    pub fn set_num_addresses(&self, root: Option<NodeIdx>) -> u128 {
        let me_idx = match root {
            None => return 0,
            Some(i) => i,
        };
        let key = self.get(me_idx).key;
        let is_active = self.get(me_idx).is_active;
        let [left, right] = self.get(me_idx).children;
        if is_active {
            key.num_addresses()
        } else {
            self.set_num_addresses(left) + self.set_num_addresses(right)
        }
    }

    /// Structural equality of two set tries.
    pub fn set_equal(&self, a: Option<NodeIdx>, b: Option<NodeIdx>) -> bool {
        match (a, b) {
            (None, None) => true,
            (None, Some(_)) | (Some(_), None) => false,
            (Some(ai), Some(bi)) => {
                let a_key = self.get(ai).key;
                let a_active = self.get(ai).is_active;
                let a_ch = self.get(ai).children;
                let b_key = self.get(bi).key;
                let b_active = self.get(bi).is_active;
                let b_ch = self.get(bi).children;
                a_key == b_key
                    && a_active == b_active
                    && self.set_equal(a_ch[0], b_ch[0])
                    && self.set_equal(a_ch[1], b_ch[1])
            }
        }
    }

    #[cfg(test)]
    pub fn set_is_valid(&self, root: Option<NodeIdx>) -> bool {
        self.is_valid(root) && self.set_is_flat(root)
    }

    #[cfg(test)]
    fn set_is_flat(&self, root: Option<NodeIdx>) -> bool {
        let me_idx = match root {
            None => return true,
            Some(i) => i,
        };
        let is_active = self.get(me_idx).is_active;
        let [left, right] = self.get(me_idx).children;
        if is_active {
            left.is_none() && right.is_none()
        } else {
            self.set_is_flat(left) && self.set_is_flat(right)
        }
    }
}

// ── Arena shared handle ───────────────────────────────────────────────────────

pub struct Arena<K, T>(pub Rc<RefCell<ArenaInner<K, T>>>);

impl<K: PrefixKey, T: Clone> Arena<K, T> {
    pub fn new(eq: Comparator<T>) -> Self {
        Arena(Rc::new(RefCell::new(ArenaInner::new(eq))))
    }

    pub fn clone_handle(&self) -> Self {
        Arena(Rc::clone(&self.0))
    }
}

// ── Error types ───────────────────────────────────────────────────────────────

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum InsertError {
    #[error("a node with that key already exists")]
    AlreadyExists,
    #[error("the key doesn't exist to update")]
    NotFound,
}

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum DeleteError {
    #[error("key not found")]
    NotFound,
}

pub struct InsertOpts {
    pub insert: bool,
    pub update: bool,
}
