//! Generic copy-on-write prefix table, parameterized over key type `K`.
//!
//! This module is not intended for direct use; import from `ipv4` or `ipv6`.

use crate::trie::{Arena, ArenaInner, DeleteError, InsertError, InsertOpts, NodeIdx, PrefixKey};

// ── MutableTable ──────────────────────────────────────────────────────────────────

/// A mutable prefix table mapping `K` → `T`.
///
/// Mutations are copy-on-write: unchanged subtrees are shared between snapshots.
pub struct MutableTable<K: PrefixKey, T: Clone> {
    pub(crate) arena: Arena<K, T>,
    pub(crate) root: Option<NodeIdx>,
}

impl<K: PrefixKey, T: Clone + PartialEq> MutableTable<K, T> {
    pub fn new() -> Self {
        MutableTable {
            arena: Arena::new(Box::new(|a: &T, b: &T| a == b)),
            root: None,
        }
    }
}

impl<K: PrefixKey, T: Clone + PartialEq + Default> Default for MutableTable<K, T> {
    fn default() -> Self {
        MutableTable::new()
    }
}

impl<K: PrefixKey, T: Clone> MutableTable<K, T> {
    pub fn with_comparator(eq: impl Fn(&T, &T) -> bool + 'static) -> Self {
        MutableTable {
            arena: Arena::new(Box::new(eq)),
            root: None,
        }
    }

    fn borrow_mut(&self) -> std::cell::RefMut<'_, ArenaInner<K, T>> {
        self.arena.0.borrow_mut()
    }

    fn borrow(&self) -> std::cell::Ref<'_, ArenaInner<K, T>> {
        self.arena.0.borrow()
    }

    /// Insert `key → data`. Fails if the key already exists.
    pub fn insert(&mut self, key: K, data: T) -> Result<(), InsertError> {
        let root = self.root;
        let new_root = self.borrow_mut().insert(
            root,
            key,
            data,
            InsertOpts {
                insert: true,
                update: false,
            },
        )?;
        self.root = new_root;
        Ok(())
    }

    /// Update an existing key's value. Fails if the key does not exist.
    pub fn update(&mut self, key: K, data: T) -> Result<(), InsertError> {
        let root = self.root;
        let new_root = self.borrow_mut().insert(
            root,
            key,
            data,
            InsertOpts {
                insert: false,
                update: true,
            },
        )?;
        self.root = new_root;
        Ok(())
    }

    /// Insert or update.
    pub fn insert_or_update(&mut self, key: K, data: T) {
        let root = self.root;
        let new_root = self
            .borrow_mut()
            .insert(
                root,
                key,
                data,
                InsertOpts {
                    insert: true,
                    update: true,
                },
            )
            .expect("insert_or_update cannot fail");
        self.root = new_root;
    }

    /// Remove an exact key. Fails if not present.
    pub fn remove(&mut self, key: K) -> Result<(), DeleteError> {
        let root = self.root;
        let new_root = self.borrow_mut().delete(root, key)?;
        self.root = new_root;
        Ok(())
    }

    /// Exact-match lookup.
    pub fn get(&self, key: K) -> Option<T> {
        let idx = self.borrow().exact_match(self.root, key)?;
        self.borrow().get(idx).data.clone()
    }

    /// Longest-prefix match.
    pub fn longest_match(&self, key: K) -> Option<(K, T)> {
        let idx = self.borrow().match_prefix(self.root, key)?;
        let arena = self.borrow();
        let node = arena.get(idx);
        Some((node.key, node.data.clone()?))
    }

    /// Number of active entries.
    pub fn num_entries(&self) -> u32 {
        self.root.map_or(0, |i| self.borrow().get(i).size)
    }

    /// Walk all entries in lexicographic order.
    pub fn walk<F>(&self, mut callback: F)
    where
        F: FnMut(K, &T),
    {
        self.borrow().walk(self.root, &mut |key, data| {
            callback(key, data);
            true
        });
    }

    /// Apply `mapper` to every value, returning the new table.
    pub fn map<F>(&mut self, mapper: F)
    where
        F: Fn(K, &T) -> T,
    {
        let root = self.root;
        let new_root = self.borrow_mut().map(root, &mapper);
        self.root = new_root;
    }

    /// Take an immutable snapshot. Future mutations do not affect the snapshot.
    pub fn table(&self) -> Table<K, T> {
        Table {
            arena: self.arena.clone_handle(),
            root: self.root,
        }
    }

    /// Consume this `MutableTable`, returning an immutable `Table`.
    pub fn build(self) -> Table<K, T> {
        Table {
            arena: self.arena,
            root: self.root,
        }
    }

    /// Create a `MutableTable` seeded from a `Table`. Shares the arena.
    pub fn from_table(t: &Table<K, T>) -> Self {
        MutableTable {
            arena: t.arena.clone_handle(),
            root: t.root,
        }
    }

    #[cfg(test)]
    pub fn is_valid(&self) -> bool {
        self.borrow().is_valid(self.root)
    }
}

// ── Table ─────────────────────────────────────────────────────────────────────

/// An immutable snapshot of a prefix table.
pub struct Table<K: PrefixKey, T: Clone> {
    pub(crate) arena: Arena<K, T>,
    pub(crate) root: Option<NodeIdx>,
}

impl<K: PrefixKey, T: Clone + PartialEq> Table<K, T> {
    pub fn new() -> Self {
        Table {
            arena: Arena::new(Box::new(|a: &T, b: &T| a == b)),
            root: None,
        }
    }
}

impl<K: PrefixKey, T: Clone + PartialEq + Default> Default for Table<K, T> {
    fn default() -> Self {
        Table::new()
    }
}

impl<K: PrefixKey, T: Clone> Table<K, T> {
    pub fn with_comparator(eq: impl Fn(&T, &T) -> bool + 'static) -> Self {
        Table {
            arena: Arena::new(Box::new(eq)),
            root: None,
        }
    }

    fn borrow(&self) -> std::cell::Ref<'_, ArenaInner<K, T>> {
        self.arena.0.borrow()
    }

    pub fn get(&self, key: K) -> Option<T> {
        let idx = self.borrow().exact_match(self.root, key)?;
        self.borrow().get(idx).data.clone()
    }

    pub fn longest_match(&self, key: K) -> Option<(K, T)> {
        let idx = self.borrow().match_prefix(self.root, key)?;
        let arena = self.borrow();
        let node = arena.get(idx);
        Some((node.key, node.data.clone()?))
    }

    pub fn num_entries(&self) -> u32 {
        self.root.map_or(0, |i| self.borrow().get(i).size)
    }

    pub fn walk<F>(&self, mut callback: F)
    where
        F: FnMut(K, &T),
    {
        self.borrow().walk(self.root, &mut |key, data| {
            callback(key, data);
            true
        });
    }

    pub fn table_mut(&self) -> MutableTable<K, T> {
        MutableTable::from_table(self)
    }

    #[cfg(test)]
    pub fn is_valid(&self) -> bool {
        self.borrow().is_valid(self.root)
    }
}
