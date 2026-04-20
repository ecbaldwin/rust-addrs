mod prefix;

pub use prefix::{Mask, ParseError, Prefix};

/// An immutable IPv6 prefix table.
pub type Table<T> = crate::table::Table<Prefix<std::net::Ipv6Addr>, T>;

/// A mutable IPv6 prefix table.
pub type TableMut<T> = crate::table::TableMut<Prefix<std::net::Ipv6Addr>, T>;

/// An immutable IPv6 prefix set.
pub type Set = crate::set::Set<Prefix<std::net::Ipv6Addr>>;

/// A mutable IPv6 prefix set.
pub type SetMut = crate::set::SetMut<Prefix<std::net::Ipv6Addr>>;

/// Defines minimum requirements of an IPv6 address for this crate.
///
/// Mirrors [`crate::ipv4::Address`] for the 128-bit address space. The same
/// design rationale applies: this trait formalizes the properties this crate
/// depends on and limits its touch points on [`std::net::Ipv6Addr`].
pub trait Address:
    Eq
    + Ord
    + Clone
    + Copy
    + Hash
    + std::fmt::Debug
    + std::fmt::Display
    + From<Self::UI>
    + Into<Self::UI>
//     + From<[u8; 4]>
//     + Into<[u8; 4]>
    + std::string::ToString
    + std::str::FromStr
    + std::ops::BitAnd<Output = Self>
    + std::ops::BitOr<Output = Self>
    + std::ops::Not<Output = Self>
    + Sized
    + Send
    + Sync
    + Unpin
{
    /// The underlying integer type (`u128` for IPv6).
    type UI;

    /// Number of bytes in an address.
    const BYTES: u8 = std::mem::size_of::<Self::UI>() as u8;

    /// Number of bits in an address.
    const BITS: u8 = 8 * Self::BYTES;

    /// Returns the 16 bytes of the address in network order.
    fn octets(&self) -> [u8; 16];

    /// Returns a prefix mask with the first `bits` bits set to 1 and the rest to 0.
    fn mask_for_length(bits: u32) -> Self;

    /// Returns the number of leading bits that are identical between `self` and `other`.
    fn common_prefix_length(self, other: Self) -> u32;

    /// Returns `true` if the bit at position `pos` (0 = most significant) is set.
    ///
    /// # Panics
    /// Panics in debug mode if `pos >= Self::BITS`.
    fn bit_at(self, pos: u32) -> bool;
}

use std::hash::Hash;

/// implements traits for external types
pub mod implementations;

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv6Addr;

    fn p(s: &str) -> Prefix<Ipv6Addr> {
        s.parse().unwrap()
    }

    #[test]
    fn insert_and_get() {
        let mut t = TableMut::<i32>::new();
        t.insert(p("2001:db8::/32"), 1).unwrap();
        assert_eq!(t.get(p("2001:db8::/32")), Some(1));
        assert_eq!(t.get(p("2001:db8::/48")), None);
        assert!(t.is_valid());
    }

    #[test]
    fn insert_duplicate_fails() {
        let mut t = TableMut::<i32>::new();
        t.insert(p("2001:db8::/32"), 1).unwrap();
        assert!(t.insert(p("2001:db8::/32"), 2).is_err());
    }

    #[test]
    fn update_existing() {
        let mut t = TableMut::<i32>::new();
        t.insert(p("2001:db8::/32"), 1).unwrap();
        t.update(p("2001:db8::/32"), 2).unwrap();
        assert_eq!(t.get(p("2001:db8::/32")), Some(2));
        assert!(t.is_valid());
    }

    #[test]
    fn update_missing_fails() {
        let mut t = TableMut::<i32>::new();
        assert!(t.update(p("2001:db8::/32"), 1).is_err());
    }

    #[test]
    fn insert_or_update() {
        let mut t = TableMut::<i32>::new();
        t.insert_or_update(p("2001:db8::/32"), 1);
        t.insert_or_update(p("2001:db8::/32"), 2);
        assert_eq!(t.get(p("2001:db8::/32")), Some(2));
        assert!(t.is_valid());
    }

    #[test]
    fn remove() {
        let mut t = TableMut::<i32>::new();
        t.insert(p("2001:db8::/32"), 1).unwrap();
        t.remove(p("2001:db8::/32")).unwrap();
        assert_eq!(t.get(p("2001:db8::/32")), None);
        assert_eq!(t.num_entries(), 0);
        assert!(t.is_valid());
    }

    #[test]
    fn remove_not_found() {
        let mut t = TableMut::<i32>::new();
        assert!(t.remove(p("2001:db8::/32")).is_err());
    }

    #[test]
    fn longest_match() {
        let mut t = TableMut::<i32>::new();
        t.insert(p("2001:db8::/32"), 1).unwrap();
        t.insert(p("2001:db8:cafe::/48"), 2).unwrap();
        let (pref, val) = t.longest_match(p("2001:db8:cafe::1/128")).unwrap();
        assert_eq!(pref, p("2001:db8:cafe::/48"));
        assert_eq!(val, 2);
        assert!(t.is_valid());
    }

    #[test]
    fn longest_match_falls_back_to_shorter() {
        let mut t = TableMut::<i32>::new();
        t.insert(p("2001:db8::/32"), 1).unwrap();
        let (pref, val) = t.longest_match(p("2001:db8:cafe::1/128")).unwrap();
        assert_eq!(pref, p("2001:db8::/32"));
        assert_eq!(val, 1);
    }

    #[test]
    fn longest_match_not_found() {
        let mut t = TableMut::<i32>::new();
        t.insert(p("2001:db8::/32"), 1).unwrap();
        assert!(t.longest_match(p("fc00::1/128")).is_none());
    }

    #[test]
    fn walk_order() {
        let mut t = TableMut::<i32>::new();
        t.insert(p("2001:db8::/32"), 1).unwrap();
        t.insert(p("2001:db8:cafe::/48"), 2).unwrap();
        t.insert(p("fc00::/7"), 3).unwrap();

        let mut visited: Vec<Prefix<Ipv6Addr>> = Vec::new();
        t.walk(|prefix, _| visited.push(prefix));

        assert_eq!(
            visited,
            vec![p("2001:db8::/32"), p("2001:db8:cafe::/48"), p("fc00::/7")]
        );
    }

    #[test]
    fn snapshot_independence() {
        let mut t = TableMut::<i32>::new();
        t.insert(p("2001:db8::/32"), 1).unwrap();
        let snap = t.table();
        t.insert(p("2001:db8:cafe::/48"), 2).unwrap();

        assert_eq!(snap.get(p("2001:db8:cafe::/48")), None);
        assert_eq!(snap.num_entries(), 1);
        assert_eq!(t.num_entries(), 2);
    }

    #[test]
    fn build_from_table() {
        let mut t = TableMut::<i32>::new();
        t.insert(p("2001:db8::/32"), 1).unwrap();
        let frozen = t.build();
        assert_eq!(frozen.get(p("2001:db8::/32")), Some(1));
        assert!(frozen.is_valid());
    }

    #[test]
    fn num_entries() {
        let mut t = TableMut::<i32>::new();
        assert_eq!(t.num_entries(), 0);
        t.insert(p("2001:db8::/32"), 1).unwrap();
        assert_eq!(t.num_entries(), 1);
        t.insert(p("fc00::/7"), 2).unwrap();
        assert_eq!(t.num_entries(), 2);
        t.remove(p("2001:db8::/32")).unwrap();
        assert_eq!(t.num_entries(), 1);
    }

    #[test]
    fn disjoint_prefixes_valid() {
        let mut t = TableMut::<i32>::new();
        t.insert(p("2001:db8::/32"), 1).unwrap();
        t.insert(p("fc00::/7"), 2).unwrap();
        t.insert(p("::1/128"), 3).unwrap();
        assert!(t.is_valid());
        assert_eq!(t.num_entries(), 3);
    }

    #[test]
    fn default_route() {
        let mut t = TableMut::<i32>::new();
        t.insert(p("::/0"), 0).unwrap();
        t.insert(p("2001:db8::/32"), 1).unwrap();
        let (pref, _) = t.longest_match(p("fc00::1/128")).unwrap();
        assert_eq!(pref, p("::/0"));
        assert!(t.is_valid());
    }

    #[test]
    fn map_values() {
        let mut t = TableMut::<i32>::new();
        t.insert(p("2001:db8::/32"), 1).unwrap();
        t.insert(p("fc00::/7"), 2).unwrap();
        t.map(|_, v| v * 10);
        assert_eq!(t.get(p("2001:db8::/32")), Some(10));
        assert_eq!(t.get(p("fc00::/7")), Some(20));
        assert!(t.is_valid());
    }
}
