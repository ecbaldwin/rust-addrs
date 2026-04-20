mod prefix;

pub use prefix::{Mask, ParseError, Prefix};

/// An immutable IPv4 prefix table.
pub type Table<T> = crate::table::Table<Prefix<std::net::Ipv4Addr>, T>;

/// A mutable IPv4 prefix table.
pub type TableMut<T> = crate::table::TableMut<Prefix<std::net::Ipv4Addr>, T>;

/// An immutable IPv4 prefix set.
pub type Set = crate::set::Set<Prefix<std::net::Ipv4Addr>>;

/// A mutable IPv4 prefix set.
pub type SetMut = crate::set::SetMut<Prefix<std::net::Ipv4Addr>>;

/// Defines minimum requirements of an ipv4 address for this crate
///
/// The purpose of this trait is not to replace nor even add to [`std::net::Ipv4Addr`]. It is well
/// thought out and (nearly) complete enough for my purposes[^1]. For this reason, this crate
/// doesn't even provide a type alias for it.
///
/// This trait is mostly for use within this crate to formalize its good properties on which this
/// crate may depend. We also provide a minimal set of integration tests which are meant as a
/// sanity check on the its behavior, not a comprehensive test suite.
///
/// This trait also serves to limit the touch points this crate has on that type.
///
/// [^1]: One minor exception is that I wish it implemented Into<[u8; 4]>. There is
/// [`std::net::Ipv4Addr::octets`] but it is more awkward.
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
    /// the underlying integer type
    type UI;

    /// constant for the number of bytes in an address
    const BYTES: u8 = std::mem::size_of::<Self::UI>() as u8;

    /// formalize that all v4 address are 32 bits
    const BITS: u8 = 8 * Self::BYTES;

    /// returns the bytes of the address in network order
    ///
    /// in lieu of implementing Into<[u8; 4]>, this allows this crate to easily get at the
    /// underlying byte array.
    ///
    /// # Example
    /// ```
    /// # use addrs::ipv4::Address;
    /// # use std::net::Ipv4Addr;
    /// fn check<A: Address>(address: A) {
    ///     assert_eq!([1, 2, 3, 4], address.octets());
    /// }
    /// check("1.2.3.4".parse::<Ipv4Addr>().unwrap());
    /// ```
    fn octets(&self) -> [u8; 4];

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

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn p(s: &str) -> Prefix<Ipv4Addr> {
        s.parse().unwrap()
    }

    #[test]
    fn insert_and_get() {
        let mut t = TableMut::<i32>::new();
        t.insert(p("10.0.0.0/8"), 1).unwrap();
        assert_eq!(t.get(p("10.0.0.0/8")), Some(1));
        assert_eq!(t.get(p("10.0.0.0/16")), None);
        assert!(t.is_valid());
    }

    #[test]
    fn insert_duplicate_fails() {
        let mut t = TableMut::<i32>::new();
        t.insert(p("10.0.0.0/8"), 1).unwrap();
        assert!(t.insert(p("10.0.0.0/8"), 2).is_err());
    }

    #[test]
    fn update_existing() {
        let mut t = TableMut::<i32>::new();
        t.insert(p("10.0.0.0/8"), 1).unwrap();
        t.update(p("10.0.0.0/8"), 2).unwrap();
        assert_eq!(t.get(p("10.0.0.0/8")), Some(2));
        assert!(t.is_valid());
    }

    #[test]
    fn update_missing_fails() {
        let mut t = TableMut::<i32>::new();
        assert!(t.update(p("10.0.0.0/8"), 1).is_err());
    }

    #[test]
    fn insert_or_update() {
        let mut t = TableMut::<i32>::new();
        t.insert_or_update(p("10.0.0.0/8"), 1);
        t.insert_or_update(p("10.0.0.0/8"), 2);
        assert_eq!(t.get(p("10.0.0.0/8")), Some(2));
        assert!(t.is_valid());
    }

    #[test]
    fn remove() {
        let mut t = TableMut::<i32>::new();
        t.insert(p("10.0.0.0/8"), 1).unwrap();
        t.remove(p("10.0.0.0/8")).unwrap();
        assert_eq!(t.get(p("10.0.0.0/8")), None);
        assert_eq!(t.num_entries(), 0);
        assert!(t.is_valid());
    }

    #[test]
    fn remove_not_found() {
        let mut t = TableMut::<i32>::new();
        assert!(t.remove(p("10.0.0.0/8")).is_err());
    }

    #[test]
    fn longest_match() {
        let mut t = TableMut::<i32>::new();
        t.insert(p("10.0.0.0/8"), 1).unwrap();
        t.insert(p("10.0.0.0/16"), 2).unwrap();
        let (pref, val) = t.longest_match(p("10.0.0.1/32")).unwrap();
        assert_eq!(pref, p("10.0.0.0/16"));
        assert_eq!(val, 2);
        assert!(t.is_valid());
    }

    #[test]
    fn longest_match_falls_back_to_shorter() {
        let mut t = TableMut::<i32>::new();
        t.insert(p("10.0.0.0/8"), 1).unwrap();
        let (pref, val) = t.longest_match(p("10.1.2.3/32")).unwrap();
        assert_eq!(pref, p("10.0.0.0/8"));
        assert_eq!(val, 1);
    }

    #[test]
    fn longest_match_not_found() {
        let mut t = TableMut::<i32>::new();
        t.insert(p("10.0.0.0/8"), 1).unwrap();
        assert!(t.longest_match(p("192.168.0.1/32")).is_none());
    }

    #[test]
    fn walk_order() {
        let mut t = TableMut::<i32>::new();
        t.insert(p("10.0.0.0/8"), 1).unwrap();
        t.insert(p("10.0.0.0/16"), 2).unwrap();
        t.insert(p("192.168.0.0/16"), 3).unwrap();

        let mut visited: Vec<Prefix<Ipv4Addr>> = Vec::new();
        t.walk(|prefix, _| visited.push(prefix));

        assert_eq!(
            visited,
            vec![p("10.0.0.0/8"), p("10.0.0.0/16"), p("192.168.0.0/16")]
        );
    }

    #[test]
    fn snapshot_independence() {
        let mut t = TableMut::<i32>::new();
        t.insert(p("10.0.0.0/8"), 1).unwrap();
        let snap = t.table();
        t.insert(p("10.0.0.0/16"), 2).unwrap();

        assert_eq!(snap.get(p("10.0.0.0/16")), None);
        assert_eq!(snap.num_entries(), 1);
        assert_eq!(t.num_entries(), 2);
    }

    #[test]
    fn build_from_table() {
        let mut t = TableMut::<i32>::new();
        t.insert(p("10.0.0.0/8"), 1).unwrap();
        let frozen = t.build();
        assert_eq!(frozen.get(p("10.0.0.0/8")), Some(1));
        assert!(frozen.is_valid());
    }

    #[test]
    fn num_entries() {
        let mut t = TableMut::<i32>::new();
        assert_eq!(t.num_entries(), 0);
        t.insert(p("1.0.0.0/8"), 1).unwrap();
        assert_eq!(t.num_entries(), 1);
        t.insert(p("2.0.0.0/8"), 2).unwrap();
        assert_eq!(t.num_entries(), 2);
        t.remove(p("1.0.0.0/8")).unwrap();
        assert_eq!(t.num_entries(), 1);
    }

    #[test]
    fn disjoint_prefixes_valid() {
        let mut t = TableMut::<i32>::new();
        t.insert(p("10.0.0.0/8"), 1).unwrap();
        t.insert(p("192.168.0.0/16"), 2).unwrap();
        t.insert(p("172.16.0.0/12"), 3).unwrap();
        assert!(t.is_valid());
        assert_eq!(t.num_entries(), 3);
    }

    #[test]
    fn default_route() {
        let mut t = TableMut::<i32>::new();
        t.insert(p("0.0.0.0/0"), 0).unwrap();
        t.insert(p("10.0.0.0/8"), 1).unwrap();
        let (pref, _) = t.longest_match(p("192.168.1.1/32")).unwrap();
        assert_eq!(pref, p("0.0.0.0/0"));
        assert!(t.is_valid());
    }

    #[test]
    fn map_values() {
        let mut t = TableMut::<i32>::new();
        t.insert(p("10.0.0.0/8"), 1).unwrap();
        t.insert(p("192.168.0.0/16"), 2).unwrap();
        t.map(|_, v| v * 10);
        assert_eq!(t.get(p("10.0.0.0/8")), Some(10));
        assert_eq!(t.get(p("192.168.0.0/16")), Some(20));
        assert!(t.is_valid());
    }
}

/// implements traits for external types
pub mod implementations;
