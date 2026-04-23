mod prefix;

/// An immutable IPv6 prefix table.
pub type FixedTable<T> = crate::table::Table<ipnet::Ipv6Net, T>;

/// A mutable IPv6 prefix table.
pub type MutableTable<T> = crate::table::MutableTable<ipnet::Ipv6Net, T>;

/// An immutable IPv6 prefix set.
pub type FixedSet = crate::set::Set<ipnet::Ipv6Net>;

/// A mutable IPv6 prefix set.
pub type MutableSet = crate::set::MutableSet<ipnet::Ipv6Net>;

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
    + From<u128>
    + Into<u128>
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
    /// Number of bits in an address.
    const BITS: u8;

    /// Returns the 16 bytes of the address in network order.
    fn octets(&self) -> [u8; 16];
}

use std::hash::Hash;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("prefix length exceeds maximum")]
    InvalidLength,
}

/// Defines minimum requirements of an IPv6 prefix for this crate and provides implementations of
/// new methods.
///
/// Mirrors [`crate::ipv4::Prefix`] for the 128-bit address space. An implementation is provided
/// for [`ipnet::Ipv6Net`].
pub trait Prefix:
    Copy
    + Clone
    + PartialEq
    + Eq
    + PartialOrd
    + Ord
    + std::hash::Hash
    + std::fmt::Debug
    + std::fmt::Display
    + std::str::FromStr
    + Sized
{
    /// The type of IP address associated with this prefix.
    type Address: Address;

    /// Returns the address part of the prefix, including host bits.
    fn address(&self) -> Self::Address;

    /// Returns the prefix length.
    fn length(&self) -> u8;

    /// Returns a new prefix without checking length.
    ///
    /// # Safety
    ///
    /// `length` must be ≤ `Self::Address::BITS`. Passing a larger value is undefined behavior.
    unsafe fn unsafe_new(ip: Self::Address, length: u8) -> Self;

    /// Returns the prefix for the given address and length.
    fn from_address_length(ip: Self::Address, length: u8) -> std::result::Result<Self, Error> {
        if length <= Self::Address::BITS {
            Ok(unsafe { Self::unsafe_new(ip, length) })
        } else {
            Err(Error::InvalidLength)
        }
    }

    /// Returns the network mask for this prefix.
    fn mask(&self) -> Self::Address {
        match self.length() {
            0 => 0u128.into(),
            s => (u128::MAX << (Self::Address::BITS - s) as u32).into(),
        }
    }

    /// Returns two prefixes that partition this prefix into equal halves, or `None` for a /128.
    fn halves(&self) -> Option<(Self, Self)> {
        let length = self.length();
        if length < Self::Address::BITS {
            let left: u128 = self.address().into();
            let right = left | (0x80000000_00000000_00000000_00000000u128 >> length);
            Some(unsafe {
                (
                    Self::unsafe_new(left.into(), length + 1),
                    Self::unsafe_new(right.into(), length + 1),
                )
            })
        } else {
            None
        }
    }
}

/// A contiguous range of IPv6 addresses with a well-defined first and last address.
///
/// Implemented for [`std::net::Ipv6Addr`] (a single address), [`ipnet::Ipv6Net`] (a prefix), and
/// [`std::ops::RangeInclusive<std::net::Ipv6Addr>`] (an arbitrary inclusive range).
pub trait Range {
    /// The type of IPv6 address bounding this range.
    type Address: Address;

    /// Returns the first address in the range.
    ///
    /// # Example
    /// ```
    /// # use addrs::ipv6::Range;
    /// let prefix = "2001:db8:cafe::1/48".parse::<ipnet::Ipv6Net>().unwrap();
    /// assert_eq!("2001:db8:cafe::", prefix.first().to_string());
    /// ```
    fn first(&self) -> Self::Address;

    /// Returns the last address in the range.
    ///
    /// # Example
    /// ```
    /// # use addrs::ipv6::Range;
    /// let prefix = "2001:db8:cafe::1/48".parse::<ipnet::Ipv6Net>().unwrap();
    /// assert_eq!("2001:db8:cafe:ffff:ffff:ffff:ffff:ffff", prefix.last().to_string());
    /// ```
    fn last(&self) -> Self::Address;
}

impl<P: Prefix> Range for P {
    type Address = P::Address;

    fn first(&self) -> P::Address {
        self.address() & self.mask()
    }

    fn last(&self) -> P::Address {
        self.address() | !self.mask()
    }
}

/// implements traits for external types
pub mod implementations;

#[cfg(test)]
mod tests {
    use super::*;

    fn p(s: &str) -> ipnet::Ipv6Net {
        s.parse().unwrap()
    }

    #[test]
    fn insert_and_get() {
        let mut t = MutableTable::<i32>::new();
        t.insert(p("2001:db8::/32"), 1).unwrap();
        assert_eq!(t.get(p("2001:db8::/32")), Some(1));
        assert_eq!(t.get(p("2001:db8::/48")), None);
        assert!(t.is_valid());
    }

    #[test]
    fn insert_duplicate_fails() {
        let mut t = MutableTable::<i32>::new();
        t.insert(p("2001:db8::/32"), 1).unwrap();
        assert!(t.insert(p("2001:db8::/32"), 2).is_err());
    }

    #[test]
    fn update_existing() {
        let mut t = MutableTable::<i32>::new();
        t.insert(p("2001:db8::/32"), 1).unwrap();
        t.update(p("2001:db8::/32"), 2).unwrap();
        assert_eq!(t.get(p("2001:db8::/32")), Some(2));
        assert!(t.is_valid());
    }

    #[test]
    fn update_missing_fails() {
        let mut t = MutableTable::<i32>::new();
        assert!(t.update(p("2001:db8::/32"), 1).is_err());
    }

    #[test]
    fn insert_or_update() {
        let mut t = MutableTable::<i32>::new();
        t.insert_or_update(p("2001:db8::/32"), 1);
        t.insert_or_update(p("2001:db8::/32"), 2);
        assert_eq!(t.get(p("2001:db8::/32")), Some(2));
        assert!(t.is_valid());
    }

    #[test]
    fn remove() {
        let mut t = MutableTable::<i32>::new();
        t.insert(p("2001:db8::/32"), 1).unwrap();
        t.remove(p("2001:db8::/32")).unwrap();
        assert_eq!(t.get(p("2001:db8::/32")), None);
        assert_eq!(t.num_entries(), 0);
        assert!(t.is_valid());
    }

    #[test]
    fn remove_not_found() {
        let mut t = MutableTable::<i32>::new();
        assert!(t.remove(p("2001:db8::/32")).is_err());
    }

    #[test]
    fn longest_match() {
        let mut t = MutableTable::<i32>::new();
        t.insert(p("2001:db8::/32"), 1).unwrap();
        t.insert(p("2001:db8:cafe::/48"), 2).unwrap();
        let (pref, val) = t.longest_match(p("2001:db8:cafe::1/128")).unwrap();
        assert_eq!(pref, p("2001:db8:cafe::/48"));
        assert_eq!(val, 2);
        assert!(t.is_valid());
    }

    #[test]
    fn longest_match_falls_back_to_shorter() {
        let mut t = MutableTable::<i32>::new();
        t.insert(p("2001:db8::/32"), 1).unwrap();
        let (pref, val) = t.longest_match(p("2001:db8:cafe::1/128")).unwrap();
        assert_eq!(pref, p("2001:db8::/32"));
        assert_eq!(val, 1);
    }

    #[test]
    fn longest_match_not_found() {
        let mut t = MutableTable::<i32>::new();
        t.insert(p("2001:db8::/32"), 1).unwrap();
        assert!(t.longest_match(p("fc00::1/128")).is_none());
    }

    #[test]
    fn walk_order() {
        let mut t = MutableTable::<i32>::new();
        t.insert(p("2001:db8::/32"), 1).unwrap();
        t.insert(p("2001:db8:cafe::/48"), 2).unwrap();
        t.insert(p("fc00::/7"), 3).unwrap();

        let mut visited: Vec<ipnet::Ipv6Net> = Vec::new();
        t.walk(|prefix, _| visited.push(prefix));

        assert_eq!(
            visited,
            vec![p("2001:db8::/32"), p("2001:db8:cafe::/48"), p("fc00::/7")]
        );
    }

    #[test]
    fn snapshot_independence() {
        let mut t = MutableTable::<i32>::new();
        t.insert(p("2001:db8::/32"), 1).unwrap();
        let snap = t.table();
        t.insert(p("2001:db8:cafe::/48"), 2).unwrap();

        assert_eq!(snap.get(p("2001:db8:cafe::/48")), None);
        assert_eq!(snap.num_entries(), 1);
        assert_eq!(t.num_entries(), 2);
    }

    #[test]
    fn build_from_table() {
        let mut t = MutableTable::<i32>::new();
        t.insert(p("2001:db8::/32"), 1).unwrap();
        let frozen = t.build();
        assert_eq!(frozen.get(p("2001:db8::/32")), Some(1));
        assert!(frozen.is_valid());
    }

    #[test]
    fn num_entries() {
        let mut t = MutableTable::<i32>::new();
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
        let mut t = MutableTable::<i32>::new();
        t.insert(p("2001:db8::/32"), 1).unwrap();
        t.insert(p("fc00::/7"), 2).unwrap();
        t.insert(p("::1/128"), 3).unwrap();
        assert!(t.is_valid());
        assert_eq!(t.num_entries(), 3);
    }

    #[test]
    fn default_route() {
        let mut t = MutableTable::<i32>::new();
        t.insert(p("::/0"), 0).unwrap();
        t.insert(p("2001:db8::/32"), 1).unwrap();
        let (pref, _) = t.longest_match(p("fc00::1/128")).unwrap();
        assert_eq!(pref, p("::/0"));
        assert!(t.is_valid());
    }

    #[test]
    fn map_values() {
        let mut t = MutableTable::<i32>::new();
        t.insert(p("2001:db8::/32"), 1).unwrap();
        t.insert(p("fc00::/7"), 2).unwrap();
        t.map(|_, v| v * 10);
        assert_eq!(t.get(p("2001:db8::/32")), Some(10));
        assert_eq!(t.get(p("fc00::/7")), Some(20));
        assert!(t.is_valid());
    }
}
