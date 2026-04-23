mod prefix;

/// An immutable IPv4 prefix table.
pub type FixedTable<T> = crate::table::Table<ipnet::Ipv4Net, T>;

/// A mutable IPv4 prefix table.
pub type MutableTable<T> = crate::table::MutableTable<ipnet::Ipv4Net, T>;

/// An immutable IPv4 prefix set.
pub type FixedSet = crate::set::Set<ipnet::Ipv4Net>;

/// A mutable IPv4 prefix set.
pub type MutableSet = crate::set::MutableSet<ipnet::Ipv4Net>;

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
    + From<u32>
    + Into<u32>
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
    /// number of bits in an address
    const BITS: u8;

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
}

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("prefix length exceeds maximum")]
    InvalidLength,
}

/// Defines minimum requirements of an ipv4 prefix for this crate and provides implementations of
/// new methods.
///
/// A prefix -- otherwise commonly referred to as a subnet, network, or CIDR -- combines an address
/// with a prefix length to create a set of IP addresses which can be trivially matched in software
/// or hardware with simple bitwise integer operations. Once matched, the addresses belonging to
/// the set can be handled in a common way. This is basis for forwarding packets on the internet.
///
/// The Rust standard library does not provide an implementation. However, [`ipnet::Ipv4Net`]
/// appears to have some popularity in other network related crates. Therefore, an implementation
/// of this trait is provided for it and it is used in a basic set of integration tests. Many of
/// the required and provided methods are similar to ones it provides but the semantics were
/// different enough from what I wanted that I reimplemented them with trivial wrappers.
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
    /// the type of IP address associated with this prefix
    type Address: Address;

    /// returns the address part of the Prefix, including host bits
    ///
    /// # Example
    /// ```
    /// # use addrs::ipv4::Prefix;
    /// let prefix = "1.2.3.4/24".parse::<ipnet::Ipv4Net>().unwrap();
    /// assert_eq!("1.2.3.4", prefix.address().to_string());
    /// ```
    fn address(&self) -> Self::Address;

    /// returns the prefix length which is the number of leading 1s in the netmask
    ///
    /// # Example
    /// ```
    /// # use addrs::ipv4::Prefix;
    /// let prefix = "1.2.3.4/23".parse::<ipnet::Ipv4Net>().unwrap();
    /// assert_eq!(23, prefix.length());
    /// ```
    fn length(&self) -> u8;

    /// returns a new Prefix without checking length for when I know what I'm doing
    ///
    /// # Safety
    ///
    /// `length` must be ≤ `Self::Address::BITS`. Passing a larger value is undefined behavior.
    unsafe fn unsafe_new(ip: Self::Address, length: u8) -> Self;

    /// returns the prefix for the given address combined with the given prefix length. If the
    /// length is greater than 32 then [`Error::InvalidLength`] is returned.
    ///
    /// # Example
    /// ```
    /// # use addrs::ipv4::Prefix;
    /// # use std::net::Ipv4Addr;
    /// let ip = Ipv4Addr::new(1,2,3,4);
    /// let prefix: ipnet::Ipv4Net = Prefix::from_address_length(ip, 25).unwrap();
    /// assert_eq!("1.2.3.4/25", prefix.to_string());
    /// ```
    fn from_address_length(ip: Self::Address, length: u8) -> std::result::Result<Self, Error> {
        if length <= Self::Address::BITS {
            Ok(unsafe { Self::unsafe_new(ip, length) })
        } else {
            Err(Error::InvalidLength)
        }
    }

    /// returns a new Address with `1s` in the first `length` bits and then `0s` representing the
    /// network mask for this prefix
    ///
    /// # Example
    /// ```
    /// # use addrs::ipv4::Prefix;
    /// let prefix = "1.2.3.4/26".parse::<ipnet::Ipv4Net>().unwrap();
    /// assert_eq!("255.255.255.192", prefix.mask().to_string());
    /// ```
    fn mask(&self) -> Self::Address {
        match self.length() {
            0 => 0u32.into(),
            s => (u32::MAX << (Self::Address::BITS - s) as u32).into(),
        }
    }

    /// returns two prefixes that partition this prefix into two equal halves. If the prefix is a
    /// host route (/32), then None is returned.
    ///
    /// # Example
    /// ```
    /// # use addrs::ipv4::Prefix;
    /// let prefix: ipnet::Ipv4Net = "1.2.3.0/24".parse().unwrap();
    /// let (a, b) = prefix.halves().unwrap();
    /// assert_eq!("1.2.3.0/25", a.to_string());
    /// assert_eq!("1.2.3.128/25", b.to_string());
    /// ```
    fn halves(&self) -> Option<(Self, Self)> {
        let length = self.length();
        if length < Self::Address::BITS {
            let left: u32 = self.address().into();
            let right = left | (0x80000000u32 >> length);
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

/// A contiguous range of IPv4 addresses with a well-defined first and last address.
///
/// Implemented for [`std::net::Ipv4Addr`] (a single address), [`ipnet::Ipv4Net`] (a prefix), and
/// [`std::ops::RangeInclusive<std::net::Ipv4Addr>`] (an arbitrary inclusive range).
pub trait Range {
    /// The type of IPv4 address bounding this range.
    type Address: Address;

    /// Returns the first address in the range.
    ///
    /// # Example
    /// ```
    /// # use addrs::ipv4::Range;
    /// let prefix = "1.2.3.4/24".parse::<ipnet::Ipv4Net>().unwrap();
    /// assert_eq!("1.2.3.0", prefix.first().to_string());
    /// ```
    fn first(&self) -> Self::Address;

    /// Returns the last address in the range.
    ///
    /// # Example
    /// ```
    /// # use addrs::ipv4::Range;
    /// let prefix = "1.2.3.4/24".parse::<ipnet::Ipv4Net>().unwrap();
    /// assert_eq!("1.2.3.255", prefix.last().to_string());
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

use std::hash::Hash;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::CountPrefixesError;

    fn p(s: &str) -> ipnet::Ipv4Net {
        s.parse().unwrap()
    }

    #[test]
    fn insert_and_get() {
        let mut t = MutableTable::<i32>::new();
        t.insert(p("10.0.0.0/8"), 1).unwrap();
        assert_eq!(t.get(p("10.0.0.0/8")), Some(1));
        assert_eq!(t.get(p("10.0.0.0/16")), None);
        assert!(t.is_valid());
    }

    #[test]
    fn insert_duplicate_fails() {
        let mut t = MutableTable::<i32>::new();
        t.insert(p("10.0.0.0/8"), 1).unwrap();
        assert!(t.insert(p("10.0.0.0/8"), 2).is_err());
    }

    #[test]
    fn update_existing() {
        let mut t = MutableTable::<i32>::new();
        t.insert(p("10.0.0.0/8"), 1).unwrap();
        t.update(p("10.0.0.0/8"), 2).unwrap();
        assert_eq!(t.get(p("10.0.0.0/8")), Some(2));
        assert!(t.is_valid());
    }

    #[test]
    fn update_missing_fails() {
        let mut t = MutableTable::<i32>::new();
        assert!(t.update(p("10.0.0.0/8"), 1).is_err());
    }

    #[test]
    fn insert_or_update() {
        let mut t = MutableTable::<i32>::new();
        t.insert_or_update(p("10.0.0.0/8"), 1);
        t.insert_or_update(p("10.0.0.0/8"), 2);
        assert_eq!(t.get(p("10.0.0.0/8")), Some(2));
        assert!(t.is_valid());
    }

    #[test]
    fn remove() {
        let mut t = MutableTable::<i32>::new();
        t.insert(p("10.0.0.0/8"), 1).unwrap();
        t.remove(p("10.0.0.0/8")).unwrap();
        assert_eq!(t.get(p("10.0.0.0/8")), None);
        assert_eq!(t.num_entries(), 0);
        assert!(t.is_valid());
    }

    #[test]
    fn remove_not_found() {
        let mut t = MutableTable::<i32>::new();
        assert!(t.remove(p("10.0.0.0/8")).is_err());
    }

    #[test]
    fn longest_match() {
        let mut t = MutableTable::<i32>::new();
        t.insert(p("10.0.0.0/8"), 1).unwrap();
        t.insert(p("10.0.0.0/16"), 2).unwrap();
        let (pref, val) = t.longest_match(p("10.0.0.1/32")).unwrap();
        assert_eq!(pref, p("10.0.0.0/16"));
        assert_eq!(val, 2);
        assert!(t.is_valid());
    }

    #[test]
    fn longest_match_falls_back_to_shorter() {
        let mut t = MutableTable::<i32>::new();
        t.insert(p("10.0.0.0/8"), 1).unwrap();
        let (pref, val) = t.longest_match(p("10.1.2.3/32")).unwrap();
        assert_eq!(pref, p("10.0.0.0/8"));
        assert_eq!(val, 1);
    }

    #[test]
    fn longest_match_not_found() {
        let mut t = MutableTable::<i32>::new();
        t.insert(p("10.0.0.0/8"), 1).unwrap();
        assert!(t.longest_match(p("192.168.0.1/32")).is_none());
    }

    #[test]
    fn walk_order() {
        let mut t = MutableTable::<i32>::new();
        t.insert(p("10.0.0.0/8"), 1).unwrap();
        t.insert(p("10.0.0.0/16"), 2).unwrap();
        t.insert(p("192.168.0.0/16"), 3).unwrap();

        let mut visited: Vec<ipnet::Ipv4Net> = Vec::new();
        t.walk(|prefix, _| visited.push(prefix));

        assert_eq!(
            visited,
            vec![p("10.0.0.0/8"), p("10.0.0.0/16"), p("192.168.0.0/16")]
        );
    }

    #[test]
    fn snapshot_independence() {
        let mut t = MutableTable::<i32>::new();
        t.insert(p("10.0.0.0/8"), 1).unwrap();
        let snap = t.table();
        t.insert(p("10.0.0.0/16"), 2).unwrap();

        assert_eq!(snap.get(p("10.0.0.0/16")), None);
        assert_eq!(snap.num_entries(), 1);
        assert_eq!(t.num_entries(), 2);
    }

    #[test]
    fn build_from_table() {
        let mut t = MutableTable::<i32>::new();
        t.insert(p("10.0.0.0/8"), 1).unwrap();
        let frozen = t.build();
        assert_eq!(frozen.get(p("10.0.0.0/8")), Some(1));
        assert!(frozen.is_valid());
    }

    #[test]
    fn num_entries() {
        let mut t = MutableTable::<i32>::new();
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
        let mut t = MutableTable::<i32>::new();
        t.insert(p("10.0.0.0/8"), 1).unwrap();
        t.insert(p("192.168.0.0/16"), 2).unwrap();
        t.insert(p("172.16.0.0/12"), 3).unwrap();
        assert!(t.is_valid());
        assert_eq!(t.num_entries(), 3);
    }

    #[test]
    fn default_route() {
        let mut t = MutableTable::<i32>::new();
        t.insert(p("0.0.0.0/0"), 0).unwrap();
        t.insert(p("10.0.0.0/8"), 1).unwrap();
        let (pref, _) = t.longest_match(p("192.168.1.1/32")).unwrap();
        assert_eq!(pref, p("0.0.0.0/0"));
        assert!(t.is_valid());
    }

    #[test]
    fn map_values() {
        let mut t = MutableTable::<i32>::new();
        t.insert(p("10.0.0.0/8"), 1).unwrap();
        t.insert(p("192.168.0.0/16"), 2).unwrap();
        t.map(|_, v| v * 10);
        assert_eq!(t.get(p("10.0.0.0/8")), Some(10));
        assert_eq!(t.get(p("192.168.0.0/16")), Some(20));
        assert!(t.is_valid());
    }

    fn set_from(prefixes: &[&str]) -> FixedSet {
        let mut s = MutableSet::new();
        for &p in prefixes {
            s.insert_prefix(p.parse().unwrap());
        }
        s.set()
    }

    #[test]
    fn set_count_prefixes_empty() {
        let s = MutableSet::new().set();
        assert_eq!(s.count_prefixes(32), Ok(0));
    }

    #[test]
    fn set_count_prefixes_bad_length() {
        let s = set_from(&["203.0.0.0/8"]);
        assert_eq!(
            s.count_prefixes(33).unwrap_err(),
            CountPrefixesError::LengthExceedsMax {
                length: 33,
                max: 32
            }
        );
    }

    #[test]
    fn set_count_prefixes_single_prefix() {
        let s = set_from(&["203.0.0.0/8"]);
        assert_eq!(s.count_prefixes(16), Ok(256));
    }

    // Equivalent to TestSetNumPrefixesStairs from the Go implementation.
    #[test]
    fn set_count_prefixes_stairs() {
        let s = set_from(&[
            "10.0.0.0/8",
            "11.0.0.0/9",
            "11.128.0.0/10",
            "11.192.0.0/11",
            "11.224.0.0/12",
            "11.240.0.0/13",
            "11.248.0.0/14",
            "11.252.0.0/15",
            "11.254.0.0/16",
            "11.255.0.0/17",
            "11.255.128.0/18",
            "11.255.192.0/19",
            "11.255.224.0/20",
            "11.255.240.0/21",
            "11.255.248.0/22",
        ]);
        let cases: &[(u32, u64)] = &[
            (8, 0x00001),
            (9, 0x00003),
            (10, 0x00007),
            (11, 0x0000f),
            (12, 0x0001f),
            (13, 0x0003f),
            (14, 0x0007f),
            (15, 0x000ff),
            (16, 0x001ff),
            (17, 0x003ff),
            (18, 0x007ff),
            (19, 0x00fff),
            (20, 0x01fff),
            (21, 0x03fff),
            (22, 0x07fff),
            (23, 0x0fffe),
            (24, 0x1fffc),
        ];
        for &(length, expected) in cases {
            assert_eq!(s.count_prefixes(length), Ok(expected), "length={length}");
        }
    }
}

/// implements traits for external types
pub mod implementations;
