#![allow(private_bounds)]

use std::fmt;
use std::marker::PhantomData;

use crate::ipv4::Address;
use crate::trie::PrefixKey;

trait AddressOps: Address {
    fn mask_for_length(bits: u32) -> Self;
    fn common_prefix_length(self, other: Self) -> u32;
    fn bit_at(self, pos: u32) -> bool;
}

impl AddressOps for std::net::Ipv4Addr {
    fn mask_for_length(bits: u32) -> Self {
        let ui = if bits == 0 { 0 } else { u32::MAX << (32 - bits) };
        Self::from(ui)
    }

    fn common_prefix_length(self, other: Self) -> u32 {
        (u32::from(self) ^ u32::from(other)).leading_zeros()
    }

    fn bit_at(self, pos: u32) -> bool {
        debug_assert!(pos < 32);
        u32::from(self) & (1u32 << (31 - pos)) != 0
    }
}

#[derive(Debug, thiserror::Error)]
pub enum ParseError {
    #[error("address parse error: {0}")]
    Address(String),
    #[error("mask length {0} exceeds maximum")]
    MaskLengthExceeds(u32),
    #[error("prefix length {0} exceeds maximum")]
    PrefixLengthExceeds(u32),
    #[error("invalid prefix: {0}")]
    InvalidPrefix(String),
}

impl From<std::net::AddrParseError> for ParseError {
    fn from(e: std::net::AddrParseError) -> Self {
        ParseError::Address(e.to_string())
    }
}

/// An IPv4 prefix mask.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Default)]
pub struct Mask<A: Address> {
    length: u32,
    _phantom: PhantomData<fn(A) -> A>,
}

impl<A: Address> Mask<A> {
    pub fn from_length(length: u32) -> Result<Self, ParseError> {
        if length > A::BITS as u32 {
            return Err(ParseError::MaskLengthExceeds(length));
        }
        Ok(Mask {
            length,
            _phantom: PhantomData,
        })
    }

    pub fn length(self) -> u32 {
        self.length
    }
}

impl<A: Address + AddressOps> fmt::Display for Mask<A> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", A::mask_for_length(self.length))
    }
}

/// An IPv4 prefix: address + mask length.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub struct Prefix<A: Address> {
    pub(crate) addr: A,
    pub(crate) length: u32,
}

impl<A: Address + AddressOps> Default for Prefix<A> {
    fn default() -> Self {
        Prefix {
            addr: A::mask_for_length(0),
            length: 0,
        }
    }
}

impl<A: Address + AddressOps> Prefix<A> {
    pub fn from_address_length(addr: A, length: u32) -> Result<Self, ParseError> {
        if length > A::BITS as u32 {
            return Err(ParseError::PrefixLengthExceeds(length));
        }
        Ok(Prefix { addr, length })
    }

    pub fn address(self) -> A {
        self.addr
    }

    pub fn mask(self) -> Mask<A> {
        Mask {
            length: self.length,
            _phantom: PhantomData,
        }
    }

    pub fn network(self) -> Prefix<A> {
        Prefix {
            addr: self.addr & A::mask_for_length(self.length),
            length: self.length,
        }
    }

    pub fn broadcast(self) -> Prefix<A> {
        Prefix {
            addr: self.addr | !A::mask_for_length(self.length),
            length: self.length,
        }
    }

    /// Returns the number of prefixes of `target_length` contained in this prefix.
    ///
    /// Returns `Err(LengthExceedsMax)` if `target_length > 32`.
    /// Returns `Err(Overflow)` if the count would not fit in a `u64`.
    pub fn count_prefixes(self, target_length: u32) -> Result<u64, crate::CountPrefixesError> {
        PrefixKey::count_prefixes(self, target_length)
    }

    /// Total number of IP addresses covered by this prefix.
    pub fn num_addresses(self) -> u128 {
        PrefixKey::num_addresses(self)
    }
}

impl<A: Address + AddressOps> TryFrom<(A, u32)> for Prefix<A> {
    type Error = ParseError;

    fn try_from((addr, length): (A, u32)) -> Result<Self, ParseError> {
        Prefix::from_address_length(addr, length)
    }
}

impl<A: Address + AddressOps> std::str::FromStr for Prefix<A>
where
    <A as std::str::FromStr>::Err: std::fmt::Display,
{
    type Err = ParseError;

    fn from_str(s: &str) -> Result<Self, ParseError> {
        let (addr_str, len_str) = s
            .split_once('/')
            .ok_or_else(|| ParseError::InvalidPrefix(s.to_string()))?;
        let addr: A = addr_str
            .parse()
            .map_err(|e| ParseError::Address(format!("{e}")))?;
        let length = len_str
            .parse::<u32>()
            .map_err(|_| ParseError::InvalidPrefix(s.to_string()))?;
        Prefix::from_address_length(addr, length)
    }
}

impl<A: Address + AddressOps> fmt::Display for Prefix<A> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.addr, self.length)
    }
}

// ── PrefixKey impl ────────────────────────────────────────────────────────────

impl<A: Address + AddressOps> PrefixKey for Prefix<A> {
    const MAX_LEN: u32 = A::BITS as u32;

    fn length(self) -> u32 {
        self.length
    }

    fn truncate(self, bits: u32) -> Self {
        Prefix {
            addr: self.addr & A::mask_for_length(bits),
            length: bits,
        }
    }

    fn halves(self) -> (Self, Self) {
        debug_assert!(self.length < A::BITS as u32, "cannot split a host prefix");
        let next_len = self.length + 1;
        let left = Prefix {
            addr: self.addr,
            length: next_len,
        };
        // single bit at position self.length (0-indexed from MSB)
        let bit = A::mask_for_length(self.length + 1) & !A::mask_for_length(self.length);
        let right = Prefix {
            addr: self.addr | bit,
            length: next_len,
        };
        (left, right)
    }

    fn contains_key(shorter: Self, longer: Self) -> (bool, bool, u32, usize) {
        debug_assert!(shorter.length <= longer.length);
        let mask = A::mask_for_length(shorter.length);
        let matches = shorter.addr & mask == longer.addr & mask;
        let (common, exact) = if matches {
            (shorter.length, shorter.length == longer.length)
        } else {
            (shorter.addr.common_prefix_length(longer.addr), false)
        };
        let child = if !exact {
            usize::from(longer.addr.bit_at(common))
        } else {
            0
        };
        (matches, exact, common, child)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::trie::{CompareResult, PrefixKey};
    use std::net::Ipv4Addr;

    fn p(s: &str) -> Prefix<Ipv4Addr> {
        s.parse().unwrap()
    }

    #[test]
    fn prefix_round_trip() {
        let pf: Prefix<Ipv4Addr> = "192.168.1.0/24".parse().unwrap();
        assert_eq!(pf.to_string(), "192.168.1.0/24");
        assert_eq!(pf.length, 24);
    }

    #[test]
    fn prefix_try_from() {
        let addr = Ipv4Addr::new(10, 0, 0, 0);
        let pf = Prefix::try_from((addr, 8)).unwrap();
        assert_eq!(pf, p("10.0.0.0/8"));
        assert!(Prefix::try_from((addr, 33)).is_err());
    }

    #[test]
    fn prefix_ord() {
        let a = p("10.0.0.0/8");
        let b = p("10.0.0.0/16");
        let c = p("192.168.0.0/16");
        let mut v = vec![c, b, a];
        v.sort();
        assert_eq!(v, vec![a, b, c]);
    }

    #[test]
    fn contains_key_basic() {
        let net = p("10.0.0.0/8");
        let host = p("10.1.2.3/32");
        let (matches, exact, common, _) = Prefix::contains_key(net, host);
        assert!(matches);
        assert!(!exact);
        assert_eq!(common, 8);
    }

    #[test]
    fn contains_key_exact() {
        let pf = p("10.0.0.0/8");
        let (matches, exact, common, _) = Prefix::contains_key(pf, pf);
        assert!(matches);
        assert!(exact);
        assert_eq!(common, 8);
    }

    #[test]
    fn compare_disjoint() {
        let a = p("10.0.0.0/8");
        let b = p("192.168.0.0/16");
        let (result, _, _, _) = Prefix::compare_keys(a, b);
        assert_eq!(result, CompareResult::Disjoint);
    }

    #[test]
    fn truncate() {
        let pf = p("10.255.0.0/16");
        assert_eq!(pf.truncate(8), p("10.0.0.0/8"));
    }

    #[test]
    fn count_prefixes_bad_length() {
        let err = p("203.0.113.0/24").count_prefixes(33).unwrap_err();
        assert_eq!(
            err,
            crate::CountPrefixesError::LengthExceedsMax {
                length: 33,
                max: 32
            }
        );
    }

    #[test]
    fn count_prefixes_same_length() {
        assert_eq!(p("203.0.113.0/24").count_prefixes(24), Ok(1));
    }

    #[test]
    fn count_prefixes_shorter_than_prefix() {
        assert_eq!(p("203.0.113.0/24").count_prefixes(23), Ok(0));
    }

    #[test]
    fn count_prefixes_30() {
        assert_eq!(p("203.0.113.0/24").count_prefixes(30), Ok(0x40));
    }

    #[test]
    fn count_prefixes_26() {
        assert_eq!(p("203.0.113.0/24").count_prefixes(26), Ok(4));
    }

    #[test]
    fn num_addresses_slash_zero() {
        assert_eq!(p("0.0.0.0/0").num_addresses(), 1u128 << 32);
    }

    #[test]
    fn num_addresses_slash_24() {
        assert_eq!(p("10.0.0.0/24").num_addresses(), 256);
    }
}
