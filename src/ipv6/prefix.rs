#![allow(private_bounds)]

use std::fmt;
use std::marker::PhantomData;

use crate::ipv6::Address;
use crate::trie::PrefixKey;

trait AddressOps: Address {
    fn mask_for_length(bits: u32) -> Self;
    fn common_prefix_length(self, other: Self) -> u32;
    fn bit_at(self, pos: u32) -> bool;
}

impl AddressOps for std::net::Ipv6Addr {
    fn mask_for_length(bits: u32) -> Self {
        let ui = if bits == 0 { 0 } else { u128::MAX << (128 - bits) };
        Self::from(ui)
    }

    fn common_prefix_length(self, other: Self) -> u32 {
        (u128::from(self) ^ u128::from(other)).leading_zeros()
    }

    fn bit_at(self, pos: u32) -> bool {
        debug_assert!(pos < 128);
        u128::from(self) & (1u128 << (127 - pos)) != 0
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

/// An IPv6 prefix mask.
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

/// An IPv6 prefix: address + mask length.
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
    /// Returns `Err(LengthExceedsMax)` if `target_length > 128`.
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
    use std::net::Ipv6Addr;

    fn p(s: &str) -> Prefix<Ipv6Addr> {
        s.parse().unwrap()
    }

    #[test]
    fn prefix_round_trip() {
        let pf: Prefix<Ipv6Addr> = "2001:db8::/32".parse().unwrap();
        assert_eq!(pf.length, 32);
        assert_eq!(pf.to_string(), "2001:db8::/32");
    }

    #[test]
    fn prefix_try_from() {
        let addr: Ipv6Addr = "2001:db8::".parse().unwrap();
        let pf = Prefix::try_from((addr, 32)).unwrap();
        assert_eq!(pf, p("2001:db8::/32"));
        assert!(Prefix::try_from((addr, 129)).is_err());
    }

    #[test]
    fn prefix_ord() {
        let a = p("2001:db8::/32");
        let b = p("2001:db8::/48");
        let c = p("fc00::/7");
        let mut v = vec![c, b, a];
        v.sort();
        assert_eq!(v, vec![a, b, c]);
    }

    #[test]
    fn contains_key_basic() {
        let net = p("2001:db8::/32");
        let host = p("2001:db8::1/128");
        let (matches, exact, common, _) = Prefix::contains_key(net, host);
        assert!(matches);
        assert!(!exact);
        assert_eq!(common, 32);
    }

    #[test]
    fn contains_key_exact() {
        let pf = p("2001:db8::/32");
        let (matches, exact, common, _) = Prefix::contains_key(pf, pf);
        assert!(matches);
        assert!(exact);
        assert_eq!(common, 32);
    }

    #[test]
    fn compare_disjoint() {
        let a = p("2001:db8::/32");
        let b = p("fc00::/7");
        let (result, _, _, _) = Prefix::compare_keys(a, b);
        assert_eq!(result, CompareResult::Disjoint);
    }

    #[test]
    fn truncate() {
        let pf = p("2001:db8:cafe::1/128");
        assert_eq!(pf.truncate(32), p("2001:db8::/32"));
    }
}
