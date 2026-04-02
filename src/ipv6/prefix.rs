use std::fmt;
use std::net::Ipv6Addr;

use crate::trie::PrefixKey;

#[derive(Debug, thiserror::Error)]
pub enum ParseError {
    #[error(transparent)]
    Address(#[from] std::net::AddrParseError),
    #[error("mask length {0} exceeds 128")]
    MaskLengthExceeds(u32),
    #[error("prefix length {0} exceeds 128")]
    PrefixLengthExceeds(u32),
    #[error("invalid prefix: {0}")]
    InvalidPrefix(String),
}

pub const ADDRESS_BITS: u32 = 128;

/// An IPv6 prefix mask.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Default)]
pub struct Mask {
    ui: u128,
}

impl Mask {
    pub fn from_length(length: u32) -> Result<Self, ParseError> {
        if length > ADDRESS_BITS {
            return Err(ParseError::MaskLengthExceeds(length));
        }
        Ok(length_to_mask(length))
    }

    pub fn length(self) -> u32 {
        self.ui.leading_ones()
    }
}

fn length_to_mask(length: u32) -> Mask {
    Mask {
        ui: if length == 0 {
            0
        } else {
            u128::MAX << (ADDRESS_BITS - length)
        },
    }
}

/// An IPv6 prefix: address + mask length.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub struct Prefix {
    pub(crate) addr: Ipv6Addr,
    pub(crate) length: u32,
}

impl Default for Prefix {
    fn default() -> Self {
        Prefix {
            addr: Ipv6Addr::UNSPECIFIED,
            length: 0,
        }
    }
}

impl Prefix {
    pub fn from_address_length(addr: Ipv6Addr, length: u32) -> Result<Self, ParseError> {
        if length > ADDRESS_BITS {
            return Err(ParseError::PrefixLengthExceeds(length));
        }
        Ok(Prefix { addr, length })
    }

    pub fn address(self) -> Ipv6Addr {
        self.addr
    }

    pub fn mask(self) -> Mask {
        length_to_mask(self.length)
    }

    pub fn network(self) -> Prefix {
        Prefix {
            addr: Ipv6Addr::from(u128::from(self.addr) & self.mask().ui),
            length: self.length,
        }
    }

    pub fn broadcast(self) -> Prefix {
        Prefix {
            addr: Ipv6Addr::from(u128::from(self.addr) | !self.mask().ui),
            length: self.length,
        }
    }

    pub fn num_addresses(self) -> u128 {
        if self.length == 0 {
            u128::MAX
        } else {
            1u128 << (ADDRESS_BITS - self.length)
        }
    }
}

impl TryFrom<(Ipv6Addr, u32)> for Prefix {
    type Error = ParseError;

    fn try_from((addr, length): (Ipv6Addr, u32)) -> Result<Self, ParseError> {
        Prefix::from_address_length(addr, length)
    }
}

impl std::str::FromStr for Prefix {
    type Err = ParseError;

    fn from_str(s: &str) -> Result<Self, ParseError> {
        let (addr_str, len_str) = s
            .split_once('/')
            .ok_or_else(|| ParseError::InvalidPrefix(s.to_string()))?;
        let addr: Ipv6Addr = addr_str.parse()?;
        let length = len_str
            .parse::<u32>()
            .map_err(|_| ParseError::InvalidPrefix(s.to_string()))?;
        Prefix::from_address_length(addr, length)
    }
}

impl fmt::Display for Prefix {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.addr, self.length)
    }
}

// ── PrefixKey impl ────────────────────────────────────────────────────────────

impl PrefixKey for Prefix {
    fn length(self) -> u32 {
        self.length
    }

    fn truncate(self, bits: u32) -> Self {
        let mask = if bits == 0 {
            0u128
        } else {
            u128::MAX << (ADDRESS_BITS - bits)
        };
        Prefix {
            addr: Ipv6Addr::from(u128::from(self.addr) & mask),
            length: bits,
        }
    }

    fn halves(self) -> (Self, Self) {
        debug_assert!(self.length < ADDRESS_BITS, "cannot split a host prefix");
        let next_len = self.length + 1;
        let left = Prefix {
            addr: self.addr,
            length: next_len,
        };
        let right_bit = 1u128 << (ADDRESS_BITS - 1 - self.length);
        let right = Prefix {
            addr: Ipv6Addr::from(u128::from(self.addr) | right_bit),
            length: next_len,
        };
        (left, right)
    }

    fn num_addresses(self) -> u128 {
        if self.length == 0 {
            u128::MAX
        } else {
            1u128 << (ADDRESS_BITS - self.length)
        }
    }

    fn contains_key(shorter: Self, longer: Self) -> (bool, bool, u32, usize) {
        debug_assert!(shorter.length <= longer.length);
        let mask = if shorter.length == 0 {
            0u128
        } else {
            u128::MAX << (ADDRESS_BITS - shorter.length)
        };
        let s = u128::from(shorter.addr);
        let l = u128::from(longer.addr);
        let matches = s & mask == l & mask;
        let (common, exact) = if matches {
            (shorter.length, shorter.length == longer.length)
        } else {
            ((s ^ l).leading_zeros(), false)
        };
        let child = if !exact {
            let pivot = if common < ADDRESS_BITS {
                1u128 << (ADDRESS_BITS - 1 - common)
            } else {
                0
            };
            usize::from(l & pivot != 0)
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

    fn p(s: &str) -> Prefix {
        s.parse().unwrap()
    }

    #[test]
    fn prefix_round_trip() {
        let pf: Prefix = "2001:db8::/32".parse().unwrap();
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
