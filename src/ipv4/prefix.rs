use std::fmt;
use std::net::Ipv4Addr;

use crate::trie::PrefixKey;

#[derive(Debug, thiserror::Error)]
pub enum ParseError {
    #[error(transparent)]
    Address(#[from] std::net::AddrParseError),
    #[error("mask length {0} exceeds 32")]
    MaskLengthExceeds(u32),
    #[error("prefix length {0} exceeds 32")]
    PrefixLengthExceeds(u32),
    #[error("invalid prefix: {0}")]
    InvalidPrefix(String),
}

pub const ADDRESS_BITS: u32 = 32;

/// An IPv4 prefix mask.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Default)]
pub struct Mask {
    ui: u32,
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

impl fmt::Display for Mask {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", Ipv4Addr::from(self.ui))
    }
}

fn length_to_mask(length: u32) -> Mask {
    Mask {
        ui: if length == 0 {
            0
        } else {
            u32::MAX << (ADDRESS_BITS - length)
        },
    }
}

/// An IPv4 prefix: address + mask length.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub struct Prefix {
    pub(crate) addr: Ipv4Addr,
    pub(crate) length: u32,
}

impl Default for Prefix {
    fn default() -> Self {
        Prefix {
            addr: Ipv4Addr::UNSPECIFIED,
            length: 0,
        }
    }
}

impl Prefix {
    pub fn from_address_length(addr: Ipv4Addr, length: u32) -> Result<Self, ParseError> {
        if length > ADDRESS_BITS {
            return Err(ParseError::PrefixLengthExceeds(length));
        }
        Ok(Prefix { addr, length })
    }

    pub fn address(self) -> Ipv4Addr {
        self.addr
    }

    pub fn mask(self) -> Mask {
        length_to_mask(self.length)
    }

    pub fn network(self) -> Prefix {
        Prefix {
            addr: Ipv4Addr::from(u32::from(self.addr) & self.mask().ui),
            length: self.length,
        }
    }

    pub fn broadcast(self) -> Prefix {
        Prefix {
            addr: Ipv4Addr::from(u32::from(self.addr) | !self.mask().ui),
            length: self.length,
        }
    }

    pub fn num_addresses(self) -> u64 {
        1u64 << (ADDRESS_BITS - self.length)
    }
}

impl TryFrom<(Ipv4Addr, u32)> for Prefix {
    type Error = ParseError;

    fn try_from((addr, length): (Ipv4Addr, u32)) -> Result<Self, ParseError> {
        Prefix::from_address_length(addr, length)
    }
}

impl std::str::FromStr for Prefix {
    type Err = ParseError;

    fn from_str(s: &str) -> Result<Self, ParseError> {
        let (addr_str, len_str) = s
            .split_once('/')
            .ok_or_else(|| ParseError::InvalidPrefix(s.to_string()))?;
        let addr: Ipv4Addr = addr_str.parse()?;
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
            0u32
        } else {
            u32::MAX << (ADDRESS_BITS - bits)
        };
        Prefix {
            addr: Ipv4Addr::from(u32::from(self.addr) & mask),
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
        let right_bit = 1u32 << (ADDRESS_BITS - 1 - self.length);
        let right = Prefix {
            addr: Ipv4Addr::from(u32::from(self.addr) | right_bit),
            length: next_len,
        };
        (left, right)
    }

    fn num_addresses(self) -> u128 {
        1u128 << (ADDRESS_BITS - self.length)
    }

    fn contains_key(shorter: Self, longer: Self) -> (bool, bool, u32, usize) {
        debug_assert!(shorter.length <= longer.length);
        let mask = if shorter.length == 0 {
            0u32
        } else {
            u32::MAX << (ADDRESS_BITS - shorter.length)
        };
        let s = u32::from(shorter.addr);
        let l = u32::from(longer.addr);
        let matches = s & mask == l & mask;
        let (common, exact) = if matches {
            (shorter.length, shorter.length == longer.length)
        } else {
            ((s ^ l).leading_zeros(), false)
        };
        let child = if !exact {
            let pivot = if common < ADDRESS_BITS {
                1u32 << (ADDRESS_BITS - 1 - common)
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
        let pf = "192.168.1.0/24".parse::<Prefix>().unwrap();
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
}
