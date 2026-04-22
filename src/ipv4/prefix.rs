use crate::ipv4::Address;
use crate::trie::PrefixKey;

fn mask_for_length<A: Address>(bits: u32) -> A {
    A::from(if bits == 0 {
        0u32
    } else {
        u32::MAX << (32 - bits)
    })
}

fn common_prefix_length<A: Address>(a: A, b: A) -> u32 {
    let (a, b): (u32, u32) = (a.into(), b.into());
    (a ^ b).leading_zeros()
}

fn bit_at<A: Address>(addr: A, pos: u32) -> bool {
    debug_assert!(pos < 32);
    let addr: u32 = addr.into();
    addr & (1u32 << (31 - pos)) != 0
}

impl PrefixKey for ipnet::Ipv4Net {
    const MAX_LEN: u32 = <std::net::Ipv4Addr as Address>::BITS as u32;

    fn length(self) -> u32 {
        <ipnet::Ipv4Net as crate::ipv4::Prefix>::length(&self) as u32
    }

    fn truncate(self, bits: u32) -> Self {
        let mask = mask_for_length::<std::net::Ipv4Addr>(bits);
        unsafe {
            <ipnet::Ipv4Net as crate::ipv4::Prefix>::unsafe_new(
                <ipnet::Ipv4Net as crate::ipv4::Prefix>::address(&self) & mask,
                bits as u8,
            )
        }
    }

    fn halves(self) -> (Self, Self) {
        <ipnet::Ipv4Net as crate::ipv4::Prefix>::halves(&self)
            .expect("cannot split a host prefix")
    }

    fn contains_key(shorter: Self, longer: Self) -> (bool, bool, u32, usize) {
        let shorter_len = <ipnet::Ipv4Net as crate::ipv4::Prefix>::length(&shorter) as u32;
        let longer_len = <ipnet::Ipv4Net as crate::ipv4::Prefix>::length(&longer) as u32;
        debug_assert!(shorter_len <= longer_len);
        let shorter_addr = <ipnet::Ipv4Net as crate::ipv4::Prefix>::address(&shorter);
        let longer_addr = <ipnet::Ipv4Net as crate::ipv4::Prefix>::address(&longer);
        let mask = mask_for_length::<std::net::Ipv4Addr>(shorter_len);
        let matches = shorter_addr & mask == longer_addr & mask;
        let (common, exact) = if matches {
            (shorter_len, shorter_len == longer_len)
        } else {
            (common_prefix_length(shorter_addr, longer_addr), false)
        };
        let child = if !exact {
            usize::from(bit_at(longer_addr, common))
        } else {
            0
        };
        (matches, exact, common, child)
    }
}

#[cfg(test)]
mod tests {
    use crate::trie::{CompareResult, PrefixKey};
    use std::net::Ipv4Addr;

    type P = ipnet::Ipv4Net;

    fn p(s: &str) -> P {
        s.parse().unwrap()
    }

    #[test]
    fn prefix_round_trip() {
        let pf: P = "192.168.1.0/24".parse().unwrap();
        assert_eq!(pf.to_string(), "192.168.1.0/24");
        assert_eq!(pf.prefix_len(), 24);
    }

    #[test]
    fn prefix_from_address_length() {
        let addr = Ipv4Addr::new(10, 0, 0, 0);
        let pf = <P as crate::ipv4::Prefix>::from_address_length(addr, 8).unwrap();
        assert_eq!(pf, p("10.0.0.0/8"));
        assert!(<P as crate::ipv4::Prefix>::from_address_length(addr, 33).is_err());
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
        let (matches, exact, common, _) = P::contains_key(net, host);
        assert!(matches);
        assert!(!exact);
        assert_eq!(common, 8);
    }

    #[test]
    fn contains_key_exact() {
        let pf = p("10.0.0.0/8");
        let (matches, exact, common, _) = P::contains_key(pf, pf);
        assert!(matches);
        assert!(exact);
        assert_eq!(common, 8);
    }

    #[test]
    fn compare_disjoint() {
        let a = p("10.0.0.0/8");
        let b = p("192.168.0.0/16");
        let (result, _, _, _) = P::compare_keys(a, b);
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
