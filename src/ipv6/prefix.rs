use crate::ipv6::Address;
use crate::trie::PrefixKey;

fn mask_for_length<A: Address>(bits: u32) -> A {
    A::from(if bits == 0 {
        0u128
    } else {
        u128::MAX << (128 - bits)
    })
}

fn common_prefix_length<A: Address>(a: A, b: A) -> u32 {
    let (a, b): (u128, u128) = (a.into(), b.into());
    (a ^ b).leading_zeros()
}

fn bit_at<A: Address>(addr: A, pos: u32) -> bool {
    debug_assert!(pos < 128);
    let addr: u128 = addr.into();
    addr & (1u128 << (127 - pos)) != 0
}

impl PrefixKey for ipnet::Ipv6Net {
    const MAX_LEN: u32 = <std::net::Ipv6Addr as Address>::BITS as u32;

    fn length(self) -> u32 {
        <ipnet::Ipv6Net as crate::ipv6::Prefix>::length(&self) as u32
    }

    fn truncate(self, bits: u32) -> Self {
        let mask = mask_for_length::<std::net::Ipv6Addr>(bits);
        unsafe {
            <ipnet::Ipv6Net as crate::ipv6::Prefix>::unsafe_new(
                <ipnet::Ipv6Net as crate::ipv6::Prefix>::address(&self) & mask,
                bits as u8,
            )
        }
    }

    fn halves(self) -> (Self, Self) {
        <ipnet::Ipv6Net as crate::ipv6::Prefix>::halves(&self)
            .expect("cannot split a host prefix")
    }

    fn contains_key(shorter: Self, longer: Self) -> (bool, bool, u32, usize) {
        let shorter_len = <ipnet::Ipv6Net as crate::ipv6::Prefix>::length(&shorter) as u32;
        let longer_len = <ipnet::Ipv6Net as crate::ipv6::Prefix>::length(&longer) as u32;
        debug_assert!(shorter_len <= longer_len);
        let shorter_addr = <ipnet::Ipv6Net as crate::ipv6::Prefix>::address(&shorter);
        let longer_addr = <ipnet::Ipv6Net as crate::ipv6::Prefix>::address(&longer);
        let mask = mask_for_length::<std::net::Ipv6Addr>(shorter_len);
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
    use std::net::Ipv6Addr;

    type P = ipnet::Ipv6Net;

    fn p(s: &str) -> P {
        s.parse().unwrap()
    }

    #[test]
    fn prefix_round_trip() {
        let pf: P = "2001:db8::/32".parse().unwrap();
        assert_eq!(pf.prefix_len(), 32);
        assert_eq!(pf.to_string(), "2001:db8::/32");
    }

    #[test]
    fn prefix_from_address_length() {
        let addr: Ipv6Addr = "2001:db8::".parse().unwrap();
        let pf = <P as crate::ipv6::Prefix>::from_address_length(addr, 32).unwrap();
        assert_eq!(pf, p("2001:db8::/32"));
        assert!(<P as crate::ipv6::Prefix>::from_address_length(addr, 129).is_err());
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
        let (matches, exact, common, _) = P::contains_key(net, host);
        assert!(matches);
        assert!(!exact);
        assert_eq!(common, 32);
    }

    #[test]
    fn contains_key_exact() {
        let pf = p("2001:db8::/32");
        let (matches, exact, common, _) = P::contains_key(pf, pf);
        assert!(matches);
        assert!(exact);
        assert_eq!(common, 32);
    }

    #[test]
    fn compare_disjoint() {
        let a = p("2001:db8::/32");
        let b = p("fc00::/7");
        let (result, _, _, _) = P::compare_keys(a, b);
        assert_eq!(result, CompareResult::Disjoint);
    }

    #[test]
    fn truncate() {
        let pf = p("2001:db8:cafe::1/128");
        assert_eq!(pf.truncate(32), p("2001:db8::/32"));
    }

    #[test]
    fn count_prefixes_bad_length() {
        let err = p("2001:db8::/32").count_prefixes(129).unwrap_err();
        assert_eq!(
            err,
            crate::CountPrefixesError::LengthExceedsMax {
                length: 129,
                max: 128
            }
        );
    }

    #[test]
    fn count_prefixes_same_length() {
        assert_eq!(p("2001:db8::/32").count_prefixes(32), Ok(1));
    }

    #[test]
    fn count_prefixes_shorter_than_prefix() {
        assert_eq!(p("2001:db8::/32").count_prefixes(31), Ok(0));
    }

    #[test]
    fn count_prefixes_48() {
        assert_eq!(p("2001:db8::/32").count_prefixes(48), Ok(0x10000));
    }

    #[test]
    fn num_addresses_slash_zero() {
        assert_eq!(p("::/0").num_addresses(), u128::MAX);
    }

    #[test]
    fn num_addresses_slash_32() {
        assert_eq!(p("2001:db8::/32").num_addresses(), 1u128 << 96);
    }
}
