use crate::ipv6::Range;

impl crate::ipv6::Address for std::net::Ipv6Addr {
    const BITS: u8 = 128;

    fn octets(&self) -> [u8; 16] {
        self.octets()
    }
}

impl crate::ipv6::Prefix for ipnet::Ipv6Net {
    type Address = std::net::Ipv6Addr;

    fn address(&self) -> Self::Address {
        self.addr()
    }

    fn length(&self) -> u8 {
        self.prefix_len()
    }

    unsafe fn unsafe_new(ip: Self::Address, length: u8) -> Self {
        Self::new(ip, length).unwrap_unchecked()
    }
}

impl Range for std::ops::RangeInclusive<std::net::Ipv6Addr> {
    type Address = std::net::Ipv6Addr;

    fn first(&self) -> Self::Address {
        *self.start()
    }

    fn last(&self) -> Self::Address {
        *self.end()
    }
}
