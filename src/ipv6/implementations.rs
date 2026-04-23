use crate::ipv6::{Prefix, Range, Set};

impl Set for std::net::Ipv6Addr {
    type Address = Self;

    fn is_empty(&self) -> bool {
        false
    }
}

impl Range for std::net::Ipv6Addr {
    fn first(&self) -> Self {
        *self
    }

    fn last(&self) -> Self {
        *self
    }
}

impl crate::ipv6::Prefix for std::net::Ipv6Addr {
    fn address(&self) -> Self {
        *self
    }

    fn length(&self) -> u8 {
        <Self as crate::ipv6::Address>::BITS
    }

    unsafe fn unsafe_new(ip: Self, _length: u8) -> Self {
        ip
    }
}

impl crate::ipv6::Address for std::net::Ipv6Addr {
    const BITS: u8 = 128;

    fn octets(&self) -> [u8; 16] {
        self.octets()
    }
}

impl Set for ipnet::Ipv6Net {
    type Address = std::net::Ipv6Addr;

    fn is_empty(&self) -> bool {
        false
    }
}

impl Range for ipnet::Ipv6Net {
    fn first(&self) -> std::net::Ipv6Addr {
        self.address() & self.mask()
    }

    fn last(&self) -> std::net::Ipv6Addr {
        self.address() | !self.mask()
    }
}

impl crate::ipv6::Prefix for ipnet::Ipv6Net {
    fn address(&self) -> std::net::Ipv6Addr {
        self.addr()
    }

    fn length(&self) -> u8 {
        self.prefix_len()
    }

    unsafe fn unsafe_new(ip: std::net::Ipv6Addr, length: u8) -> Self {
        Self::new(ip, length).unwrap_unchecked()
    }
}

impl Set for std::ops::RangeInclusive<std::net::Ipv6Addr> {
    type Address = std::net::Ipv6Addr;

    fn is_empty(&self) -> bool {
        false
    }
}

impl Range for std::ops::RangeInclusive<std::net::Ipv6Addr> {
    fn first(&self) -> std::net::Ipv6Addr {
        *self.start()
    }

    fn last(&self) -> std::net::Ipv6Addr {
        *self.end()
    }
}

impl Set for crate::set::Set<ipnet::Ipv6Net> {
    type Address = std::net::Ipv6Addr;

    fn is_empty(&self) -> bool {
        self.is_empty()
    }
}
