use crate::ipv4::{Prefix, Range, Set};

impl Set for std::net::Ipv4Addr {
    type Address = Self;

    fn is_empty(&self) -> bool {
        false
    }
}

impl Range for std::net::Ipv4Addr {
    fn first(&self) -> Self {
        *self
    }

    fn last(&self) -> Self {
        *self
    }
}

impl crate::ipv4::Prefix for std::net::Ipv4Addr {
    fn address(&self) -> Self {
        *self
    }

    fn length(&self) -> u8 {
        <Self as crate::ipv4::Address>::BITS
    }

    unsafe fn unsafe_new(ip: Self, _length: u8) -> Self {
        ip
    }
}

impl crate::ipv4::Address for std::net::Ipv4Addr {
    const BITS: u8 = 32;

    fn octets(&self) -> [u8; 4] {
        self.octets()
    }
}

impl Set for ipnet::Ipv4Net {
    type Address = std::net::Ipv4Addr;

    fn is_empty(&self) -> bool {
        false
    }
}

impl Range for ipnet::Ipv4Net {
    fn first(&self) -> std::net::Ipv4Addr {
        self.address() & self.mask()
    }

    fn last(&self) -> std::net::Ipv4Addr {
        self.address() | !self.mask()
    }
}

impl crate::ipv4::Prefix for ipnet::Ipv4Net {
    fn address(&self) -> std::net::Ipv4Addr {
        self.addr()
    }

    fn length(&self) -> u8 {
        self.prefix_len()
    }

    unsafe fn unsafe_new(ip: std::net::Ipv4Addr, length: u8) -> Self {
        Self::new(ip, length).unwrap_unchecked()
    }
}

impl Set for std::ops::RangeInclusive<std::net::Ipv4Addr> {
    type Address = std::net::Ipv4Addr;

    fn is_empty(&self) -> bool {
        false
    }
}

impl Range for std::ops::RangeInclusive<std::net::Ipv4Addr> {
    fn first(&self) -> std::net::Ipv4Addr {
        *self.start()
    }

    fn last(&self) -> std::net::Ipv4Addr {
        *self.end()
    }
}

impl Set for crate::set::Set<ipnet::Ipv4Net> {
    type Address = std::net::Ipv4Addr;

    fn is_empty(&self) -> bool {
        self.is_empty()
    }
}
