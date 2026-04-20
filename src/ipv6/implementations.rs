impl crate::ipv6::Address for std::net::Ipv6Addr {
    type UI = u128;

    fn octets(&self) -> [u8; 16] {
        self.octets()
    }
}
