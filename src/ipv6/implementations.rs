impl crate::ipv6::Address for std::net::Ipv6Addr {
    const BITS: u8 = 128;

    fn octets(&self) -> [u8; 16] {
        self.octets()
    }
}
