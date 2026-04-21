impl crate::ipv4::Address for std::net::Ipv4Addr {
    const BITS: u8 = 32;

    fn octets(&self) -> [u8; 4] {
        self.octets()
    }
}
