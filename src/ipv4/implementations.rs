impl crate::ipv4::Address for std::net::Ipv4Addr {
    type UI = u32;

    fn octets(&self) -> [u8; 4] {
        self.octets()
    }

    fn mask_for_length(bits: u32) -> Self {
        let ui = if bits == 0 {
            0
        } else {
            u32::MAX << (32 - bits)
        };
        Self::from(ui)
    }

    fn common_prefix_length(self, other: Self) -> u32 {
        (u32::from(self) ^ u32::from(other)).leading_zeros()
    }

    fn bit_at(self, pos: u32) -> bool {
        debug_assert!(pos < 32);
        u32::from(self) & (1u32 << (31 - pos)) != 0
    }
}
