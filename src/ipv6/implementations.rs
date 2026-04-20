impl crate::ipv6::Address for std::net::Ipv6Addr {
    type UI = u128;

    fn octets(&self) -> [u8; 16] {
        self.octets()
    }

    fn mask_for_length(bits: u32) -> Self {
        let ui = if bits == 0 {
            0
        } else {
            u128::MAX << (128 - bits)
        };
        Self::from(ui)
    }

    fn common_prefix_length(self, other: Self) -> u32 {
        (u128::from(self) ^ u128::from(other)).leading_zeros()
    }

    fn bit_at(self, pos: u32) -> bool {
        debug_assert!(pos < 128);
        u128::from(self) & (1u128 << (127 - pos)) != 0
    }
}
