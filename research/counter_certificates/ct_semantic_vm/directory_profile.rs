pub fn is_packet(code: u8) -> bool {
    (1..=8).contains(&(code & 15)) && matches!(code >> 4, 1 | 3 | 5 | 6 | 7 | 9 | 11 | 13 | 14)
}

pub fn supported(code: u8) -> bool {
    is_packet(code) || (0x21..=0x24).contains(&code) || (1..=8).contains(&(code & 0x3f))
}
