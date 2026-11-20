pub fn valid_mode(mode:u8)->bool { matches!(mode,1..=7|9) }

pub fn empty_domain(mode:u8)->&'static [u8] {
    match mode {
        2|4=>b"BMEMPTY1",
        7|9=>b"BALNONE1",
        1|3|5|6=>b"NPROUTE0",
        _=>panic!("unknown directory mode"),
    }
}
