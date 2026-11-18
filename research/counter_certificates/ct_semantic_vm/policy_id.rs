{
    const fn digit(byte: u8) -> u8 {
        match byte {
            b'0'..=b'9' => byte - b'0',
            b'a'..=b'f' => byte - b'a' + 10,
            _ => panic!("the configured policy digest must be lowercase hexadecimal"),
        }
    }
    const fn decode(text: &str) -> [u8; 32] {
        let data = text.as_bytes();
        assert!(data.len() == 64);
        let mut result = [0; 32];
        let mut i = 0;
        while i < result.len() {
            result[i] = digit(data[2*i]) * 16 + digit(data[2*i+1]);
            i += 1;
        }
        result
    }
    match option_env!("VINDEX_POLICY_SHA256") {
        Some(text) => decode(text),
        None => decode("e773dff5876963a255a19c4023e7fa396a24aaf5a237a6f014943f03ac877c36"),
    }
}
