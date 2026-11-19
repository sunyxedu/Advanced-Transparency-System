#![no_main]
use risc0_zkvm::{
    guest::env,
    sha::{Digest, Impl, Sha256},
};
use std::io::Read;
risc0_zkvm::guest::entry!(main);

const POLICY: [u8; 32] = include!("../../../policy_id.rs");

fn main() {
    let pin = option_env!("CT_BALANCE_STEP_IMAGE_ID").expect("missing trusted balance step image");
    assert_eq!(pin.len(), 64);
    let mut id = [0; 32];
    for (i, byte) in id.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&pin[2 * i..2 * i + 2], 16).unwrap();
    }
    let image = Digest::from(id);
    let mut input = env::stdin();
    let mut bits = [0; 1];
    input.read_exact(&mut bits).unwrap();
    assert!(bits[0] == 0x21 || bits[0] == 0x22 || (0x11..=0x18).contains(&bits[0]) || (0x31..=0x38).contains(&bits[0]) || (0x51..=0x58).contains(&bits[0])
            || (0x61..=0x68).contains(&bits[0]) || (0x71..=0x78).contains(&bits[0])
            || (0x91..=0x98).contains(&bits[0]) || (0xb1..=0xb8).contains(&bits[0]) || (0xd1..=0xd8).contains(&bits[0])
            || (1..=8).contains(&(bits[0] & 0x3f)));
    let mut count = [0; 4];
    input.read_exact(&mut count).unwrap();
    let count = u32::from_le_bytes(count);
    assert!(count <= 1 << 20);
    let mut state = [0; 168];
    let mut empty_belt = [0; 37];
    empty_belt[0] = 0x2a;
    state[8..40].copy_from_slice(Impl::hash_bytes(&empty_belt).as_bytes());
    for _ in 0..count {
        let mut child = [0; 377];
        input.read_exact(&mut child).unwrap();
        assert_eq!(&child[..8], b"BRSTEP01");
        assert_eq!(child[8..40], POLICY);
        assert_eq!(child[40], bits[0]);
        assert_eq!(child[41..209], state);
        assert!(child[209..217] > state[..8]);
        env::verify(image, &child[..]).unwrap();
        state.copy_from_slice(&child[209..]);
    }
    assert_eq!(input.read(&mut [0; 1]).unwrap(), 0);
    env::commit_slice(b"BRROOT01");
    env::commit_slice(&POLICY);
    env::commit_slice(&bits);
    env::commit_slice(&state);
}
