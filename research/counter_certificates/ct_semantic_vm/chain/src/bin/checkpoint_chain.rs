#![no_main]
use risc0_zkvm::{guest::env, sha::{Digest, Impl, Sha256}};
use std::io::Read;
risc0_zkvm::guest::entry!(main);

const POLICY: [u8;32] = include!("../../../policy_id.rs");

fn main() {
    let hex = option_env!("CT_CHECKPOINT_STEP_IMAGE_ID").expect("missing checkpoint step image ID");
    let mut id = [0;32];
    assert_eq!(hex.len(),64);
    for (i, b) in id.iter_mut().enumerate() {
        *b = u8::from_str_radix(&hex[2*i..2*i+2],16).unwrap();
    }
    let mut reader = env::stdin();
    let mut mode = [0];
    reader.read_exact(&mut mode).unwrap();
    assert!((1..=6).contains(&mode[0]));
    let mut count = [0;4];
    reader.read_exact(&mut count).unwrap();
    let count = u32::from_le_bytes(count);
    assert!(count <= 1 << 20);
    let mut state = [0;72];
    state[8..40].copy_from_slice(Impl::hash_bytes(&[]).as_bytes());
    state[40..].copy_from_slice(Impl::hash_bytes(if mode[0] == 2 || mode[0] == 4 {b"BMEMPTY1"} else {b"NPROUTE0"}).as_bytes());
    for _ in 0..count {
        let mut child = [0;185];
        reader.read_exact(&mut child).unwrap();
        assert_eq!(&child[..8],b"CPSTEP01");
        assert_eq!(child[8..40],POLICY);
        assert_eq!(child[40],mode[0]);
        assert_eq!(child[41..113],state);
        assert!(child[113..121] > state[..8]);
        env::verify(Digest::from(id),&child[..]).unwrap();
        state.copy_from_slice(&child[113..]);
    }
    assert_eq!(reader.read(&mut [0]).unwrap(),0);
    env::commit_slice(b"CPROOT01");
    env::commit_slice(&POLICY);
    env::commit_slice(&mode);
    env::commit_slice(&state);
}
