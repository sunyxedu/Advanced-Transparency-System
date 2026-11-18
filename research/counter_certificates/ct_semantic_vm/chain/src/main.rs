#![no_main]
use std::io::Read;
use risc0_zkvm::{guest::env, sha::{Digest,Impl,Sha256}};
risc0_zkvm::guest::entry!(main);

const POLICY: [u8;32] =
    include!("../../policy_id.rs");

fn main() {
    let pin=env!("CT_STEP_IMAGE_ID");
    assert_eq!(pin.len(),64);
    let mut bytes=[0u8;32];
    for (i,b) in bytes.iter_mut().enumerate() {
        *b=u8::from_str_radix(&pin[2*i..2*i+2],16).unwrap();
    }
    let image=Digest::from(bytes);
    let empty=Impl::hash_bytes(&[]);
    let mut state=[0u8;104];
    for h in state[8..].chunks_exact_mut(32) { h.copy_from_slice(empty.as_bytes()); }
    let mut input=env::stdin();
    let mut size=[0u8;4];
    input.read_exact(&mut size).unwrap();
    let count=u32::from_le_bytes(size);
    assert!(count<=1<<20);
    for _ in 0..count {
        let mut journal=[0u8;248];
        input.read_exact(&mut journal).unwrap();
        assert_eq!(&journal[..8],b"CTSTEP02");
        assert_eq!(journal[8..40],POLICY);
        assert_eq!(journal[40..144],state);
        assert!(journal[144..152]>state[..8]);
        env::verify(image,&journal[..]).unwrap();
        state.copy_from_slice(&journal[144..]);
    }
    assert_eq!(input.read(&mut [0u8;1]).unwrap(),0);
    env::commit_slice(b"CTCHAIN2");
    env::commit_slice(&POLICY);
    env::commit_slice(&state);
}
