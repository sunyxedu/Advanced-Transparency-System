#![no_main]
use std::io::Read;
use risc0_zkvm::{guest::env, sha::{Digest,Impl,Sha256}};
risc0_zkvm::guest::entry!(main);

const POLICY: [u8;32] = [0xe7,0x73,0xdf,0xf5,0x87,0x69,0x63,0xa2,0x55,0xa1,0x9c,0x40,0x23,0xe7,0xfa,0x39,
                         0x6a,0x24,0xaa,0xf5,0xa2,0x37,0xa6,0xf0,0x14,0x94,0x3f,0x03,0xac,0x87,0x7c,0x36];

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
