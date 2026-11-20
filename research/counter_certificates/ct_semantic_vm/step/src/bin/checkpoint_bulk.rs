#![no_main]
use risc0_zkvm::{guest::env,sha::{Impl,Sha256}};
use std::io::Read;
use ct_semantic_step::balance::checkpoint as modes;
risc0_zkvm::guest::entry!(main);

const POLICY: [u8;32] = include!("../../../policy_id.rs");

fn size(input: &mut impl Read) -> u32 {
    let mut bytes=[0;4];
    input.read_exact(&mut bytes).unwrap();
    u32::from_le_bytes(bytes)
}

fn main() {
    let mut reader=env::stdin();
    let mut mode=[0];
    reader.read_exact(&mut mode).unwrap();
    assert!(modes::valid_mode(mode[0]));
    let count=size(&mut reader);
    assert!(count <= 1 << 20);
    let mut state=[0;72];
    state[8..40].copy_from_slice(Impl::hash_bytes(&[]).as_bytes());
    let empty=modes::empty_domain(mode[0]);
    state[40..].copy_from_slice(Impl::hash_bytes(empty).as_bytes());
    let source_image=ct_semantic_step::source_id();
    for _ in 0..count {
        let length=size(&mut reader);
        let mut tape=(&mut reader).take(u64::from(length));
        let out=ct_semantic_step::balance::checkpoint::transition(&mut tape,|s|env::verify(source_image,&s[..]).unwrap());
        assert_eq!(tape.limit(),0);
        assert_eq!(out.len(),185);
        assert_eq!(&out[..8],b"CPSTEP01");
        assert_eq!(out[8..40],POLICY);
        assert_eq!(out[40],mode[0]);
        assert_eq!(out[41..113],state);
        assert!(out[113..121] > state[..8]);
        state.copy_from_slice(&out[113..]);
    }
    assert_eq!(reader.read(&mut [0]).unwrap(),0);
    env::commit_slice(b"CPROOT01");
    env::commit_slice(&POLICY);
    env::commit_slice(&mode);
    env::commit_slice(&state);
}
