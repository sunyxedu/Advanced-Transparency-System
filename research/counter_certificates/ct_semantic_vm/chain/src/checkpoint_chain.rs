use risc0_zkvm::{guest::env, sha::{Digest,Impl,Sha256}};
use std::io::Read;

const POLICY: [u8;32] = include!("../../policy_id.rs");

fn image() -> Digest {
    let text = option_env!("CT_CHECKPOINT_STEP_IMAGE_ID").expect("missing checkpoint step image ID");
    assert_eq!(text.len(),64);
    let mut id = [0;32];
    for (i,b) in id.iter_mut().enumerate() {
        *b = u8::from_str_radix(&text[2*i..2*i+2],16).unwrap();
    }
    Digest::from(id)
}

pub fn run(interval:bool) {
    let mut reader = env::stdin();
    let mut mode = [0];
    reader.read_exact(&mut mode).unwrap();
    assert!((1..=6).contains(&mode[0]));
    let mut state = [0;72];
    if interval {
        reader.read_exact(&mut state[..40]).unwrap();
        assert!(u64::from_be_bytes(state[..8].try_into().unwrap()) < 1 << 31);
        if state[..8] == [0;8] {assert_eq!(&state[8..40],Impl::hash_bytes(&[]).as_bytes());}
    } else {state[8..40].copy_from_slice(Impl::hash_bytes(&[]).as_bytes());}
    let beginning: [u8;40] = state[..40].try_into().unwrap();
    let empty = if mode[0] == 2 || mode[0] == 4 {b"BMEMPTY1"} else {b"NPROUTE0"};
    state[40..].copy_from_slice(Impl::hash_bytes(empty).as_bytes());
    let mut count = [0;4];
    reader.read_exact(&mut count).unwrap();
    let count = u32::from_le_bytes(count);
    assert!(count <= 1 << 20 && (!interval || count != 0));
    let child_image = image();
    for _ in 0..count {
        let mut child = [0;185];
        reader.read_exact(&mut child).unwrap();
        assert_eq!(&child[..8],b"CPSTEP01");
        assert_eq!(child[8..40],POLICY);
        assert_eq!(child[40],mode[0]);
        assert_eq!(child[41..113],state);
        assert!(child[113..121] > state[..8]);
        env::verify(child_image,&child[..]).unwrap();
        state.copy_from_slice(&child[113..]);
    }
    assert_eq!(reader.read(&mut [0]).unwrap(),0);
    env::commit_slice(if interval {b"CPSPAN01"} else {b"CPROOT01"});
    env::commit_slice(&POLICY);
    env::commit_slice(&mode);
    if interval {env::commit_slice(&beginning);}
    env::commit_slice(&state);
}
