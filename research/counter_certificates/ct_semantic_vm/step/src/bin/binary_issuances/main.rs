#![no_main]

#[path = "../../../../checkpoint_carry.rs"]
mod carry;
#[path = "../../../../checkpoint_pause.rs"]
mod claims;
#[allow(dead_code)]
#[path = "../monotone_graph/wire.rs"]
mod wire;

use risc0_zkvm::{guest::env, sha::Digest};
use std::io::Read;
use wire::{h, Hash, Input};

fn fold(peaks: &[Hash]) -> Hash {
    let mut it = peaks.iter().rev();
    let Some(right) = it.next() else {
        return wire::hash(b"");
    };
    it.fold(*right, |acc, left| h(&[1], &[left, &acc]))
}

risc0_zkvm::guest::entry!(main);
fn main() {
    let mut data = Vec::new();
    env::stdin().read_to_end(&mut data).unwrap();
    let mut r = Input(&data);
    assert_eq!(r.take(8), b"BIinput1");
    let mode = r.byte();
    let (bits, scope, policy, initial, image) = r.profile();
    wire::source_initial(mode, initial, image);
    let mut index = r.u64();
    let mut state: [u8; 72] = r.take(72).try_into().unwrap();
    let mut vm = r.hash();
    let mut peaks: Vec<_> = (0..index.count_ones()).map(|_| r.hash()).collect();
    if index == 0 {
        assert_eq!(&state[..8], &[0; 8]);
        assert_eq!(&state[8..40], &wire::hash(b""));
        assert_eq!(&state[40..], &wire::hash(b"BMEMPTY1"));
        assert_eq!(vm, initial);
    }
    let mut claim = b"BIclaim1".to_vec();
    claim.extend([mode, bits]);
    claim.extend(scope);
    claim.extend(image);
    claim.extend(index.to_be_bytes());
    claim.extend(state);
    claim.extend(vm);
    claim.extend(fold(&peaks));
    let n = r.u32();
    assert!(n > 0 && index.checked_add(u64::from(n)).unwrap() < 1u64 << bits);
    for _ in 0..n {
        let mut post = if mode == 1 { r.hash() } else { initial };
        assert_ne!(post, [0; 32]);
        let tape = r.field();
        let result =
            ct_semantic_step::balance::checkpoint::bulk_source_transition(tape, |journal| {
                assert_eq!(&journal[8..40], &policy);
                if mode == 0 {
                    env::verify(image, &journal[..]).unwrap();
                } else if mode == 1 {
                    env::verify_integrity(&claims::paused(
                        Digest::from(vm),
                        Digest::from(post),
                        journal,
                    ))
                    .unwrap();
                } else {
                    assert_eq!(&journal[..8], b"CPSRC001");
                    post = carry::add(vm, journal, wire::hash);
                }
            });
        assert_eq!(result.len(), 185);
        assert_eq!(&result[..8], b"CPSTEP01");
        assert_eq!(&result[8..40], &policy);
        assert_eq!(result[40], 4);
        assert_eq!(&result[41..113], &state);
        state.copy_from_slice(&result[113..]);
        vm = post;
        let mut leaf = h(
            &[0],
            &[b"BIissue1", &scope, &(index + 1).to_be_bytes(), &state, &vm],
        );
        for _ in 0..index.trailing_ones() {
            leaf = h(&[1], &[&peaks.pop().unwrap(), &leaf]);
        }
        peaks.push(leaf);
        index += 1;
    }
    r.done();
    if mode == 2 {
        let size = u64::from_be_bytes(state[..8].try_into().unwrap());
        let summary = carry::journal(policy, size, u32::try_from(index).unwrap(), vm);
        env::verify(image, &summary[..]).unwrap();
    }
    claim.extend(index.to_be_bytes());
    claim.extend(state);
    claim.extend(vm);
    claim.extend(fold(&peaks));
    env::commit_slice(&claim);
}
