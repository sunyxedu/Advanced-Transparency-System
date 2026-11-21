#![no_main]

mod cells;
mod proof;
mod source;
mod wire;

use cells::{Body, Cut, Rules};
use risc0_zkvm::guest::env;
use std::io::Read;
use wire::{h, Input};

pub mod index {
    pub use super::wire::{hash, Hash};
}

#[path = "../../../../checkpoint_hash.rs"]
mod original;

risc0_zkvm::guest::entry!(main);

fn main() {
    let mut wire = Vec::new();
    env::stdin().read_to_end(&mut wire).unwrap();
    let mut input = Input(&wire);
    assert_eq!(input.take(8), b"MGguest1");
    let mode = input.byte();
    assert!(mode <= 1);
    let (bits, scope, policy, initial, image) = input.profile();
    let rules = Rules::new(scope, initial, bits);
    let before = input.hash();
    let after = input.hash();
    let opened = proof::verify(&rules, before, after, input.field());
    let mut journal = b"MGclaim1".to_vec();
    journal.extend_from_slice(&[mode, bits]);
    for v in [&scope, &before, &after] {
        journal.extend_from_slice(v);
    }
    if mode == 1 {
        assert_eq!(initial, h(b"MGstateless1", &[&image]));
        assert_eq!(before, proof::genesis_root(&rules));
        let frames = input.u32();
        assert!(frames > 0 && u64::from(frames) < rules.stride);
        let mut previous = rules.genesis();
        let mut peaks = Vec::new();
        for no in 1..=frames {
            let j = input.take(124);
            env::verify(image, j).unwrap();
            let parsed = source::advance(
                &rules,
                u64::from(no),
                &previous,
                &policy,
                j,
                &mut input,
                &mut peaks,
            );
            let addr = rules.addr(2, u64::from(no));
            let Some(Body::Cut(cut)) = &opened.get(&addr).unwrap().1 else {
                panic!("missing original cut");
            };
            // The source is independent of row allocation. The graph verified the mint high-water.
            assert_eq!(
                *cut,
                Cut {
                    rows: cut.rows,
                    ..parsed
                }
            );
            previous = cut.clone();
        }
        journal.extend_from_slice(&u64::from(frames).to_be_bytes());
        journal.extend_from_slice(&previous.wire());
    }
    input.done();
    env::commit_slice(&journal);
}
