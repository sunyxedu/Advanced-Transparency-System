#![no_main]

#[allow(dead_code)]
#[path = "../monotone_graph/cells.rs"]
mod cells;
#[path = "../../../../checkpoint_pause.rs"]
mod claims;
#[path = "../../../../checkpoint_hash.rs"]
mod original;
#[allow(dead_code)]
#[path = "../monotone_graph/source.rs"]
mod source;
#[path = "../monotone_graph/wire.rs"]
mod wire;

use cells::{Body, Cut, Rules};
use risc0_zkvm::{guest::env, sha::Digest};
use std::io::Read;
use wire::{h, Input};
pub mod index {
    pub use super::wire::{hash, Hash};
}

risc0_zkvm::guest::entry!(main);

fn main() {
    let mut data = Vec::new();
    env::stdin().read_to_end(&mut data).unwrap();
    let mut input = Input(&data);
    assert_eq!(input.take(8), b"MGsegin1");
    let mode = input.byte();
    let (bits, scope, policy, initial, image) = input.profile();
    match mode {
        0 => assert_eq!(initial, h(b"MGstateless1", &[&image])),
        1 => assert_eq!(initial, image),
        _ => panic!("unknown source ABI"),
    };
    let rules = Rules::new(scope, initial, bits);
    let start = input.u64();
    let Some(Body::Cut(old)) = Body::parse(input.take(153)) else {
        panic!("missing initial source state")
    };
    assert_eq!(old.rows, 0);
    if start == 0 {
        assert_eq!(
            old,
            Cut {
                rows: 0,
                ..rules.genesis()
            }
        );
    }
    let mut peaks = Vec::new();
    for bit in (0..64).rev() {
        let width = 1u64 << bit;
        if old.size & width != 0 {
            peaks.push((width, input.hash()));
        }
    }
    let mut received = peaks.iter().rev().map(|(_, digest)| *digest);
    let previous_raw = received
        .next()
        .map(|last| received.fold(last, |r, l| h(&[1], &[&l, &r])))
        .unwrap_or_else(|| wire::hash(&[]));
    assert_eq!(previous_raw, old.raw);
    let count = input.u32();
    let end = start.checked_add(u64::from(count)).unwrap();
    assert!(count > 0 && end < rules.stride);
    let mut current = old.clone();
    for no in start + 1..=end {
        let j = input.take(124);
        let next = if mode == 0 {
            env::verify(image, j).unwrap();
            initial
        } else {
            let post = input.hash();
            assert_ne!(post, [0; 32]);
            let claim = claims::paused(Digest::from(current.vm), Digest::from(post), j);
            env::verify_integrity(&claim).unwrap();
            post
        };
        current = source::advance_to(
            &rules, no, &current, next, &policy, j, &mut input, &mut peaks,
        );
    }
    input.done();
    let mut journal = b"MGsrc001".to_vec();
    journal.extend_from_slice(&[mode, bits]);
    journal.extend_from_slice(&scope);
    journal.extend_from_slice(&start.to_be_bytes());
    journal.extend_from_slice(&end.to_be_bytes());
    journal.extend(old.wire());
    journal.extend(current.wire());
    env::commit_slice(&journal);
}
