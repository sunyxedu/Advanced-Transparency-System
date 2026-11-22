//! Extend an authenticated open range band and permanently freeze completed bands in raw-time order.
#![no_main]
use risc0_zkvm::{guest::env, sha::Digest};
use std::io::Read;
#[allow(dead_code)]
#[path = "../monotone_graph/wire.rs"]
mod wire;
mod index {
    pub use crate::wire::{hash, Hash};
}
#[path = "../covering_history/capacities.rs"]
mod capacities;
#[allow(dead_code)]
#[path = "../sorted_edit_source/edit.rs"]
mod edit;
mod engine;
#[allow(dead_code)]
#[path = "../../../../checkpoint_hash.rs"]
mod native;
mod shape;
#[allow(dead_code)]
#[path = "../historical_layout_source/terms.rs"]
mod terms;
#[allow(dead_code)]
#[path = "../sorted_edit_source/transition.rs"]
mod transition;
use engine::State;
use wire::{Hash, Input};

fn prev(r: &mut Input, image: Hash, policy: Hash) -> (State, bool) {
    let tag = r.byte();
    assert!(tag <= 1);
    if tag == 0 {
        return (State::genesis(), false);
    }
    let journal = r.field();
    env::verify(Digest::from(image), journal).unwrap();
    let mut q = Input(journal);
    let tag = q.take(8);
    let core = tag == b"CAcore01";
    assert!(core || tag == b"CAclaim1");
    assert_eq!(q.hash(), image);
    assert_eq!(q.hash(), policy);
    let state = State::read(&mut q);
    let refs = q.byte();
    assert!((core && refs == 0) || (!core && (1..=2).contains(&refs)));
    q.take(usize::from(refs) * 64);
    q.done();
    (state, core)
}
risc0_zkvm::guest::entry!(main);
fn main() {
    let mut bytes = Vec::new();
    env::stdin().read_to_end(&mut bytes).unwrap();
    let mut r = Input(&bytes);
    assert_eq!(r.take(8), b"CAinput1");
    let image = r.hash();
    let policy = r.hash();
    let (state, was_core) = prev(&mut r, image, policy);
    let (state, refs) = engine::advance(&mut r, state, was_core, policy);
    let mut claim = if refs[0] == 0 {
        b"CAcore01".to_vec()
    } else {
        b"CAclaim1".to_vec()
    };
    claim.extend(image);
    claim.extend(policy);
    state.write(&mut claim);
    claim.extend(refs);
    env::commit_slice(&claim);
}
