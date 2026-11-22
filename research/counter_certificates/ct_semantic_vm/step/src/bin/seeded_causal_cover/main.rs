//! Resume a genuine reclassified covering state, carrying all verifier identities into later publications.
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
#[allow(dead_code)]
#[path = "../causal_cover/engine.rs"]
mod engine;
#[allow(dead_code)]
#[path = "../../../../checkpoint_hash.rs"]
mod native;
#[path = "../causal_cover/shape.rs"]
mod shape;
#[allow(dead_code)]
#[path = "../historical_layout_source/terms.rs"]
mod terms;
#[allow(dead_code)]
#[path = "../sorted_edit_source/transition.rs"]
mod transition;
use wire::Input;
risc0_zkvm::guest::entry!(main);
fn main() {
    let mut input = Vec::new();
    env::stdin().read_to_end(&mut input).unwrap();
    let mut r = Input(&input);
    assert_eq!(r.take(8), b"CAinput2");
    let image = r.hash();
    let seed = r.hash();
    let covers = r.hash();
    let original = r.hash();
    let policy = r.hash();
    let direct = r.byte();
    assert!(direct <= 1);
    let journal = r.field();
    env::verify(
        Digest::from(if direct == 1 { seed } else { image }),
        journal,
    )
    .unwrap();
    let mut q = Input(journal);
    let tag = q.take(8);
    let was_core = if direct == 1 {
        assert_eq!(tag, b"CAseed01");
        false
    } else {
        assert!(tag == b"CAcore02" || tag == b"CAclaim2");
        assert_eq!(q.hash(), image);
        assert_eq!(q.hash(), seed);
        tag == b"CAcore02"
    };
    assert_eq!((q.hash(), q.hash(), q.hash()), (covers, original, policy));
    let state = engine::State::read(&mut q);
    let n = q.byte();
    assert!(was_core && n == 0 || !was_core && (1..=2).contains(&n));
    q.take(64 * usize::from(n));
    q.done();
    let (state, refs) = engine::advance(&mut r, state, was_core, policy);
    let mut out = if refs[0] == 0 {
        b"CAcore02".to_vec()
    } else {
        b"CAclaim2".to_vec()
    };
    out.extend(image);
    out.extend(seed);
    out.extend(covers);
    out.extend(original);
    out.extend(policy);
    state.write(&mut out);
    out.extend(refs);
    env::commit_slice(&out);
}
