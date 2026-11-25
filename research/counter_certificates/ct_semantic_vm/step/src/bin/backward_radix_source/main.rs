#![no_main]

use risc0_zkvm::guest::env;
use std::io::Read;

#[allow(dead_code)]
#[path = "../monotone_graph/wire.rs"]
mod wire;

mod index {
    pub use crate::wire::{hash, Hash};
}
#[allow(dead_code)]
#[path = "../../../../checkpoint_hash.rs"]
mod native;
mod origin;
mod radix;

risc0_zkvm::guest::entry!(main);
fn main() {
    let mut bytes = Vec::new();
    env::stdin().read_to_end(&mut bytes).unwrap();
    let mut input = wire::Input(&bytes);
    assert_eq!(input.take(8), b"RdInput1");
    let mut source = origin::Origin::begin(&mut input);
    let mut state = radix::State::genesis();
    let mut history = radix::History::new();
    let mut raw = wire::hash(&[]);
    history.push(0, 0, raw, source.chain, &state);
    for epoch in 1..=source.epochs {
        let frame = source.frame(&mut input);
        state.update(&frame.mapped, &source.names);
        raw = frame.root;
        history.push(epoch, source.base, raw, source.chain, &state);
    }
    input.done();
    source.finish();
    let mut journal = b"RdSrc001".to_vec();
    for digest in [source.image, source.policy, source.journal_hash] {
        journal.extend_from_slice(&digest);
    }
    journal.extend_from_slice(&source.epochs.to_be_bytes());
    journal.extend_from_slice(&source.end.to_be_bytes());
    journal.extend_from_slice(&raw);
    journal.extend_from_slice(&source.chain);
    journal.extend_from_slice(&state.seq.to_be_bytes());
    journal.extend_from_slice(&state.slot_count.to_be_bytes());
    journal.extend_from_slice(&state.last);
    journal.extend_from_slice(&history.root());
    env::commit_slice(&journal);
}
