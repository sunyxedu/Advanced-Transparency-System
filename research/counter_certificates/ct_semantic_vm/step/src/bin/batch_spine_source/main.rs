#![no_main]

use risc0_zkvm::guest::env;
use std::io::Read;

#[allow(dead_code)]
#[path = "../monotone_graph/wire.rs"]
mod wire;
mod index { pub use crate::wire::{hash, Hash}; }
#[allow(dead_code)]
#[path = "../../../../checkpoint_hash.rs"]
mod native;
#[path = "../backward_radix_source/origin.rs"]
mod origin;
mod slots;
mod spine;

struct Issues(Vec<(u32,wire::Hash)>);

impl Issues {
    fn push(&mut self, epoch: u64, end: u64, raw: wire::Hash, chain: wire::Hash, state: &spine::History) {
        let mut node=wire::h(b"SpCut001",&[&epoch.to_be_bytes(), &end.to_be_bytes(), &state.slots.to_be_bytes(),
            &1u64.to_be_bytes(),&raw,&chain,&state.token]);
        let mut level=0;
        while self.0.last().is_some_and(|p|p.0==level) {
            node=wire::h(b"SpIss001",&[&self.0.pop().unwrap().1,&node]);
            level+=1;
        }
        self.0.push((level,node));
    }
    fn root(&self) -> wire::Hash {
        self.0.iter().rev().map(|x|x.1).reduce(|r,l|wire::h(b"SpIss001",&[&l,&r])).unwrap()
    }
}

risc0_zkvm::guest::entry!(main);
fn main() {
    let mut bytes=Vec::new();
    env::stdin().read_to_end(&mut bytes).unwrap();
    let mut input=wire::Input(&bytes);
    assert_eq!(input.take(8), b"SpInput1");
    let mut source=origin::Origin::begin(&mut input);
    let (mut registry,sentinel)=slots::Registry::new();
    let mut state=spine::History::new(sentinel);
    let mut issues=Issues(Vec::new());
    let mut raw=wire::hash(&[]);
    issues.push(0,0,raw,source.chain,&state);
    for e in 1..=source.epochs {
        let frame=source.frame(&mut input);
        let changed=registry.changes(&frame.mapped,&source.names);
        state.publish(u64::from(e),&changed);
        raw=frame.root;
        issues.push(u64::from(e),source.base,raw,source.chain,&state);
    }
    input.done();
    source.finish();
    let mut journal=b"SpSrc001".to_vec();
    for digest in [source.image,source.policy,source.journal_hash] { journal.extend_from_slice(&digest); }
    for integer in [u64::from(source.epochs),source.end] { journal.extend_from_slice(&integer.to_be_bytes()); }
    journal.extend_from_slice(&raw);
    journal.extend_from_slice(&source.chain);
    for integer in [state.slots,1u64] { journal.extend_from_slice(&integer.to_be_bytes()); }
    journal.extend_from_slice(&state.token);
    journal.extend_from_slice(&issues.root());
    env::commit_slice(&journal);
}
