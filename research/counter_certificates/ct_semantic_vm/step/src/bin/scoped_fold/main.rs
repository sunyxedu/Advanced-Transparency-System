//! Prove a memory composition given an externally authenticated ordered list of scoped statements.
#![no_main]
use risc0_zkvm::guest::env;
use std::io::Read;
mod contract;
mod many;
#[path = "../monotone_graph/wire.rs"]
mod wire;
use contract::Suite;
use wire::{h, Input};

risc0_zkvm::guest::entry!(main);
fn main() {
    let mut input = Vec::new();
    env::stdin().read_to_end(&mut input).unwrap();
    let mut r = Input(&input);
    assert_eq!(r.take(8), b"SCfold01");
    let bits = r.byte();
    let scope = r.hash();
    let suite = Suite::new(scope, bits);
    let count = r.u32();
    assert!(count as usize <= r.0.len() / 50);
    let start = r.0;
    let roots: Vec<_> = (0..count).map(|_| suite.read(&mut r)).collect();
    let headers = &start[..start.len() - r.0.len()];
    let ledger = h(b"SCledger", &[&suite.domain, &count.to_be_bytes(), headers]);
    let result = match r.byte() {
        0 => suite.binary(&roots, &mut r),
        1 => many::compose(&suite, &roots, &mut r),
        _ => panic!("unknown memory fold"),
    };
    r.done();
    let mut journal = b"SCclaim1".to_vec();
    journal.push(bits);
    journal.extend(scope);
    journal.extend(count.to_be_bytes());
    journal.extend(ledger);
    result.encode(&mut journal);
    env::commit_slice(&journal);
}
