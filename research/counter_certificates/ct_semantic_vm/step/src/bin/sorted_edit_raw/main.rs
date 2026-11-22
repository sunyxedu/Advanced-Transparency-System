//! Bind a recursively proved sorted occurrence catalogue to the existing cumulative mapper journal.
#![no_main]
use risc0_zkvm::{guest::env, sha::Digest};
use std::io::Read;
#[allow(dead_code)]
#[path = "../monotone_graph/wire.rs"]
mod wire;
use wire::Input;

risc0_zkvm::guest::entry!(main);
fn main() {
    let mut bytes = Vec::new();
    env::stdin().read_to_end(&mut bytes).unwrap();
    let mut r = Input(&bytes);
    assert_eq!(r.take(8), b"EBrawin1");
    let img = r.hash();
    let certificate = r.field();
    env::verify(Digest::from(img), certificate).unwrap();
    let mut state = Input(certificate);
    let tag = state.take(8);
    assert!(tag == b"EBcore01" || tag == b"EBbound1");
    let base = state.hash();
    assert_eq!(state.hash(), img);
    if tag == b"EBbound1" {
        assert_eq!(state.take(8), b"BHclaim1");
    }
    let entry = state.0;
    let policy = state.hash();
    let epoch = state.u32();
    let size = state.u64();
    assert!(epoch > 0 && u64::from(epoch) <= size);
    state.hash(); // Original raw Merkle root
    let chain = state.hash();
    state.u64(); // Number of sorted occurrences
    state.hash(); // Directory root
    state.hash(); // Issued cut catalogue root
    let projection = &entry[..entry.len() - state.0.len()];
    if tag == b"EBbound1" {
        let n = state.byte();
        assert!((1..=2).contains(&n));
        state.take(usize::from(n) * 64);
    }
    state.done();
    let mapper = r.hash();
    let journal = r.field();
    env::verify(Digest::from(mapper), journal).unwrap();
    let mut original = Input(journal);
    assert_eq!(original.take(8), b"CPCARRY1");
    assert_eq!(original.hash(), policy);
    assert_eq!(original.u64(), size);
    assert_eq!(original.u32(), epoch);
    assert_eq!(original.hash(), chain);
    original.done();
    r.done();
    let mut claim = b"EBraw001".to_vec();
    claim.extend(base);
    claim.extend(img);
    claim.extend(mapper);
    claim.extend(projection);
    env::commit_slice(&claim);
}
