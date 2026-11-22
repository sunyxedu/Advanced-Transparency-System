//! Native parity harness for the exact guest core, including routes absent from the short real source prefixes.
use std::collections::BTreeMap;
use std::io::{Read, Write};

mod wire {
    use sha2::{Digest, Sha256};
    pub type Hash = [u8; 32];
    pub fn hash(bytes: &[u8]) -> Hash { Sha256::digest(bytes).into() }
    pub fn h(tag: &[u8], fields: &[&[u8]]) -> Hash {
        let mut state = Sha256::new();
        state.update(tag);
        for field in fields { state.update(field); }
        state.finalize().into()
    }
}
pub mod index { pub use super::wire::{hash, Hash}; }
#[allow(dead_code)]
#[path = "../checkpoint_hash.rs"]
mod original;
#[path = "../step/src/bin/online_slot_checkpoint/kernel.rs"]
mod kernel;
#[path = "../step/src/bin/online_slot_checkpoint/patricia.rs"]
mod patricia;

fn main() {
    let mut bytes = Vec::new();
    std::io::stdin().read_to_end(&mut bytes).unwrap();
    assert!(bytes.len() >= 32 && (bytes.len()-32)%88==0);
    let scope: wire::Hash = bytes[..32].try_into().unwrap();
    let mut states = BTreeMap::new();
    let mut root: Option<Box<patricia::Tree>> = None;
    let mut out = std::io::stdout().lock();
    for entry in bytes[32..].chunks_exact(88) {
        let key: wire::Hash = entry[..32].try_into().unwrap();
        let group = original::History {
            first: u64::from_be_bytes(entry[32..40].try_into().unwrap()),
            last: u64::from_be_bytes(entry[40..48].try_into().unwrap()),
            count: u64::from_be_bytes(entry[48..56].try_into().unwrap()),
            root: entry[56..].try_into().unwrap(),
        };
        group.check();
        let state = states.entry(key).or_insert_with(||kernel::Key::new(wire::hash(b"OSemptyF"),wire::hash(b"OSemptyB")));
        let leaf = state.update(&scope,&key,group);
        root = Some(patricia::Tree::put(root,key,leaf));
        out.write_all(&leaf).unwrap();
        out.write_all(root.as_ref().unwrap().digest()).unwrap();
    }
}
