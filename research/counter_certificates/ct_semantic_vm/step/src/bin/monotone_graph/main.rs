#![no_main]

mod cells;
mod proof;
mod source;

use std::io::Read;
use risc0_zkvm::guest::env;
use cells::{Body, Cut, Rules};
use index::{hash, Hash};

pub mod index {
    use risc0_zkvm::sha::{Impl, Sha256};
    pub type Hash = [u8; 32];
    pub fn hash(data: &[u8]) -> Hash {
        Impl::hash_bytes(data).as_bytes().try_into().unwrap()
    }
}

#[path = "../../../../checkpoint_hash.rs"]
mod original;

struct Input<'a>(&'a [u8]);

impl<'a> Input<'a> {
    fn take(&mut self, count: usize) -> &'a [u8] {
        let (head, rest) = self.0.split_at(count);
        self.0 = rest;
        head
    }
    fn byte(&mut self) -> u8 { self.take(1)[0] }
    fn u32(&mut self) -> u32 { u32::from_be_bytes(self.take(4).try_into().unwrap()) }
    fn u64(&mut self) -> u64 { u64::from_be_bytes(self.take(8).try_into().unwrap()) }
    fn hash(&mut self) -> Hash { self.take(32).try_into().unwrap() }
    fn field(&mut self) -> &'a [u8] {
        let n = self.u32() as usize;
        self.take(n)
    }
    fn done(&self) { assert!(self.0.is_empty()); }
}

fn h(tag: &[u8], parts: &[&[u8]]) -> Hash {
    let mut data = Vec::with_capacity(tag.len() + parts.iter().map(|p| p.len()).sum::<usize>());
    data.extend_from_slice(tag);
    for part in parts { data.extend_from_slice(part); }
    hash(&data)
}

risc0_zkvm::guest::entry!(main);

fn main() {
    let mut wire = Vec::new();
    env::stdin().read_to_end(&mut wire).unwrap();
    let mut input = Input(&wire);
    assert_eq!(input.take(8), b"MGguest1");
    let mode = input.byte();
    assert!(mode <= 1);
    let bits = input.byte();
    let origin = input.field();
    let policy = input.hash();
    let initial = input.hash();
    let image = input.hash();
    let scope = h(b"MGscope1", &[&(origin.len() as u64).to_be_bytes(), origin, &policy, &initial, &image, &[bits]]);
    let rules = Rules::new(scope, initial, bits);
    let before = input.hash();
    let after = input.hash();
    let opened = proof::verify(&rules, before, after, input.field());
    let mut journal = b"MGclaim1".to_vec();
    journal.extend_from_slice(&[mode, bits]);
    for v in [&scope, &before, &after] { journal.extend_from_slice(v); }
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
            let parsed = source::advance(&rules, u64::from(no), &previous, &policy, j, &mut input, &mut peaks);
            let addr = rules.addr(2, u64::from(no));
            let Some(Body::Cut(cut)) = &opened.get(&addr).unwrap().1 else { panic!("missing original cut"); };
            // The source is independent of row allocation. The graph verified the mint high-water.
            assert_eq!(*cut, Cut { rows: cut.rows, ..parsed });
            previous = cut.clone();
        }
        journal.extend_from_slice(&u64::from(frames).to_be_bytes());
        journal.extend_from_slice(&previous.wire());
    }
    input.done();
    env::commit_slice(&journal);
}
