//! Same original frequency input and source authority, with the existing B+ target.
#![no_main]

use risc0_zkvm::{guest::env, sha::Digest};
use std::{collections::BTreeSet, io::Read};

#[allow(dead_code)]
#[path = "../monotone_graph/wire.rs"]
mod wire;
mod index {
    pub use crate::wire::{hash, Hash};
}
#[allow(dead_code)]
#[path = "../../../../checkpoint_hash.rs"]
mod native;
#[path = "../flat_sorted_source/pages.rs"]
mod pages;
use wire::{h, hash, Hash, Input};

#[derive(Default)]
struct Peaks(Vec<(u32, Hash)>);

impl Peaks {
    fn add(&mut self, mut level: u32, mut node: Hash) {
        while self.0.last().is_some_and(|p| p.0 == level) {
            node = h(&[1], &[&self.0.pop().unwrap().1, &node]);
            level += 1;
        }
        assert!(self.0.last().is_none_or(|p| p.0 > level));
        self.0.push((level, node));
    }

    fn root(&self) -> Hash {
        self.0
            .iter()
            .rev()
            .map(|p| p.1)
            .reduce(|r, l| h(&[1], &[&l, &r]))
            .unwrap()
    }
}

risc0_zkvm::guest::entry!(main);
fn main() {
    let mut data = Vec::new();
    env::stdin().read_to_end(&mut data).unwrap();
    let mut r = Input(&data);
    assert_eq!(r.take(8), b"FQinput1");
    let image = r.hash();
    let prior = r.field();
    env::verify(Digest::from(image), prior).unwrap();
    let mut source = Input(prior);
    assert_eq!(source.take(8), b"CPCARRY1");
    let policy = source.hash();
    let end = source.u64();
    let epochs = source.u32();
    let target = source.hash();
    source.done();
    assert!(epochs > 0);
    let mut routes = Vec::new();
    let mut distinct = BTreeSet::new();
    let mut previous = None;
    for _ in 0..r.u32() {
        let name = r.field();
        assert!((1..=1024).contains(&name.len()) && name.iter().all(|v| (33..=126).contains(v)));
        assert!(previous.is_none_or(|p| p < name));
        previous = Some(name);
        let key = h(b"BRROUT01", &[name]);
        assert!(distinct.insert(key));
        routes.push(key);
    }
    let mut used = vec![false; routes.len()];
    let mut out = b"FQBplus1".to_vec();
    out.extend(image);
    out.extend(policy);
    out.extend(hash(prior));
    out.extend(epochs.to_be_bytes());
    let mut base = 0u64;
    let mut raw = Peaks::default();
    let mut history = Peaks::default();
    let mut directory = pages::Directory::default();
    let mut chain = hash(b"CPCHAIN0");
    for epoch in 1..=epochs {
        let count = u64::from(r.u32());
        let stop = base.checked_add(count).unwrap();
        assert!(0 < count && count <= 1 << 20 && stop <= end);
        let mut tiles = Vec::new();
        for size in native::widths(base, count) {
            let node = r.hash();
            tiles.push(node);
            raw.add(size.ilog2(), node);
        }
        let mapped = r.u32();
        assert!(u64::from(mapped) <= count);
        let mut atoms = Vec::new();
        let mut prev = None;
        for _ in 0..mapped {
            let rel = r.u32();
            assert!(u64::from(rel) < count && prev.is_none_or(|p| p < rel));
            prev = Some(rel);
            let value = r.hash();
            atoms.push((
                native::History::atom(base + u64::from(rel), value),
                value,
                false,
            ));
        }
        let mut groups = Vec::new();
        let mut rows = Vec::new();
        let mut prev = None;
        let touched = r.u32() as usize;
        assert!(touched <= routes.len());
        for _ in 0..touched {
            let k = r.u32() as usize;
            assert!(prev.is_none_or(|p| p < k));
            prev = Some(k);
            used[k] = true;
            let len = r.u32();
            assert!(len > 0 && len <= mapped);
            let mut group = native::Group::default();
            let mut prev = None;
            for _ in 0..len {
                let pos = r.u32() as usize;
                assert!(prev.is_none_or(|p| p < pos));
                prev = Some(pos);
                let (original, payload, seen) = &mut atoms[pos];
                *seen = true;
                group.push(*original);
                rows.push((pages::Key(routes[k], original.first), *payload));
            }
            groups.push((routes[k], group.root()));
        }
        assert!(atoms.iter().all(|a| a.2));
        chain = h(
            b"CPCHAIN1",
            &[
                &chain,
                &native::statement(policy, base, count, &tiles, &groups),
            ],
        );
        directory.append_frame(&mut rows);
        let native = directory.root();
        let raw_root = raw.root();
        let mut cut = b"BHcut001".to_vec();
        cut.extend(epoch.to_be_bytes());
        cut.extend(stop.to_be_bytes());
        cut.extend(raw_root);
        cut.extend(chain);
        cut.extend(native.count.to_be_bytes());
        cut.extend(native.digest);
        history.add(0, h(&[0], &[&cut]));
        out.extend_from_slice(&cut[12..]);
        base = stop;
    }
    r.done();
    assert!(used.into_iter().all(|v| v));
    assert_eq!((base, chain), (end, target));
    out.extend(history.root());
    env::commit_slice(&out);
}
