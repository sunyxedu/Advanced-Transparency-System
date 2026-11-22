//! Verify complete original occurrence-group openings and certify every released B+ directory root.
#![no_main]
use risc0_zkvm::{guest::env, sha::Digest};
use std::collections::{BTreeMap, BTreeSet};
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
mod pages;

use native::{Group, History};
use pages::{Directory, Key};
use wire::{h, hash, Hash, Input};

#[derive(Default)]
struct Peaks(Vec<(u32, Hash)>);

impl Peaks {
    fn add(&mut self, mut level: u32, mut value: Hash) {
        while self.0.last().is_some_and(|(l, _)| *l == level) {
            value = h(&[1], &[&self.0.pop().unwrap().1, &value]);
            level += 1;
        }
        assert!(self.0.last().is_none_or(|(l, _)| *l > level));
        self.0.push((level, value));
    }
    fn root(&self) -> Hash {
        self.0
            .iter()
            .rev()
            .map(|(_, v)| *v)
            .reduce(|right, left| h(&[1], &[&left, &right]))
            .unwrap_or_else(|| hash(b""))
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct SourceCut {
    epoch: u64,
    size: u64,
    raw: Hash,
    chain: Hash,
}

fn endpoint(r: &mut Input, ordinary: bool) -> (SourceCut, Hash) {
    let epoch = r.u64();
    let size;
    let raw;
    let chain;
    if ordinary {
        size = r.u64();
        raw = r.hash();
        r.hash(); // native BI mapping
        chain = r.hash();
    } else {
        r.hash(); // native BG2 mapping
        assert_eq!(r.byte(), b'C');
        size = r.u64();
        r.u64();
        r.u64(); // genuine native event and row counts
        raw = r.hash();
        chain = r.hash();
        r.hash();
        r.hash(); // native source journal and locator tape
    }
    (
        SourceCut {
            epoch,
            size,
            raw,
            chain,
        },
        r.hash(),
    )
}

fn prior(data: &[u8]) -> (bool, (u8, Hash, Hash), SourceCut) {
    let mut r = Input(data);
    let ordinary = match r.take(8) {
        b"BIclaim1" => true,
        b"BGclaim2" => false,
        _ => panic!("wrong native issuer"),
    };
    assert_eq!(r.byte(), 2);
    let bits = r.byte();
    assert!((1..64).contains(&bits));
    let profile = (bits, r.hash(), r.hash());
    let (old, history) = endpoint(&mut r, ordinary);
    assert!(
        old == SourceCut {
            epoch: 0,
            size: 0,
            raw: hash(b""),
            chain: hash(b"CPCHAIN0")
        }
    );
    assert_eq!(history, hash(b""));
    let (last, _) = endpoint(&mut r, ordinary);
    assert!(0 < last.epoch && last.epoch < 1u64 << bits);
    r.done();
    (ordinary, profile, last)
}

fn descriptor(r: &mut Input) -> History {
    let kind = r.byte();
    let first = r.u64();
    let (last, count) = match kind {
        0 => (first, 1),
        1 => (r.u64(), r.u64()),
        _ => panic!("invalid original group tag"),
    };
    assert_eq!(kind == 0, count == 1);
    let v = History {
        first,
        last,
        count,
        root: r.hash(),
    };
    v.check();
    v
}

risc0_zkvm::guest::entry!(main);
fn main() {
    let mut input = Vec::new();
    env::stdin().read_to_end(&mut input).unwrap();
    let mut r = Input(&input);
    assert_eq!(r.take(8), b"BHinput1");
    let policy = r.hash();
    let assumptions = r.byte();
    assert!((1..=2).contains(&assumptions));
    let mut certified = Vec::new();
    let mut kinds = BTreeSet::new();
    let mut pinned = None;
    for _ in 0..assumptions {
        let image = r.hash();
        let journal = r.field();
        env::verify(Digest::from(image), journal).unwrap();
        let (kind, contract, terminal) = prior(journal);
        assert!(kinds.insert(kind));
        assert!(pinned.is_none_or(|previous| previous == (contract, terminal)));
        pinned = Some((contract, terminal));
        certified.extend(image);
        certified.extend(hash(journal));
    }
    let epochs = r.u32();
    assert!(epochs > 0 && u64::from(epochs) == pinned.unwrap().1.epoch);
    let mut size = 0u64;
    let mut chain = hash(b"CPCHAIN0");
    let mut raw = Peaks::default();
    let mut cuts = Peaks::default();
    let mut pages = Directory::default();
    for epoch in 1..=epochs {
        let base = size;
        let count = r.u32();
        let amount = r.u32();
        assert!((1..=1 << 20).contains(&count));
        let end = base.checked_add(u64::from(count)).unwrap();
        let mut tiles = Vec::new();
        for width in native::widths(base, u64::from(count)) {
            let value = r.hash();
            tiles.push(value);
            raw.add(width.ilog2(), value);
        }
        let mut groups = Vec::new();
        let mut seen = BTreeSet::new();
        for _ in 0..amount {
            let key = r.hash();
            assert!(seen.insert(key));
            let full = descriptor(&mut r);
            assert!(base <= full.first && full.last < end);
            groups.push((key, full));
        }
        let statement = native::statement(policy, base, u64::from(count), &tiles, &groups);
        chain = h(b"CPCHAIN1", &[&chain, &statement]);
        let mut rows = Vec::new();
        let mut by_position = BTreeMap::new();
        for (key, expected) in groups {
            let mut checked = Group::default();
            for _ in 0..expected.count {
                let pos = r.u64();
                let leaf = r.hash();
                assert!(base <= pos && pos < end);
                assert_eq!(*by_position.entry(pos).or_insert(leaf), leaf);
                checked.push(History::atom(pos, leaf));
                rows.push((Key(key, pos), leaf));
            }
            assert_eq!(checked.root(), expected);
        }
        size = end;
        pages.append_frame(&mut rows);
        let sorted = pages.root();
        cuts.add(
            0,
            h(
                &[0],
                &[
                    b"BHcut001",
                    &epoch.to_be_bytes(),
                    &size.to_be_bytes(),
                    &raw.root(),
                    &chain,
                    &sorted.count.to_be_bytes(),
                    &sorted.digest,
                ],
            ),
        );
    }
    r.done();
    let raw_root = raw.root();
    assert!(
        pinned.unwrap().1
            == SourceCut {
                epoch: u64::from(epochs),
                size,
                raw: raw_root,
                chain
            }
    );
    let flat = pages.root();
    let mut claim = b"BHclaim1".to_vec();
    claim.extend(policy);
    claim.extend(epochs.to_be_bytes());
    claim.extend(size.to_be_bytes());
    claim.extend(raw_root);
    claim.extend(chain);
    claim.extend(flat.count.to_be_bytes());
    claim.extend(flat.digest);
    claim.extend(cuts.root());
    claim.push(assumptions);
    claim.extend(certified);
    env::commit_slice(&claim);
}
