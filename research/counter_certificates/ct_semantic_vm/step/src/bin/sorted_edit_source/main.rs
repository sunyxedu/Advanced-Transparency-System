//! Prove a sorted occurrence transition and optionally connect its terminal cut to the original issuers.
#![no_main]
use risc0_zkvm::{guest::env, sha::Digest};
use std::{
    collections::{BTreeMap, BTreeSet},
    io::Read,
};
#[allow(dead_code)]
#[path = "../monotone_graph/wire.rs"]
mod wire;
mod index {
    pub use crate::wire::{hash, Hash};
}
mod edit;
#[allow(dead_code)]
#[path = "../../../../checkpoint_hash.rs"]
mod native;
use edit::{Node, Row};
use wire::{h, hash, Hash, Input};

#[derive(Clone, Copy)]
struct Cut {
    epoch: u32,
    size: u64,
    raw: Hash,
    chain: Hash,
    flat: Node,
}
impl Cut {
    fn genesis() -> Self {
        Self {
            epoch: 0,
            size: 0,
            raw: hash(b""),
            chain: hash(b"CPCHAIN0"),
            flat: Node::empty(),
        }
    }
    fn parse(r: &mut Input) -> Self {
        Self {
            epoch: r.u32(),
            size: r.u64(),
            raw: r.hash(),
            chain: r.hash(),
            flat: Node(r.u64(), r.hash()),
        }
    }
    fn wire(&self) -> Vec<u8> {
        let mut data = self.epoch.to_be_bytes().to_vec();
        data.extend(self.size.to_be_bytes());
        data.extend(self.raw);
        data.extend(self.chain);
        data.extend(self.flat.0.to_be_bytes());
        data.extend(self.flat.1);
        data
    }
}
#[derive(Default)]
struct Peaks(Vec<(u32, Hash)>);
impl Peaks {
    fn resume(r: &mut Input, n: u64, expected: Hash) -> Self {
        let mut forest = Self::default();
        for level in (0..64).rev() {
            if n >> level & 1 == 1 {
                forest.0.push((level, r.hash()));
            }
        }
        assert_eq!(forest.root(), expected);
        forest
    }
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
            .reduce(|r, l| h(&[1], &[&l, &r]))
            .unwrap_or_else(|| hash(b""))
    }
}

fn previous(r: &mut Input, bootstrap: Hash, step: Hash, policy: Hash, mode: u8) -> (Cut, Hash) {
    if mode == 0 {
        return (Cut::genesis(), hash(b""));
    }
    let journal = r.field();
    let image = if mode == 1 { bootstrap } else { step };
    env::verify(Digest::from(image), journal).unwrap();
    let mut old = Input(journal);
    match mode {
        1 => assert_eq!(old.take(8), b"BHclaim1"),
        2 | 3 => {
            assert_eq!(
                old.take(8),
                if mode == 2 { b"EBcore01" } else { b"EBbound1" }
            );
            assert_eq!((old.hash(), old.hash()), (bootstrap, step));
            if mode == 3 {
                assert_eq!(old.take(8), b"BHclaim1");
            }
        }
        _ => panic!("different prefix program"),
    }
    assert_eq!(old.hash(), policy);
    let cut = Cut::parse(&mut old);
    assert!(cut.epoch > 0 && u64::from(cut.epoch) <= cut.size);
    let catalogue = old.hash();
    if mode != 2 {
        let refs = old.byte();
        assert!((1..=2).contains(&refs));
        old.take(usize::from(refs) * 64);
    }
    old.done();
    (cut, catalogue)
}

fn issuer(journal: &[u8], cut: Cut) -> (bool, (u8, Hash, Hash)) {
    let mut r = Input(journal);
    let ordinary = match r.take(8) {
        b"BIclaim1" => true,
        b"BGclaim2" => false,
        _ => panic!("unknown issuer"),
    };
    assert_eq!(r.byte(), 2);
    let bits = r.byte();
    assert!((1..64).contains(&bits) && u64::from(cut.epoch) < 1u64 << bits);
    let profile = (bits, r.hash(), r.hash());
    for initial in [true, false] {
        let expect = if initial { Cut::genesis() } else { cut };
        assert_eq!(r.u64(), u64::from(expect.epoch));
        if !ordinary {
            r.hash();
            assert_eq!(r.byte(), b'C');
        }
        assert_eq!(r.u64(), expect.size);
        if !ordinary {
            r.u64();
            r.u64();
        }
        assert_eq!(r.hash(), expect.raw);
        if ordinary {
            r.hash();
        }
        assert_eq!(r.hash(), expect.chain);
        if !ordinary {
            r.hash();
            r.hash();
        }
        let history = r.hash();
        if initial {
            assert_eq!(history, hash(b""));
        }
    }
    r.done();
    (ordinary, profile)
}

fn update(r: &mut Input, cut: &mut Cut, raw: &mut Peaks, policy: Hash) {
    let base = cut.size;
    let count = r.u32();
    let amount = r.u32();
    assert!((1..=1 << 20).contains(&count));
    let end = base.checked_add(u64::from(count)).unwrap();
    let mut tiles = Vec::new();
    for width in native::widths(base, u64::from(count)) {
        let value = r.hash();
        raw.add(width.ilog2(), value);
        tiles.push(value);
    }
    let mut groups = Vec::new();
    let mut keys = BTreeSet::new();
    for _ in 0..amount {
        let key = r.hash();
        assert!(keys.insert(key));
        let kind = r.byte();
        let first = r.u64();
        let (last, n) = match kind {
            0 => (first, 1),
            1 => (r.u64(), r.u64()),
            _ => panic!("bad group"),
        };
        let node = native::History {
            first,
            last,
            count: n,
            root: r.hash(),
        };
        node.check();
        assert_eq!(kind == 0, n == 1);
        assert!(base <= first && last < end);
        groups.push((key, node));
    }
    let frame = native::statement(policy, base, u64::from(count), &tiles, &groups);
    let mut fresh: Vec<Row> = Vec::new();
    let mut values = BTreeMap::new();
    for (k, expected) in groups {
        let mut g = native::Group::default();
        for _ in 0..expected.count {
            let p = r.u64();
            let value = r.hash();
            assert!(base <= p && p < end);
            assert_eq!(*values.entry(p).or_insert(value), value);
            g.push(native::History::atom(p, value));
            fresh.push(((k, p), value));
        }
        assert_eq!(g.root(), expected);
    }
    fresh.sort_unstable_by_key(|row| row.0);
    assert!(fresh.windows(2).all(|w| w[0].0 < w[1].0));
    cut.flat = edit::apply(r.field(), base, cut.flat, &fresh);
    cut.epoch = cut.epoch.checked_add(1).unwrap();
    cut.size = end;
    cut.raw = raw.root();
    cut.chain = h(b"CPCHAIN1", &[&cut.chain, &frame]);
}

risc0_zkvm::guest::entry!(main);
fn main() {
    let mut input = Vec::new();
    env::stdin().read_to_end(&mut input).unwrap();
    let mut r = Input(&input);
    assert_eq!(r.take(8), b"EBinput1");
    let bootstrap = r.hash();
    let step = r.hash();
    let policy = r.hash();
    let mode = r.byte();
    let (mut cut, mut catalogue) = previous(&mut r, bootstrap, step, policy, mode);
    let frames = r.u32();
    if frames > 0 {
        let mut raw = Peaks::resume(&mut r, cut.size, cut.raw);
        let mut releases = Peaks::resume(&mut r, u64::from(cut.epoch), catalogue);
        for _ in 0..frames {
            update(&mut r, &mut cut, &mut raw, policy);
            releases.add(0, h(&[0], &[b"BHcut001", &cut.wire()]));
        }
        catalogue = releases.root();
    }
    let count = r.byte();
    assert!(count <= 2 && (frames > 0 || mode == 2 && count > 0));
    let mut claim = (if count == 0 { b"EBcore01" } else { b"EBbound1" }).to_vec();
    claim.extend(bootstrap);
    claim.extend(step);
    if count != 0 {
        claim.extend(b"BHclaim1");
    }
    claim.extend(policy);
    claim.extend(cut.wire());
    claim.extend(catalogue);
    if count != 0 {
        claim.push(count);
        let mut kinds = BTreeSet::new();
        let mut profile = None;
        for _ in 0..count {
            let image = r.hash();
            let journal = r.field();
            env::verify(Digest::from(image), journal).unwrap();
            let (kind, p) = issuer(journal, cut);
            assert!(kinds.insert(kind) && profile.is_none_or(|v| v == p));
            profile = Some(p);
            claim.extend(image);
            claim.extend(hash(journal));
        }
    }
    r.done();
    env::commit_slice(&claim);
}
