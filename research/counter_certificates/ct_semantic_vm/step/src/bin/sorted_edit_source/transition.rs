use crate::{
    edit::{self, Node, Row},
    native,
    wire::{h, hash, Hash, Input},
};
use risc0_zkvm::{guest::env, sha::Digest};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct Cut {
    pub(crate) epoch: u32,
    pub(crate) size: u64,
    pub(crate) raw: Hash,
    pub(crate) chain: Hash,
    pub(crate) flat: Node,
}
impl Cut {
    pub(crate) fn genesis() -> Self {
        Self {
            epoch: 0,
            size: 0,
            raw: hash(b""),
            chain: hash(b"CPCHAIN0"),
            flat: Node::empty(),
        }
    }
    pub(crate) fn parse(r: &mut Input) -> Self {
        Self {
            epoch: r.u32(),
            size: r.u64(),
            raw: r.hash(),
            chain: r.hash(),
            flat: Node(r.u64(), r.hash()),
        }
    }
    pub(crate) fn wire(&self) -> Vec<u8> {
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
pub(crate) struct Peaks(Vec<(u32, Hash)>);
impl Peaks {
    pub(crate) fn resume(r: &mut Input, n: u64, expected: Hash) -> Self {
        let mut forest = Self::default();
        for level in (0..64).rev() {
            if n >> level & 1 == 1 {
                forest.0.push((level, r.hash()));
            }
        }
        assert_eq!(forest.root(), expected);
        forest
    }
    pub(crate) fn add(&mut self, mut level: u32, mut value: Hash) {
        while self.0.last().is_some_and(|(l, _)| *l == level) {
            value = h(&[1], &[&self.0.pop().unwrap().1, &value]);
            level += 1;
        }
        assert!(self.0.last().is_none_or(|(l, _)| *l > level));
        self.0.push((level, value));
    }
    pub(crate) fn root(&self) -> Hash {
        self.0
            .iter()
            .rev()
            .map(|(_, v)| *v)
            .reduce(|r, l| h(&[1], &[&l, &r]))
            .unwrap_or_else(|| hash(b""))
    }
}

pub(crate) fn previous(
    r: &mut Input,
    bootstrap: Hash,
    step: Hash,
    policy: Hash,
    mode: u8,
) -> (Cut, Hash) {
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

pub(crate) fn issuer(journal: &[u8], cut: Cut) -> (bool, (u8, Hash, Hash)) {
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

pub(crate) fn update(r: &mut Input, cut: &mut Cut, raw: &mut Peaks, policy: Hash) {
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
