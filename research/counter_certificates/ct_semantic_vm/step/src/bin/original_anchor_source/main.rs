//! Original authenticated key positions and native RFC subtree operands for selected issued endpoints.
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
#[allow(dead_code)]
#[path = "../../../../checkpoint_hash.rs"]
mod native;
use native::{Group, History};
use wire::{h, hash, Hash, Input};

type Span = (u64, u64);
type Nodes = BTreeMap<Span, Hash>;

#[derive(Default)]
struct Peaks(Vec<(u64, Hash)>);
impl Peaks {
    fn add(&mut self, mut width: u64, mut value: Hash) {
        while self.0.last().is_some_and(|x| x.0 == width) {
            value = h(&[1], &[&self.0.pop().unwrap().1, &value]);
            width = width.checked_mul(2).unwrap();
        }
        assert!(self.0.last().is_none_or(|x| x.0 > width));
        self.0.push((width, value));
    }
    fn root(&self) -> Hash {
        self.0
            .iter()
            .rev()
            .map(|x| x.1)
            .reduce(|r, l| h(&[1], &[&l, &r]))
            .unwrap_or_else(|| hash(b""))
    }
}

fn valid_span(n: u64, s: Span) {
    let (start, width) = s;
    assert!(width > 0 && start.checked_add(width).is_some_and(|end| end <= n));
    let (mut a, mut w) = (0, n);
    while w > width {
        let left = 1u64 << (w - 1).ilog2();
        if start < a + left {
            w = left;
        } else {
            a += left;
            w -= left;
        }
    }
    assert_eq!((a, w), s);
}

// Read a maximal partition of an original raw tile; no body outside the challenged boundaries is needed.
fn tile(r: &mut Input, a: u64, w: u64, boundaries: &[u64], nodes: &mut Nodes) -> Hash {
    let pivot = boundaries.partition_point(|&p| p <= a);
    let d = if pivot < boundaries.len() && boundaries[pivot] < a + w {
        let z = w / 2;
        assert!(z > 0);
        let l = tile(r, a, z, boundaries, nodes);
        let right = tile(r, a + z, z, boundaries, nodes);
        h(&[1], &[&l, &right])
    } else {
        r.hash()
    };
    nodes.insert((a, w), d);
    d
}

fn resolve(a: u64, w: u64, nodes: &mut Nodes) -> Hash {
    if let Some(v) = nodes.get(&(a, w)) {
        return *v;
    }
    assert!(w > 1);
    let k = 1u64 << (w - 1).ilog2();
    let l = resolve(a, k, nodes);
    let r = resolve(a + k, w - k, nodes);
    let v = h(&[1], &[&l, &r]);
    nodes.insert((a, w), v);
    v
}

fn descriptor(r: &mut Input) -> History {
    let tag = r.byte();
    let first = r.u64();
    let (last, count) = match tag {
        0 => (first, 1),
        1 => (r.u64(), r.u64()),
        _ => panic!("unknown original descriptor"),
    };
    assert_eq!(tag == 0, count == 1);
    let v = History {
        first,
        last,
        count,
        root: r.hash(),
    };
    v.check();
    v
}

struct Query {
    epoch: u32,
    n: u64,
    key: Hash,
    spans: Vec<Span>,
}

risc0_zkvm::guest::entry!(main);
fn main() {
    let mut bytes = Vec::new();
    env::stdin().read_to_end(&mut bytes).unwrap();
    let mut r = Input(&bytes);
    assert_eq!(r.take(8), b"OAinput1");
    let image = r.hash();
    let previous = r.take(84);
    let mut p = Input(previous);
    assert_eq!(p.take(8), b"CPCARRY1");
    let policy = p.hash();
    let terminal = p.u64();
    let epochs = p.u32();
    let last = p.hash();
    p.done();
    assert!(epochs > 0 && terminal >= u64::from(epochs));
    env::verify(Digest::from(image), previous).unwrap();
    let count = r.u32();
    assert!(count > 0);
    let mut queries = Vec::new();
    let mut bounds = BTreeSet::new();
    let mut needs = BTreeMap::<Hash, u32>::new();
    let mut prior = None;
    for _ in 0..count {
        let epoch = r.u32();
        let n = r.u64();
        let key = r.hash();
        assert!(epoch <= epochs && n <= terminal && prior.is_none_or(|old| old < (epoch, key)));
        prior = Some((epoch, key));
        needs.insert(key, epoch);
        let mut spans = Vec::new();
        for _ in 0..r.u32() {
            let s = (r.u64(), r.u64());
            valid_span(n, s);
            assert!(spans.last().is_none_or(|prev| *prev < s));
            bounds.insert(s.0);
            bounds.insert(s.0 + s.1);
            spans.push(s);
        }
        queries.push(Query {
            epoch,
            n,
            key,
            spans,
        });
    }
    let bounds: Vec<_> = bounds.into_iter().collect();
    let mut nodes = Nodes::new();
    let mut cuts = vec![(0, hash(b""))];
    let mut raw = Peaks::default();
    let mut positions = BTreeMap::<Hash, Vec<u64>>::new();
    let mut base = 0u64;
    let mut chain = hash(b"CPCHAIN0");
    for epoch in 1..=epochs {
        let rows = u64::from(r.u32());
        assert!(rows > 0);
        let end = base.checked_add(rows).unwrap();
        assert!(end <= terminal);
        let amount = r.u32();
        let mut at = base;
        let mut tiles = Vec::new();
        for w in native::widths(base, rows) {
            let d = tile(&mut r, at, w, &bounds, &mut nodes);
            raw.add(w, d);
            tiles.push(d);
            at += w;
        }
        let mut groups = Vec::new();
        let mut seen = BTreeSet::new();
        for _ in 0..amount {
            let key = r.hash();
            assert!(seen.insert(key));
            let expected = descriptor(&mut r);
            assert!(base <= expected.first && expected.last < end);
            if needs.get(&key).is_some_and(|&e| e >= epoch) {
                let out = positions.entry(key).or_default();
                let mut group = Group::default();
                for _ in 0..expected.count {
                    let pos = r.u64();
                    assert!(base <= pos && pos < end && out.last().is_none_or(|&old| old < pos));
                    group.push(History::atom(pos, r.hash()));
                    out.push(pos);
                }
                let actual = group.root();
                assert!(actual == expected);
            }
            groups.push((key, expected));
        }
        let statement = native::statement(policy, base, rows, &tiles, &groups);
        chain = h(b"CPCHAIN1", &[&chain, &statement]);
        base = end;
        cuts.push((end, raw.root()));
    }
    r.done();
    assert_eq!(base, terminal);
    assert_eq!(chain, last);
    let mut catalogue = Peaks::default();
    for Query {
        epoch,
        n,
        key,
        spans,
    } in queries
    {
        let (at, original) = cuts[epoch as usize];
        assert_eq!(n, at);
        let pos = positions.get(&key).map(Vec::as_slice).unwrap_or(&[]);
        let amount = pos.partition_point(|&x| x < n);
        let mut ps = b"OAposit1".to_vec();
        ps.extend(n.to_be_bytes());
        ps.extend((amount as u64).to_be_bytes());
        for p in &pos[..amount] {
            ps.extend(p.to_be_bytes());
        }
        let mut ac = b"OAcover1".to_vec();
        ac.extend(n.to_be_bytes());
        ac.extend((spans.len() as u64).to_be_bytes());
        for (a, w) in spans {
            ac.extend(a.to_be_bytes());
            ac.extend(w.to_be_bytes());
            ac.extend(resolve(a, w, &mut nodes));
        }
        catalogue.add(
            1,
            h(
                &[0],
                &[
                    b"OArow001",
                    &epoch.to_be_bytes(),
                    &n.to_be_bytes(),
                    &key,
                    &original,
                    &hash(&ps),
                    &hash(&ac),
                ],
            ),
        );
    }
    let mut out = b"OAcert01".to_vec();
    out.extend(image);
    out.extend(previous);
    out.extend(raw.root());
    out.extend(count.to_be_bytes());
    out.extend(catalogue.root());
    env::commit_slice(&out);
}
