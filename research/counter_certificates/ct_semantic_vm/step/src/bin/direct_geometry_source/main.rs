//! Authenticate source geometry and anonymous sparse residuals straight from original CARRY headers and a true old BI cut.
#![no_main]
#[allow(dead_code)]
#[path = "../monotone_graph/wire.rs"]
mod wire;
mod index {
    pub use super::wire::{hash, Hash};
}
#[allow(dead_code)]
#[path = "../../../../checkpoint_hash.rs"]
mod native;
mod trie;
use native::History;
use risc0_zkvm::{guest::env, sha::Digest};
use std::{collections::BTreeMap, io::Read};
use wire::{h, hash, Hash, Input};

#[derive(Default)]
struct Peaks(Vec<(u64, Hash)>);
impl Peaks {
    fn add(&mut self, mut w: u64, mut d: Hash) {
        while self.0.last().is_some_and(|v| v.0 == w) {
            d = h(&[1], &[&self.0.pop().unwrap().1, &d]);
            w = w.checked_mul(2).unwrap();
        }
        assert!(self.0.last().is_none_or(|v| v.0 > w));
        self.0.push((w, d));
    }
    fn root(&self) -> Hash {
        self.0
            .iter()
            .rev()
            .map(|v| v.1)
            .reduce(|r, l| h(&[1], &[&l, &r]))
            .unwrap_or_else(|| hash(b""))
    }
}
fn read_ref(r: &mut Input) -> History {
    let tag = r.byte();
    let f = r.u64();
    let (l, n) = if tag == 0 {
        (f, 1)
    } else {
        assert_eq!(tag, 1);
        (r.u64(), r.u64())
    };
    assert_eq!(tag == 0, n == 1);
    let x = History {
        first: f,
        last: l,
        count: n,
        root: r.hash(),
    };
    x.check();
    x
}

type Diff = BTreeMap<u32, i64>;
type Types = BTreeMap<(u32, u32, u32), u32>;
fn event(diff: &mut Diff, base: u64, lo: u64, hi: u64, a: u64, b: u64) {
    let start = a.max(lo);
    let end = b.min(hi);
    if start < end {
        *diff.entry((start - base) as u32).or_default() += 1;
        *diff.entry((end - base) as u32).or_default() -= 1;
    }
}
fn residual(r: &mut Input, v: History, base: u64, lo: u64, hi: u64, diff: &mut Diff) {
    if v.count == v.last - v.first + 1 {
        event(diff, base, lo, hi, v.first, v.last + 1);
        return;
    }
    if v.count == 2 {
        event(diff, base, lo, hi, v.first, v.first + 1);
        event(diff, base, lo, hi, v.last, v.last + 1);
        return;
    }
    let left = read_ref(r);
    let right = read_ref(r);
    assert_eq!(left.count, 1u64 << (v.count - 1).ilog2());
    assert_eq!(History::join(left, right), v);
    residual(r, left, base, lo, hi, diff);
    residual(r, right, base, lo, hi, diff);
}
fn shape(width: u32, diff: &Diff, types: &Types) -> (Hash, Hash) {
    let mut runs = Vec::<(u32, u32, u32)>::new();
    let mut start = 0u32;
    let mut live = 0i64;
    let mut mass = 0u64;
    for (&p, &d) in diff {
        assert!(p <= width);
        if d == 0 {
            continue;
        }
        if live > 0 {
            let c = u32::try_from(live).unwrap();
            runs.push((start, p, c));
            mass += (p - start) as u64 * u64::from(c);
        }
        start = p;
        live += d;
        assert!(live >= 0);
    }
    assert_eq!(live, 0);
    let mut a = b"GKcols01".to_vec();
    a.extend(width.to_be_bytes());
    a.extend((runs.len() as u32).to_be_bytes());
    for (l, r, c) in runs {
        a.extend(l.to_be_bytes());
        a.extend(r.to_be_bytes());
        a.extend(c.to_be_bytes());
    }
    let mut b = b"GKtype01".to_vec();
    b.extend((types.len() as u32).to_be_bytes());
    let mut total = 0u64;
    for (&(l, r, q), m) in types {
        b.extend(l.to_be_bytes());
        b.extend(r.to_be_bytes());
        b.extend(q.to_be_bytes());
        b.extend(m.to_be_bytes());
        total += u64::from(q) * u64::from(*m);
    }
    assert_eq!(mass, total);
    (hash(&a), hash(&b))
}
fn frame(e: u32, base: u64, n: u32, raw: Hash, map: (u64, Hash), c: Hash, t: Hash) -> Hash {
    h(
        &[0],
        &[
            b"GKframe1",
            &e.to_be_bytes(),
            &base.to_be_bytes(),
            &n.to_be_bytes(),
            &raw,
            &map.0.to_be_bytes(),
            &map.1,
            &c,
            &t,
        ],
    )
}
fn inclusion(r: &mut Input, n: u64, i: u64, leaf: Hash) -> Hash {
    assert!(i < n);
    if n == 1 {
        return leaf;
    }
    let l = 1u64 << (n - 1).ilog2();
    if i < l {
        let x = inclusion(r, l, i, leaf);
        h(&[1], &[&x, &r.hash()])
    } else {
        let y = inclusion(r, n - l, i - l, leaf);
        h(&[1], &[&r.hash(), &y])
    }
}
risc0_zkvm::guest::entry!(main);
fn main() {
    let mut bytes = Vec::new();
    env::stdin().read_to_end(&mut bytes).unwrap();
    let mut r = Input(&bytes);
    assert_eq!(r.take(8), b"GDinput1");
    let dy = r.hash();
    let previous = r.take(184);
    env::verify(Digest::from(dy), previous).unwrap();
    let mut d = Input(previous);
    assert_eq!(d.take(8), b"DYpair01");
    assert_eq!(d.hash(), dy);
    let parent = d.hash();
    let e = d.u64();
    let terminal = d.u64();
    let raw_end = d.hash();
    let views = d.hash();
    let pair = d.hash();
    d.done();
    assert!(e > 0 && e <= terminal && e <= u64::from(u32::MAX));
    let source = r.hash();
    let policy = r.hash();
    let scope = r.hash();
    let bind = h(b"GDtrust01", &[&dy, &source, &policy, &scope, &parent]);
    let t = r.u32();
    assert!(u64::from(t) <= e);
    let mut old = hash(b"CPCHAIN0");
    let mut base = 0u64;
    let mut raw = Peaks::default();
    let mut geometry = trie::Trie::new();
    let mut table = Peaks::default();
    let (c0, t0) = shape(0, &Diff::new(), &Types::new());
    table.add(1, frame(0, 0, 0, raw.root(), geometry.root(), c0, t0));
    for epoch in 1..=t {
        let n = r.u32();
        assert!(n > 0 && n <= 1 << 20);
        let end = base.checked_add(u64::from(n)).unwrap();
        assert!(end <= terminal);
        let count = r.u32();
        let mut tiles = Vec::new();
        for w in native::widths(base, u64::from(n)) {
            let h = r.hash();
            raw.add(w, h);
            tiles.push(h);
        }
        let mut groups = Vec::new();
        let mut delta = Diff::new();
        let mut types = Types::new();
        for _ in 0..count {
            let k = r.hash();
            let v = read_ref(&mut r);
            assert!(base <= v.first && v.last < end);
            geometry.add(k, epoch, v.first, v.last, v.count);
            if v.count > 2 && v.count < v.last - v.first + 1 {
                let (a, b, q) = (
                    (v.first + 1 - base) as u32,
                    (v.last - base) as u32,
                    (v.count - 2) as u32,
                );
                *types.entry((a, b, q)).or_default() += 1;
                residual(&mut r, v, base, v.first + 1, v.last, &mut delta);
            }
            groups.push((k, v));
        }
        let native = native::statement(policy, base, u64::from(n), &tiles, &groups);
        old = h(b"CPCHAIN1", &[&old, &native]);
        let (c, tags) = shape(n, &delta, &types);
        table.add(
            1,
            frame(epoch, base, n, raw.root(), geometry.root(), c, tags),
        );
        base = end;
    }
    if t > 0 {
        let bh = r.hash();
        let gh = r.hash();
        let mapping = r.hash();
        assert_eq!(h(b"DYroots1", &[&bh, &gh]), pair);
        let needle = h(
            &[0],
            &[
                b"BIissue1",
                &scope,
                &u64::from(t).to_be_bytes(),
                &base.to_be_bytes(),
                &raw.root(),
                &mapping,
                &old,
            ],
        );
        assert_eq!(inclusion(&mut r, e, u64::from(t) - 1, needle), bh);
    }
    if u64::from(t) == e {
        assert_eq!(base, terminal);
        assert_eq!(raw.root(), raw_end);
    }
    r.done();
    let mut out = b"GDclaim1".to_vec();
    out.extend(bind);
    out.extend((e as u32).to_be_bytes());
    out.extend(terminal.to_be_bytes());
    out.extend(raw_end);
    out.extend(views);
    out.extend(t.to_be_bytes());
    out.extend(table.root());
    env::commit_slice(&out);
}
