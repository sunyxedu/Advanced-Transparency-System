#![no_main]
use risc0_zkvm::{guest::env, sha::Digest};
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
#[allow(dead_code)]
mod births {
    include!("../ordered_catalog_cut_source/catalog.rs");
    include!("../frequency_bank_source/births.rs");
    include!("birth_cut.rs");
}
mod patch;
use patch::{Pin, Update};
use wire::{h, hash, Hash, Input};

#[derive(Default)]
struct Peaks(Vec<(u32, Hash)>);
impl Peaks {
    fn root(&self) -> Hash {
        self.0
            .iter()
            .rev()
            .map(|x| x.1)
            .reduce(|r, l| h(&[1], &[&l, &r]))
            .unwrap_or_else(|| hash(b""))
    }
    fn open(r: &mut Input, n: u64, root: Hash) -> Self {
        let mut peaks = Vec::new();
        for level in (0..64).rev().filter(|k| n >> k & 1 == 1) {
            peaks.push((level, r.hash()));
        }
        let out = Self(peaks);
        assert_eq!(out.root(), root, "unlicensed old RFC frontier");
        out
    }
    fn push(&mut self, mut level: u32, mut x: Hash) {
        while self.0.last().is_some_and(|p| p.0 == level) {
            x = h(&[1], &[&self.0.pop().unwrap().1, &x]);
            level += 1;
        }
        assert!(self.0.last().is_none_or(|p| p.0 > level));
        self.0.push((level, x));
    }
}

#[derive(Clone, Copy)]
struct View {
    n: u64,
    raw: Hash,
    chain: Hash,
    pin: Pin,
}
impl View {
    fn read(r: &mut Input) -> Self {
        let v = Self {
            n: r.u64(),
            raw: r.hash(),
            chain: r.hash(),
            pin: Pin::read(r),
        };
        assert!(v.pin.through <= v.n);
        v
    }
    fn write(&self, out: &mut Vec<u8>) {
        out.extend(self.n.to_be_bytes());
        out.extend(self.raw);
        out.extend(self.chain);
        self.pin.write(out);
    }
    fn entry(&self, epoch: u32) -> Hash {
        let mut row = b"\0FQentry1".to_vec();
        row.extend(epoch.to_be_bytes());
        self.write(&mut row);
        hash(&row)
    }
    fn original(&self, policy: Hash, epoch: u32) -> Hash {
        h(
            b"CPCARRY1",
            &[
                &policy,
                &self.n.to_be_bytes(),
                &epoch.to_be_bytes(),
                &self.chain,
            ],
        )
    }
}

struct Scope {
    step: Hash,
    full: Hash,
    original: Hash,
    policy: Hash,
}
impl Scope {
    fn check(&self, r: &mut Input) {
        assert_eq!(
            [r.hash(), r.hash(), r.hash(), r.hash()],
            [self.step, self.full, self.original, self.policy]
        );
    }
    fn write(&self, out: &mut Vec<u8>) {
        for v in [self.step, self.full, self.original, self.policy] {
            out.extend(v);
        }
    }
}

fn anchor(r: &mut Input, scope: &Scope, kind: u8, old: &[u8]) -> (u32, View, Peaks) {
    let mut prior = Input(old);
    if kind == 0 {
        env::verify(Digest::from(scope.full), old).unwrap();
        assert_eq!(prior.take(8), b"FQsrc001");
        assert_eq!((prior.hash(), prior.hash()), (scope.original, scope.policy));
        let parent = prior.hash();
        let e = prior.u32();
        assert!(e > 0);
        let mut history = Peaks::default();
        let mut last = None;
        for epoch in 1..=e {
            let v = View::read(&mut prior);
            assert!(last.is_none_or(|p: View| p.n < v.n));
            history.push(0, v.entry(epoch));
            last = Some(v);
        }
        prior.done();
        let v = last.unwrap();
        assert_eq!(v.original(scope.policy, e), parent);
        (e, v, history)
    } else {
        assert_eq!(kind, 1);
        env::verify(Digest::from(scope.step), old).unwrap();
        assert_eq!(prior.take(8), b"FQstep01");
        scope.check(&mut prior);
        let e = prior.u32();
        assert!(e > 0);
        let v = View::read(&mut prior);
        let hist = prior.hash();
        prior.done();
        (e, v, Peaks::open(r, u64::from(e), hist))
    }
}

fn advance(r: &mut Input, scope: &Scope, state: View, end: u64, raw: &mut Peaks) -> View {
    let base = state.n;
    let count = u64::from(r.u32());
    let n = base.checked_add(count).unwrap();
    assert!(0 < count && count <= 1 << 20 && n <= end);
    let mut tiles = Vec::new();
    for width in native::widths(base, count) {
        let d = r.hash();
        tiles.push(d);
        raw.push(width.ilog2(), d);
    }
    let mut names = Vec::new();
    for _ in 0..r.u32() {
        let name = r.field();
        assert!((1..=1024).contains(&name.len()) && name.iter().all(|v| (33..=126).contains(v)));
        assert!(names.last().is_none_or(|prev| *prev < name));
        names.push(name);
    }
    let mut mapped = Vec::new();
    let mut last = None;
    let amount = r.u32();
    assert!(u64::from(amount) <= count);
    for _ in 0..amount {
        let delta = r.u32();
        assert!(u64::from(delta) < count && last.is_none_or(|p| p < delta));
        last = Some(delta);
        let pos = base + u64::from(delta);
        let d = r.hash();
        mapped.push((
            native::History::atom(pos, d),
            h(b"IncAtom1", &[&pos.to_be_bytes(), &d]),
            false,
        ));
    }
    let mut update = Update::new(state.pin);
    let mut groups = Vec::new();
    let mut prev = None;
    let group_count = r.u32() as usize;
    assert!(group_count <= names.len());
    for _ in 0..group_count {
        let k = r.u32();
        assert!(prev.is_none_or(|p| p < k));
        prev = Some(k);
        let name = names[k as usize];
        let size = r.u32() as usize;
        assert!(size > 0 && size <= mapped.len());
        let mut group = native::Group::default();
        let mut atoms = Vec::with_capacity(size);
        let mut last = None;
        for _ in 0..size {
            let p = r.u32();
            assert!(last.is_none_or(|j| j < p));
            last = Some(p);
            let v = &mut mapped[p as usize];
            group.push(v.0);
            atoms.push(v.1);
            v.2 = true;
        }
        let source = group.root();
        update.group(r, k, h(b"IncName1", &[name]), source.last, &atoms);
        groups.push((h(b"BRROUT01", &[name]), source));
    }
    assert!(mapped.iter().all(|v| v.2));
    let chain = h(
        b"CPCHAIN1",
        &[
            &state.chain,
            &native::statement(scope.policy, base, count, &tiles, &groups),
        ],
    );
    let mut born = births::Births::new(names);
    let b = born.extend_cut(r, &update.fresh, state.pin.names, state.pin.births);
    View {
        n,
        raw: raw.root(),
        chain,
        pin: update.finish(r, b),
    }
}

risc0_zkvm::guest::entry!(main);
fn main() {
    let mut bytes = Vec::new();
    env::stdin().read_to_end(&mut bytes).unwrap();
    let mut r = Input(&bytes);
    assert_eq!(r.take(8), b"FQstepin");
    let (step, full, original) = (r.hash(), r.hash(), r.hash());
    let kind = r.byte();
    let old = r.field();
    let source = r.field();
    env::verify(Digest::from(original), source).unwrap();
    let mut t = Input(source);
    assert_eq!(t.take(8), b"CPCARRY1");
    let policy = t.hash();
    let end = t.u64();
    let epochs = t.u32();
    let target = t.hash();
    t.done();
    let scope = Scope {
        step,
        full,
        original,
        policy,
    };
    let (mut e, mut view, mut history) = anchor(&mut r, &scope, kind, old);
    assert!(e < epochs && view.n < end);
    let mut raw = Peaks::open(&mut r, view.n, view.raw);
    while e < epochs {
        view = advance(&mut r, &scope, view, end, &mut raw);
        e += 1;
        history.push(0, view.entry(e));
    }
    r.done();
    assert_eq!((view.n, view.chain), (end, target));
    let mut out = b"FQstep01".to_vec();
    scope.write(&mut out);
    out.extend(e.to_be_bytes());
    view.write(&mut out);
    out.extend(history.root());
    env::commit_slice(&out);
}
