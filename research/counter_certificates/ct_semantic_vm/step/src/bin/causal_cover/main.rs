//! Extend an authenticated open range band and permanently freeze completed bands in raw-time order.
#![no_main]
use risc0_zkvm::{guest::env, sha::Digest};
use std::{collections::BTreeSet, io::Read};
#[allow(dead_code)]
#[path = "../monotone_graph/wire.rs"]
mod wire;
mod index {
    pub use crate::wire::{hash, Hash};
}
#[path = "../covering_history/capacities.rs"]
mod capacities;
#[allow(dead_code)]
#[path = "../sorted_edit_source/edit.rs"]
mod edit;
#[allow(dead_code)]
#[path = "../../../../checkpoint_hash.rs"]
mod native;
mod shape;
#[allow(dead_code)]
#[path = "../historical_layout_source/terms.rs"]
mod terms;
#[allow(dead_code)]
#[path = "../sorted_edit_source/transition.rs"]
mod transition;
use shape::Shape;
use transition::{Cut, Peaks};
use wire::{h, hash, Hash, Input};

fn height(n: u64) -> usize {
    capacities::CAPACITY.partition_point(|x| u64::from(*x) < n)
}
#[derive(Clone, Copy)]
struct State {
    cut: Cut,
    shape: Shape,
    first: u64,
    lower: u32,
    closed: u32,
    history: Hash,
    catalogue: Hash,
}
impl State {
    fn genesis() -> Self {
        Self {
            cut: Cut::genesis(),
            shape: Shape::empty(),
            first: 0,
            lower: 0,
            closed: 0,
            history: hash(b""),
            catalogue: hash(b""),
        }
    }
    fn read(r: &mut Input) -> Self {
        let cut = Cut::parse(r);
        let shape = Shape::parse(r);
        assert!(cut.flat.0 == shape.count && cut.flat.0 <= u64::from(u32::MAX));
        let state = Self {
            cut,
            shape,
            first: r.u64(),
            lower: r.u32(),
            closed: r.u32(),
            history: r.hash(),
            catalogue: r.hash(),
        };
        assert!(
            state.first <= cut.size
                && u64::from(state.lower) <= cut.flat.0
                && height(state.lower.into()) == height(cut.flat.0)
        );
        state
    }
    fn write(&self, out: &mut Vec<u8>) {
        out.extend(self.cut.wire());
        self.shape.encode(out);
        out.extend(self.first.to_be_bytes());
        out.extend(self.lower.to_be_bytes());
        out.extend(self.closed.to_be_bytes());
        out.extend(self.history);
        out.extend(self.catalogue);
    }
}
fn view(first: u64, stop: u64, lower: u32, s: Shape, digest: Hash) -> Hash {
    h(
        &[0],
        &[
            b"CVband01",
            &first.to_be_bytes(),
            &stop.to_be_bytes(),
            &lower.to_be_bytes(),
            &u32::try_from(s.count).unwrap().to_be_bytes(),
            &u32::try_from(s.height).unwrap().to_be_bytes(),
            &u32::try_from(s.window).unwrap().to_be_bytes(),
            &digest,
        ],
    )
}
fn prev(r: &mut Input, image: Hash, policy: Hash) -> (State, bool) {
    let tag = r.byte();
    assert!(tag <= 1);
    if tag == 0 {
        return (State::genesis(), false);
    }
    let journal = r.field();
    env::verify(Digest::from(image), journal).unwrap();
    let mut q = Input(journal);
    let tag = q.take(8);
    let core = tag == b"CAcore01";
    assert!(core || tag == b"CAclaim1");
    assert_eq!(q.hash(), image);
    assert_eq!(q.hash(), policy);
    let state = State::read(&mut q);
    let refs = q.byte();
    assert!((core && refs == 0) || (!core && (1..=2).contains(&refs)));
    q.take(usize::from(refs) * 64);
    q.done();
    (state, core)
}
fn boundaries(r: &mut Input, rows: &[(Hash, u64, Hash)], mut total: u64) -> Vec<(u64, u32)> {
    let mut result = Vec::new();
    let mut prev = None;
    let mut group = 0;
    let mut finish = |pos: u64, count: u64| {
        let n = total.checked_add(count).unwrap();
        assert!(n <= u64::from(u32::MAX));
        if height(n) != height(total) {
            result.push((pos, n as u32));
        }
        total = n;
    };
    for _ in 0..rows.len() {
        let id = r.u32();
        let pos = rows[id as usize].1;
        assert!(prev.is_none_or(|x| x < (pos, id)));
        if let Some((old, _)) = prev {
            if old != pos {
                finish(old, group);
                group = 0;
            }
        }
        group += 1;
        prev = Some((pos, id));
    }
    if let Some((pos, _)) = prev {
        finish(pos, group);
    }
    result
}
risc0_zkvm::guest::entry!(main);
fn main() {
    let mut bytes = Vec::new();
    env::stdin().read_to_end(&mut bytes).unwrap();
    let mut r = Input(&bytes);
    assert_eq!(r.take(8), b"CAinput1");
    let image = r.hash();
    let policy = r.hash();
    let (mut state, was_core) = prev(&mut r, image, policy);
    let mut live = state.cut.flat;
    let mut at = state.cut.size;
    let mut original = Peaks::resume(&mut r, state.cut.size, state.cut.raw);
    let mut permanent = Peaks::resume(&mut r, state.closed.into(), state.history);
    let frames = r.u32();
    let amount = r.u32();
    assert!(live
        .0
        .checked_add(u64::from(amount))
        .is_some_and(|n| n <= u64::from(u32::MAX)));
    let mut rows = Vec::new();
    let mut seen = vec![false; amount as usize];
    for _ in 0..amount {
        let k = r.hash();
        let p = r.u64();
        let v = r.hash();
        if let Some(&(a, b, _)) = rows.last() {
            assert!((a, b) < (k, p));
        }
        rows.push((k, p, v));
    }
    for _ in 0..frames {
        terms::frame(
            &mut r,
            &mut state.cut,
            &mut original,
            policy,
            &rows,
            &mut seen,
        );
    }
    assert!(seen.iter().all(|&b| b));
    seen.fill(false);
    let cuts = boundaries(&mut r, &rows, live.0);
    let mut cursor = 0;
    for _ in 0..r.u32() {
        match r.byte() {
            0 => {
                let stop = r.u64();
                assert!(at < stop && stop <= cuts.get(cursor).map_or(state.cut.size, |x| x.0));
                let count = r.u32();
                let mut fresh = Vec::new();
                let mut prev = None;
                for _ in 0..count {
                    let i = r.u32() as usize;
                    let (k, p, v) = rows[i];
                    assert!(prev.is_none_or(|j| j < i) && !seen[i] && at <= p && p < stop);
                    fresh.push(((k, p), v));
                    seen[i] = true;
                    prev = Some(i);
                }
                let tape = r.field();
                let side = r.field();
                live = edit::apply(tape, at, live, &fresh);
                state.shape = shape::apply(tape, side, state.shape, count as usize);
                assert_eq!(state.shape.count, live.0);
                at = stop;
            }
            1 => {
                let (pos, next) = cuts[cursor];
                assert_eq!(at, pos);
                let (frozen, shape) = shape::freeze(r.field(), live, state.shape);
                assert!(
                    shape.count == live.0
                        && frozen.0 == live.0
                        && shape.window <= height(u64::from(state.lower)) as u64
                );
                permanent.add(0, view(state.first, pos, state.lower, shape, frozen.1));
                state.closed = state.closed.checked_add(1).unwrap();
                state.first = pos.checked_add(1).unwrap();
                state.lower = next;
                cursor += 1;
            }
            _ => panic!("invalid online cover event"),
        }
    }
    assert!(
        cursor == cuts.len()
            && at == state.cut.size
            && seen.iter().all(|&b| b)
            && height(live.0) == height(state.lower.into())
    );
    state.cut.flat = live;
    state.history = permanent.root();
    permanent.add(0, view(state.first, at, state.lower, state.shape, live.1));
    state.catalogue = permanent.root();
    let refs = r.byte();
    assert!(refs <= 2 && (frames > 0 || was_core && refs > 0) && state.cut.epoch > 0);
    let mut claim = if refs == 0 {
        b"CAcore01".to_vec()
    } else {
        b"CAclaim1".to_vec()
    };
    claim.extend(image);
    claim.extend(policy);
    state.write(&mut claim);
    claim.push(refs);
    let mut kinds = BTreeSet::new();
    let mut profile = None;
    for _ in 0..refs {
        let issuer = r.hash();
        let journal = r.field();
        env::verify(Digest::from(issuer), journal).unwrap();
        if journal.starts_with(b"CPCARRY1") {
            assert_eq!(refs, 1);
            let mut q = Input(journal);
            q.take(8);
            assert_eq!(q.hash(), policy);
            assert_eq!(q.u64(), state.cut.size);
            assert_eq!(q.u32(), state.cut.epoch);
            assert_eq!(q.hash(), state.cut.chain);
            q.done();
        } else {
            let (kind, p) = transition::issuer(journal, state.cut);
            assert!(kinds.insert(kind) && profile.is_none_or(|last| last == p));
            profile = Some(p);
        }
        claim.extend(issuer);
        claim.extend(hash(journal));
    }
    r.done();
    env::commit_slice(&claim);
}
