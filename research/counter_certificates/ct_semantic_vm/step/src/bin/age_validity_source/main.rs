//! Authenticate all historical last-occurrence and missing-key witnesses by their original birth priority.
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
#[allow(dead_code)]
#[path = "../historical_layout_source/terms.rs"]
mod terms;
#[allow(dead_code)]
#[path = "../sorted_edit_source/transition.rs"]
mod transition;
use transition::{Cut, Peaks};
use wire::{h, hash, Hash, Input};
type Cell = (u64, Hash);

fn join(a: Cell, b: Cell) -> Cell {
    (
        a.0.checked_add(b.0).unwrap(),
        h(
            b"ASbranch",
            &[&a.0.to_be_bytes(), &a.1, &b.0.to_be_bytes(), &b.1],
        ),
    )
}
fn authorized_flat(r: &mut Input, rows: &[(Hash, u64, Hash)], expected: Hash) {
    let n = rows.len();
    if n == 0 {
        assert_eq!(expected, hash(b""));
        return;
    }
    let ops = n.checked_mul(2).unwrap() - 1;
    let tape = r.take(ops.div_ceil(8));
    if ops % 8 != 0 {
        assert_eq!(tape[tape.len() - 1] & ((1u8 << (8 - ops % 8)) - 1), 0);
    }
    let mut stack = Vec::new();
    let mut used = 0;
    for i in 0..ops {
        if tape[i / 8] >> (7 - i % 8) & 1 == 0 {
            let (k, p, v) = rows[used];
            used += 1;
            stack.push((1, h(&[0], &[b"BHentry1", &k, &p.to_be_bytes(), &v])));
        } else {
            let b = stack.pop().unwrap();
            let a = stack.pop().unwrap();
            stack.push(join(a, b));
        }
    }
    assert!(used == n && stack == [(n as u64, expected)]);
}

#[derive(Clone, Copy)]
enum Kind {
    Event(usize, u64, Hash),
    Gap(usize, usize, u64),
}
#[derive(Clone, Copy)]
struct History {
    kind: Kind,
    until: u64,
}
impl History {
    fn new(kind: Kind) -> Self {
        Self { kind, until: 0 }
    }
    fn digest(self, keys: &[Hash]) -> Hash {
        match self.kind {
            Kind::Event(k, p, state) => h(
                b"AVev01",
                &[
                    &keys[k],
                    &p.to_be_bytes(),
                    &self.until.to_be_bytes(),
                    &state,
                ],
            ),
            Kind::Gap(a, b, start) => {
                let left = keys.get(a);
                let right = keys.get(b);
                let tag = u8::from(left.is_some()) | u8::from(right.is_some()) << 1;
                h(
                    b"AVgap1",
                    &[
                        &[tag],
                        left.map_or(&[][..], |k| &k[..]),
                        right.map_or(&[][..], |k| &k[..]),
                        &start.to_be_bytes(),
                        &self.until.to_be_bytes(),
                    ],
                )
            }
        }
    }
}

fn history(
    r: &mut Input,
    rows: &[(Hash, u64, Hash)],
    keys: &[Hash],
    which: &[usize],
    first: &[usize],
) -> Vec<History> {
    let d = keys.len();
    let sentinel = d;
    let mut order = Vec::new();
    let mut born = Vec::new();
    let mut prev = None;
    for _ in 0..rows.len() {
        let id = r.u32() as usize;
        let pos = rows[id].1;
        assert!(prev.is_none_or(|x| x < (pos, id)));
        prev = Some((pos, id));
        let k = which[id];
        if first[k] == id {
            born.push(k);
        }
        order.push(id);
    }
    assert_eq!(born.len(), d);
    // Removing in reverse gives exactly the two neighbors at birth in linear word work.
    let mut l: Vec<_> = (0..d)
        .map(|i| i.checked_sub(1).unwrap_or(sentinel))
        .collect();
    let mut u: Vec<_> = (1..=d).collect();
    let mut neighbors = vec![(sentinel, sentinel); d];
    for &k in born.iter().rev() {
        let (a, b) = (l[k], u[k]);
        neighbors[k] = (a, b);
        if a != sentinel {
            u[a] = b;
        }
        if b != sentinel {
            l[b] = a;
        }
    }
    let init = hash(b"KCh0");
    let mut last = vec![None; d];
    let mut following = vec![0usize; d + 1];
    let mut states = vec![History::new(Kind::Gap(sentinel, sentinel, 0))];
    for id in order {
        let k = which[id];
        let (_, pos, raw) = rows[id];
        let now = pos + 1;
        let parent: Option<usize> = last[k];
        let (old, before) = if let Some(j) = parent {
            assert_eq!(states[j].until, 0);
            states[j].until = now;
            if let Kind::Event(route, p, chain) = states[j].kind {
                assert!(route == k && p < pos);
                (p + 1, chain)
            } else {
                panic!("wrong event")
            }
        } else {
            (0, init)
        };
        let chain = h(
            b"KCh1",
            &[&old.to_be_bytes(), &before, &pos.to_be_bytes(), &raw],
        );
        last[k] = Some(states.len());
        states.push(History::new(Kind::Event(k, pos, chain)));
        if parent.is_none() {
            let (a, b) = neighbors[k];
            let at = following[a];
            if let Kind::Gap(x, y, _) = states[at].kind {
                assert_eq!((x, y), (a, b));
            } else {
                panic!("wrong gap")
            }
            assert_eq!(states[at].until, 0);
            states[at].until = now;
            following[a] = states.len();
            states.push(History::new(Kind::Gap(a, k, now)));
            following[k] = states.len();
            states.push(History::new(Kind::Gap(k, b, now)));
        }
    }
    states
}

fn budget(i: usize) -> usize {
    capacities::CAPACITY.partition_point(|&n| (n as usize) < i.div_ceil(3))
}
fn commitment(items: &[History], keys: &[Hash], uniform: bool) -> Cell {
    let scale = if uniform { 0 } else { budget(items.len() - 1) };
    let mut stack: Vec<(u32, Cell)> = Vec::new();
    let mut current = (1, items[0].digest(keys));
    let mut x = 1u128 << scale;
    for (i, &v) in items.iter().enumerate().skip(1) {
        let split = x.trailing_zeros();
        while stack.last().is_some_and(|(h, _)| *h < split) {
            current = join(stack.pop().unwrap().1, current);
        }
        assert!(stack.last().is_none_or(|(h, _)| *h > split));
        stack.push((split, current));
        current = (1, v.digest(keys));
        let width = 1u128 << (scale - if uniform { 0 } else { budget(i) });
        assert_eq!(x % width, 0);
        x = x.checked_add(width).unwrap();
    }
    while let Some((_, left)) = stack.pop() {
        current = join(left, current);
    }
    current
}

risc0_zkvm::guest::entry!(main);
fn main() {
    let mut input = Vec::new();
    env::stdin().read_to_end(&mut input).unwrap();
    let mut r = Input(&input);
    assert_eq!(r.take(8), b"AVinpt01");
    let mode = r.byte();
    let layout = r.byte();
    assert!(mode <= 2 && layout <= 1);
    let policy = r.hash();
    let epochs = r.u32();
    let size = r.u64();
    let p = r.u32();
    assert!(0 < epochs && u64::from(epochs) <= size);
    let mut parent = [0u8; 32];
    let mut refs = Vec::new();
    let mut authorities = Vec::new();
    let mut sealed = None;
    let mut cut = Cut::genesis();
    if mode == 0 {
        parent = r.hash();
        let j = r.field();
        env::verify(Digest::from(parent), j).unwrap();
        let mut q = Input(j);
        assert_eq!(q.take(8), b"BHclaim1");
        assert_eq!(q.hash(), policy);
        cut = Cut::parse(&mut q);
        assert_eq!(
            (cut.epoch, cut.size, cut.flat.0),
            (epochs, size, u64::from(p))
        );
        sealed = Some(cut.flat.1);
        q.hash();
        let count = q.byte();
        assert!((1..=2).contains(&count));
        refs.push(count);
        refs.extend(q.take(64 * usize::from(count)));
        q.done();
    } else if mode == 1 {
        let count = r.byte();
        assert!((1..=2).contains(&count));
        refs.push(count);
        for _ in 0..count {
            let im = r.hash();
            let j = r.field();
            env::verify(Digest::from(im), j).unwrap();
            refs.extend(im);
            refs.extend(hash(j));
            authorities.push(j);
        }
    }
    let mut rows = Vec::new();
    let mut keys = Vec::new();
    let mut which = Vec::new();
    let mut first = Vec::new();
    let mut prev = None;
    for i in 0..p {
        let k = r.hash();
        let pos = r.u64();
        let raw = r.hash();
        assert!(pos < size && prev.is_none_or(|x| x < (k, pos)));
        if keys.last() != Some(&k) {
            first.push(i as usize);
            keys.push(k);
        }
        which.push(keys.len() - 1);
        rows.push((k, pos, raw));
        prev = Some((k, pos));
    }
    if let Some(expected) = sealed {
        authorized_flat(&mut r, &rows, expected);
    } else {
        let mut seen = vec![false; p as usize];
        let mut raw = Peaks::default();
        for _ in 0..epochs {
            terms::frame(&mut r, &mut cut, &mut raw, policy, &rows, &mut seen);
        }
        assert!(seen.iter().all(|&v| v) && cut.size == size && cut.epoch == epochs);
    }
    let mut kinds = BTreeSet::new();
    let mut profile = None;
    for j in &authorities {
        if j.starts_with(b"CPCARRY1") {
            assert_eq!(authorities.len(), 1);
            let mut q = Input(j);
            q.take(8);
            assert_eq!(q.hash(), policy);
            assert_eq!(q.u64(), size);
            assert_eq!(q.u32(), epochs);
            assert_eq!(q.hash(), cut.chain);
            q.done();
        } else {
            let (kind, pr) = transition::issuer(j, cut);
            assert!(kinds.insert(kind) && profile.is_none_or(|old| old == pr));
            profile = Some(pr);
        }
    }
    let events = history(&mut r, &rows, &keys, &which, &first);
    r.done();
    let (objects, root) = commitment(&events, &keys, layout == 1);
    let mut out = if mode == 2 {
        b"AVcore01".to_vec()
    } else {
        b"AVclm001".to_vec()
    };
    out.extend([mode, layout]);
    out.extend(parent);
    out.extend(policy);
    out.extend(epochs.to_be_bytes());
    out.extend(size.to_be_bytes());
    out.extend(cut.raw);
    out.extend(cut.chain);
    out.extend(p.to_be_bytes());
    out.extend((keys.len() as u32).to_be_bytes());
    out.extend(objects.to_be_bytes());
    out.extend(root);
    out.extend(refs);
    env::commit_slice(&out);
}
