//! Certify all historical layouts from one ranked occurrence dictionary and a shared native-expression DAG.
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
#[path = "../sorted_edit_source/edit.rs"]
mod edit;
#[allow(dead_code)]
#[path = "../../../../checkpoint_hash.rs"]
mod native;
#[allow(dead_code)]
#[path = "../sorted_edit_source/transition.rs"]
mod transition;
use edit::Node;
use transition::{Cut, Peaks};
use wire::{h, hash, Hash, Input};

#[derive(Clone, Copy)]
struct Term {
    size: u32,
    first: u32,
    last: u32,
    born: u64,
    value: Hash,
    height: u32,
    left: u32,
    right: u32,
    window: u32,
}
impl Term {
    fn leaf(i: u32, born: u64, value: Hash) -> Self {
        Self {
            size: 1,
            first: i,
            last: i,
            born,
            value,
            height: 0,
            left: 0,
            right: 0,
            window: 0,
        }
    }
    fn join(a: Self, b: Self) -> Self {
        assert!(a.last < b.first);
        Self {
            size: a.size.checked_add(b.size).unwrap(),
            first: a.first,
            last: b.last,
            born: a.born.max(b.born),
            value: h(
                b"ASbranch",
                &[
                    &u64::from(a.size).to_be_bytes(),
                    &a.value,
                    &u64::from(b.size).to_be_bytes(),
                    &b.value,
                ],
            ),
            height: 1 + a.height.max(b.height),
            left: (1 + a.left).max(b.left),
            right: a.right.max(1 + b.right),
            window: (1 + a.window.max(b.window)).max(a.right + b.left),
        }
    }
}
fn at(terms: &[Term], id: u32, n: u32, birth: u64) -> (Node, u32, u32) {
    if n == 0 {
        assert_eq!(id, u32::MAX);
        return (Node(0, hash(b"")), 0, 0);
    }
    let node = terms[id as usize];
    assert!(node.born <= birth && node.size == n);
    (Node(u64::from(n), node.value), node.height, node.window)
}
fn frame(
    r: &mut Input,
    cut: &mut Cut,
    raw: &mut Peaks,
    policy: Hash,
    rows: &[(Hash, u64, Hash)],
    seen: &mut [bool],
) -> u32 {
    let n = r.u32();
    let number = r.u32();
    assert!((1..=1 << 20).contains(&n));
    let start = cut.size;
    let end = start.checked_add(u64::from(n)).unwrap();
    let mut tiles = Vec::new();
    for w in native::widths(start, u64::from(n)) {
        let v = r.hash();
        raw.add(w.ilog2(), v);
        tiles.push(v);
    }
    let mut groups = Vec::new();
    let mut keys = BTreeSet::new();
    let mut amount = 0u32;
    for _ in 0..number {
        let key = r.hash();
        assert!(keys.insert(key));
        let count = r.u32();
        assert!(0 < count && u64::from(count) <= u64::from(n));
        let mut group = native::Group::default();
        for _ in 0..count {
            let id = r.u32() as usize;
            let (k, pos, leaf) = rows[id];
            assert!(k == key && start <= pos && pos < end && !seen[id]);
            seen[id] = true;
            group.push(native::History::atom(pos, leaf));
        }
        groups.push((key, group.root()));
        amount = amount.checked_add(count).unwrap();
    }
    let data = native::statement(policy, start, u64::from(n), &tiles, &groups);
    cut.size = end;
    cut.epoch = cut.epoch.checked_add(1).unwrap();
    cut.raw = raw.root();
    cut.chain = h(b"CPCHAIN1", &[&cut.chain, &data]);
    amount
}
fn catalog(peaks: &mut Peaks, cut: &Cut) {
    peaks.add(0, h(&[0], &[b"BHcut001", &cut.wire()]));
}

risc0_zkvm::guest::entry!(main);
fn main() {
    let mut input = Vec::new();
    env::stdin().read_to_end(&mut input).unwrap();
    let mut r = Input(&input);
    assert_eq!(r.take(8), b"HJDAG001");
    let mode = r.byte();
    assert!(mode <= 3);
    let policy = r.hash();
    let epochs = r.u32();
    let p = r.u32();
    assert!(epochs > 0 && p < u32::MAX);
    let mut parent = [0u8; 32];
    let mut refs = Vec::new();
    let mut original_end = None;
    let mut seal = None;
    let mut authorities = Vec::new();
    if mode <= 1 {
        parent = r.hash();
        let prev = r.field();
        env::verify(Digest::from(parent), prev).unwrap();
        let mut q = Input(prev);
        assert_eq!(q.take(8), b"BHclaim1");
        assert_eq!(q.hash(), policy);
        let cut = Cut::parse(&mut q);
        assert!(cut.epoch == epochs && cut.flat.0 == u64::from(p));
        original_end = Some(cut);
        seal = Some(q.hash());
        let n = q.byte();
        assert!((1..=2).contains(&n));
        refs.push(n);
        refs.extend(q.take(64 * usize::from(n)));
        q.done();
    } else if mode == 2 {
        let n = r.byte();
        assert!((1..=2).contains(&n));
        refs.push(n);
        for _ in 0..n {
            let image = r.hash();
            let j = r.field();
            env::verify(Digest::from(image), j).unwrap();
            refs.extend(image);
            refs.extend(hash(j));
            authorities.push(j);
        }
    }
    let mut terms = Vec::new();
    let mut rows = Vec::new();
    let mut births = vec![0u32; if mode == 0 { epochs as usize + 1 } else { 0 }];
    for id in 0..p {
        if mode == 0 {
            let b = r.u32();
            assert!((1..=epochs).contains(&b));
            births[b as usize] += 1;
            terms.push(Term::leaf(id, u64::from(b), r.hash()));
        } else {
            let k = r.hash();
            let pos = r.u64();
            let raw = r.hash();
            if let Some(&(before, at, _)) = rows.last() {
                assert!((before, at) < (k, pos));
            }
            terms.push(Term::leaf(
                id,
                pos.checked_add(1).unwrap(),
                h(&[0], &[b"BHentry1", &k, &pos.to_be_bytes(), &raw]),
            ));
            rows.push((k, pos, raw));
        }
    }
    let joins = r.u32();
    assert!(p.checked_add(joins).is_some() && joins as usize <= r.0.len() / 8);
    for _ in 0..joins {
        let l = r.u32() as usize;
        let z = r.u32() as usize;
        let part = Term::join(terms[l], terms[z]);
        terms.push(part);
    }
    let mut cut = Cut::genesis();
    let mut raw = Peaks::default();
    let mut old_cat = Peaks::default();
    let mut new_cat = Peaks::default();
    let mut seen = vec![false; if mode >= 2 { p as usize } else { 0 }];
    let mut expected = 0u32;
    let mut max_height = 0;
    let mut max_window = 0;
    for epoch in 1..=epochs {
        let birth = if mode <= 1 {
            let prior = Cut::parse(&mut r);
            assert!(
                prior.epoch == epoch
                    && prior.size > cut.size
                    && prior.flat.0 >= u64::from(expected)
                    && prior.flat.0 <= u64::from(p)
            );
            cut = prior;
            catalog(&mut old_cat, &cut);
            let bound = if mode == 0 {
                u64::from(epoch)
            } else {
                cut.size
            };
            if mode == 0 {
                expected = expected.checked_add(births[epoch as usize]).unwrap();
                assert_eq!(u64::from(expected), cut.flat.0);
            } else {
                expected = u32::try_from(cut.flat.0).unwrap();
            }
            if mode == 0 || epoch == epochs {
                let node = at(&terms, r.u32(), expected, bound).0;
                assert!(node == cut.flat);
            }
            bound
        } else {
            expected = expected
                .checked_add(frame(&mut r, &mut cut, &mut raw, policy, &rows, &mut seen))
                .unwrap();
            cut.size
        };
        if epoch == epochs {
            if let Some(original) = original_end {
                assert!(original == cut);
            }
        }
        let (root, height, window) = at(&terms, r.u32(), expected, birth);
        cut.flat = root;
        catalog(&mut new_cat, &cut);
        max_height = max_height.max(height);
        max_window = max_window.max(window);
    }
    assert!(expected == p && seen.iter().all(|&s| s));
    if let Some(value) = seal {
        assert_eq!(old_cat.root(), value);
    }
    let mut kinds = BTreeSet::new();
    let mut profile = None;
    for j in &authorities {
        if j.starts_with(b"CPCARRY1") {
            assert!(authorities.len() == 1);
            let mut q = Input(j);
            q.take(8);
            assert_eq!(q.hash(), policy);
            assert_eq!(q.u64(), cut.size);
            assert_eq!(q.u32(), epochs);
            assert_eq!(q.hash(), cut.chain);
            q.done();
        } else {
            let (k, v) = transition::issuer(j, cut);
            assert!(kinds.insert(k) && profile.is_none_or(|t| t == v));
            profile = Some(v);
        }
    }
    r.done();
    let mut out = if mode == 3 {
        b"HJcore01".to_vec()
    } else {
        b"HJclm001".to_vec()
    };
    out.push(mode);
    out.extend(parent);
    out.extend(max_height.to_be_bytes());
    out.extend(max_window.to_be_bytes());
    if mode != 3 {
        out.extend(b"BHclaim1");
    }
    out.extend(policy);
    out.extend(cut.wire());
    out.extend(new_cat.root());
    out.extend(refs);
    env::commit_slice(&out);
}
