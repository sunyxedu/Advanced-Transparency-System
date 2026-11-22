//! Certify enough bounded-frontier snapshots to answer every old signed raw-key window.
#![no_main]
use risc0_zkvm::{guest::env, sha::Digest};
use std::{collections::BTreeSet, io::Read};
#[allow(dead_code)]
#[path = "../monotone_graph/wire.rs"]
mod wire;
mod index {
    pub use crate::wire::{hash, Hash};
}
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
use terms::Term;
use transition::{Cut, Peaks};
use wire::{h, hash, Hash, Input};

fn height(n: u32) -> usize {
    capacities::CAPACITY.partition_point(|x| *x < n)
}

fn tree(r: &mut Input, leaves: &[Term], count: u32, stop: u64, implicit: bool) -> Option<Term> {
    if count == 0 {
        return None;
    }
    let bits = (count as usize).checked_mul(2).unwrap() - 1;
    let ops = r.take(bits.div_ceil(8));
    if bits % 8 != 0 {
        assert_eq!(ops.last().unwrap() & ((1u8 << (8 - bits % 8)) - 1), 0);
    }
    let mut stack = Vec::new();
    let mut used = 0u32;
    for i in 0..bits {
        if (ops[i / 8] >> (7 - i % 8)) & 1 == 0 {
            let id = if implicit { used } else { r.u32() };
            assert!(used < count);
            let leaf = leaves[id as usize];
            assert!(leaf.born <= stop);
            stack.push(leaf);
            used += 1;
        } else {
            let b = stack.pop().unwrap();
            let a = stack.pop().unwrap();
            stack.push(Term::join(a, b));
        }
    }
    assert!(used == count && stack.len() == 1);
    stack.pop()
}

#[derive(Clone, Copy)]
struct Band {
    start: u64,
    stop: u64,
    lower: u32,
    size: u32,
}
fn bands(r: &mut Input, rows: &[(Hash, u64, Hash)], end: u64) -> Vec<Band> {
    let mut out = Vec::new();
    let mut prev = None;
    let (mut start, mut lower, mut total, mut grouped) = (0u64, 0u32, 0u32, 0u32);
    let mut close_row = |pos: u64, amount: u32| {
        let next = total.checked_add(amount).unwrap();
        if total == 0 || height(next) != height(total) {
            out.push(Band {
                start,
                stop: pos,
                lower,
                size: total,
            });
            start = pos.checked_add(1).unwrap();
            lower = next;
        }
        total = next;
    };
    for _ in 0..rows.len() {
        let id = r.u32();
        let pos = rows[id as usize].1;
        assert!(pos < end && prev.is_none_or(|pair| pair < (pos, id)));
        if let Some((old, _)) = prev {
            if old != pos {
                close_row(old, grouped);
                grouped = 0;
            }
        }
        grouped += 1;
        prev = Some((pos, id));
    }
    if let Some((old, _)) = prev {
        close_row(old, grouped);
    }
    out.push(Band {
        start,
        stop: end,
        lower,
        size: total,
    });
    out
}
risc0_zkvm::guest::entry!(main);
fn main() {
    let mut input = Vec::new();
    env::stdin().read_to_end(&mut input).unwrap();
    let mut r = Input(&input);
    assert_eq!(r.take(8), b"CVinpt01");
    let mode = r.byte();
    assert!(mode <= 2);
    let policy = r.hash();
    let epoch = r.u32();
    let n = r.u64();
    let p = r.u32();
    assert!(epoch > 0 && u64::from(epoch) <= n);
    let mut parent = [0; 32];
    let mut refs = Vec::new();
    let mut cut = Cut::genesis();
    let mut original = None;
    let mut authorities = Vec::new();
    if mode == 0 {
        parent = r.hash();
        let journal = r.field();
        env::verify(Digest::from(parent), journal).unwrap();
        let mut q = Input(journal);
        assert_eq!(q.take(8), b"BHclaim1");
        assert_eq!(q.hash(), policy);
        cut = Cut::parse(&mut q);
        assert!((cut.size, cut.epoch, cut.flat.0) == (n, epoch, u64::from(p)));
        original = Some(cut.flat.1);
        q.hash();
        let k = q.byte();
        assert!((1..=2).contains(&k));
        refs.push(k);
        refs.extend(q.take(64 * usize::from(k)));
        q.done();
    } else if mode == 1 {
        let k = r.byte();
        assert!((1..=2).contains(&k));
        refs.push(k);
        for _ in 0..k {
            let image = r.hash();
            let journal = r.field();
            env::verify(Digest::from(image), journal).unwrap();
            refs.extend(image);
            refs.extend(hash(journal));
            authorities.push(journal);
        }
    }
    let mut rows = Vec::new();
    let mut leaves = Vec::new();
    for i in 0..p {
        let k = r.hash();
        let pos = r.u64();
        let v = r.hash();
        assert!(pos < n);
        if let Some(&(key, before, _)) = rows.last() {
            assert!((key, before) < (k, pos));
        }
        leaves.push(Term::leaf(
            i,
            pos + 1,
            h(&[0], &[b"BHentry1", &k, &pos.to_be_bytes(), &v]),
        ));
        rows.push((k, pos, v));
    }
    if let Some(value) = original {
        assert_eq!(
            tree(&mut r, &leaves, p, n, true).map_or_else(|| hash(b""), |t| t.value),
            value
        );
    } else {
        let mut seen = vec![false; p as usize];
        let mut raw = Peaks::default();
        for _ in 0..epoch {
            terms::frame(&mut r, &mut cut, &mut raw, policy, &rows, &mut seen);
        }
        assert!(seen.iter().all(|&v| v) && cut.size == n && cut.epoch == epoch);
    }
    let mut kinds = BTreeSet::new();
    let mut profile = None;
    for j in &authorities {
        if j.starts_with(b"CPCARRY1") {
            assert!(authorities.len() == 1);
            let mut q = Input(j);
            q.take(8);
            assert_eq!(q.hash(), policy);
            assert_eq!(q.u64(), n);
            assert_eq!(q.u32(), epoch);
            assert_eq!(q.hash(), cut.chain);
            q.done();
        } else {
            let (kind, p) = transition::issuer(j, cut);
            assert!(kinds.insert(kind) && profile.is_none_or(|x| x == p));
            profile = Some(p);
        }
    }
    let groups = bands(&mut r, &rows, n);
    let mut peaks = Peaks::default();
    for band in &groups {
        assert!(band.start <= band.stop);
        let term = tree(&mut r, &leaves, band.size, band.stop, band.size == p);
        let (root, point, window) =
            term.map_or_else(|| (hash(b""), 0, 0), |v| (v.value, v.height, v.window));
        assert!(height(band.lower) == height(band.size) && (window as usize) <= height(band.lower));
        peaks.add(
            0,
            h(
                &[0],
                &[
                    b"CVband01",
                    &band.start.to_be_bytes(),
                    &band.stop.to_be_bytes(),
                    &band.lower.to_be_bytes(),
                    &band.size.to_be_bytes(),
                    &point.to_be_bytes(),
                    &window.to_be_bytes(),
                    &root,
                ],
            ),
        );
    }
    r.done();
    let mut claim = if mode == 2 {
        b"CVcore01".to_vec()
    } else {
        b"CVclaim1".to_vec()
    };
    claim.push(mode);
    claim.extend(parent);
    claim.extend(policy);
    claim.extend(epoch.to_be_bytes());
    claim.extend(n.to_be_bytes());
    claim.extend(cut.raw);
    claim.extend(cut.chain);
    claim.extend(p.to_be_bytes());
    claim.extend((groups.len() as u32).to_be_bytes());
    claim.extend(peaks.root());
    claim.extend(refs);
    env::commit_slice(&claim);
}
