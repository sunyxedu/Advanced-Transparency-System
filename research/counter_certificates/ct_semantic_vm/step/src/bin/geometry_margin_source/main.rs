//! Reindex certified group geometry and anonymize the unfixed margin classes, without visiting occurrence openings.
#![no_main]
#[allow(dead_code)]
#[path = "../monotone_graph/wire.rs"]
mod wire;
use risc0_zkvm::{guest::env, sha::Digest};
use std::{collections::BTreeMap, io::Read};
use wire::{h, hash, Hash, Input};

#[derive(Default)]
struct Peaks(Vec<(u64, Hash)>);
impl Peaks {
    fn add(&mut self, mut w: u64, mut v: Hash) {
        while self.0.last().is_some_and(|x| x.0 == w) {
            v = h(&[1], &[&self.0.pop().unwrap().1, &v]);
            w *= 2;
        }
        assert!(self.0.last().is_none_or(|x| x.0 > w));
        self.0.push((w, v));
    }
    fn root(&self) -> Hash {
        self.0
            .iter()
            .rev()
            .map(|p| p.1)
            .reduce(|r, l| h(&[1], &[&l, &r]))
            .unwrap_or_else(|| hash(b""))
    }
}

#[derive(Clone, Copy)]
struct Record {
    epoch: u32,
    count: u64,
    digest: Hash,
    prev: usize,
}
fn merge(arena: &mut Vec<Record>, bit: u8, mut a: usize, mut b: usize) -> usize {
    let top = arena.len();
    while a != 0 && b != 0 {
        let (l, r) = (arena[a], arena[b]);
        let t = l.epoch.max(r.epoch);
        if l.epoch == t {
            a = l.prev;
        }
        if r.epoch == t {
            b = r.prev;
        }
        let digest = h(
            b"GKfork01",
            &[
                &[bit],
                &l.count.to_be_bytes(),
                &l.digest,
                &r.count.to_be_bytes(),
                &r.digest,
            ],
        );
        let prev = if a != 0 && b != 0 {
            arena.len() + 1
        } else {
            a.max(b)
        };
        arena.push(Record {
            epoch: t,
            count: l.count.checked_add(r.count).unwrap(),
            digest,
            prev,
        });
    }
    top
}
fn divergence(a: &Hash, b: &Hash) -> u8 {
    for (i, (&x, &y)) in a.iter().zip(b).enumerate() {
        if x != y {
            return (8 * i + (x ^ y).leading_zeros() as usize) as u8;
        }
    }
    panic!("repeated route")
}

struct Head {
    epoch: u32,
    groups: u32,
    chain: Hash,
    top: usize,
}
struct Frame {
    base: u64,
    n: u32,
    raw: Hash,
    cols: Hash,
    types: Hash,
}

fn columns(n: u32, runs: &[(u32, u32, u32)]) -> Hash {
    let mut d = b"GKcols01".to_vec();
    d.extend(n.to_be_bytes());
    d.extend((runs.len() as u32).to_be_bytes());
    for (a, b, c) in runs {
        d.extend(a.to_be_bytes());
        d.extend(b.to_be_bytes());
        d.extend(c.to_be_bytes());
    }
    hash(&d)
}
fn types(items: &BTreeMap<(u32, u32, u32), u32>) -> Hash {
    let mut d = b"GKtype01".to_vec();
    d.extend((items.len() as u32).to_be_bytes());
    for ((a, b, q), m) in items {
        d.extend(a.to_be_bytes());
        d.extend(b.to_be_bytes());
        d.extend(q.to_be_bytes());
        d.extend(m.to_be_bytes());
    }
    hash(&d)
}
fn cover(diff: &mut [i64], a: u32, b: u32) {
    assert!(a < b);
    diff[a as usize] += 1;
    diff[b as usize] -= 1;
}
fn prefix_cover(
    r: &mut Input,
    prefix: &[(u64, Hash)],
    at: &mut usize,
    a: u64,
    w: u64,
    stop: u64,
) -> Hash {
    if a + w <= stop {
        let (n, h) = prefix[*at];
        assert_eq!(n, w);
        *at += 1;
        return h;
    }
    if a >= stop {
        return r.hash();
    }
    let k = 1u64 << (w - 1).ilog2();
    let x = prefix_cover(r, prefix, at, a, k, stop);
    let y = prefix_cover(r, prefix, at, a + k, w - k, stop);
    h(&[1], &[&x, &y])
}
fn frame_leaf(e: u32, f: &Frame, node: Record) -> Hash {
    h(
        &[0],
        &[
            b"GKframe1",
            &e.to_be_bytes(),
            &f.base.to_be_bytes(),
            &f.n.to_be_bytes(),
            &f.raw,
            &node.count.to_be_bytes(),
            &node.digest,
            &f.cols,
            &f.types,
        ],
    )
}

risc0_zkvm::guest::entry!(main);
fn main() {
    let mut bytes = Vec::new();
    env::stdin().read_to_end(&mut bytes).unwrap();
    let mut r = Input(&bytes);
    assert_eq!(r.take(8), b"GKinput1");
    let joint = r.hash();
    let mi = r.hash();
    let fan = r.take(188);
    let dy = r.hash();
    let views = r.take(184);
    let mut combined = b"MIclaim1".to_vec();
    combined.extend(mi);
    combined.extend(hash(fan));
    combined.extend(dy);
    combined.extend(hash(views));
    env::verify(Digest::from(joint), &combined).unwrap();
    let mut m = Input(fan);
    assert_eq!(m.take(8), b"MFclaim1");
    let source = m.hash();
    assert_eq!(m.take(8), b"CPCARRY1");
    let policy = m.hash();
    let size = m.u64();
    let epochs = m.u32();
    m.hash();
    let final_raw = m.hash();
    let old_frames = m.hash();
    m.done();
    let mut v = Input(views);
    assert_eq!(v.take(8), b"DYpair01");
    assert_eq!(v.hash(), dy);
    let dual_trust = v.hash();
    assert_eq!(v.u64(), u64::from(epochs));
    assert_eq!(v.u64(), size);
    assert_eq!(v.hash(), final_raw);
    let dual_root = v.hash();
    v.hash();
    v.done();
    let approved = h(
        b"GKtrust01",
        &[&joint, &mi, &dy, &source, &policy, &dual_trust],
    );
    let stop = r.u32();
    assert!(epochs > 0 && stop <= epochs && size >= u64::from(epochs));
    let mut native = Peaks::default();
    let mut archive = vec![Record {
        epoch: 0,
        count: 0,
        digest: hash(b"GKempty1"),
        prev: 0,
    }];
    let mut heads = BTreeMap::<Hash, Head>::new();
    let initial = hash(b"GKstart1");
    let mut frames = vec![Frame {
        base: 0,
        n: 0,
        raw: hash(b""),
        cols: columns(0, &[]),
        types: types(&BTreeMap::new()),
    }];
    let mut base = 0u64;
    for epoch in 1..=stop {
        let n = r.u32();
        assert!((1..=1 << 20).contains(&n));
        let end = base.checked_add(u64::from(n)).unwrap();
        assert!(end <= size);
        let raw = r.hash();
        let nr = r.u32();
        let mut bounds = b"MFbounds".to_vec();
        let mut totals = b"MFtotals".to_vec();
        bounds.extend(nr.to_be_bytes());
        totals.extend(nr.to_be_bytes());
        let mut diff = vec![0i64; n as usize + 1];
        let mut classes = BTreeMap::<(u32, u32, u32), u32>::new();
        let mut total_quota = 0u64;
        for _ in 0..nr {
            let key = r.hash();
            let first = r.u64();
            let last = r.u64();
            let count = r.u64();
            assert!(
                base <= first
                    && first <= last
                    && last < end
                    && count > 0
                    && count <= last - first + 1
                    && (count == 1) == (first == last)
            );
            bounds.extend(key);
            bounds.extend(first.to_be_bytes());
            bounds.extend(last.to_be_bytes());
            bounds.extend(count.to_be_bytes());
            totals.extend(key);
            totals.extend(count.to_be_bytes());
            let a = (first - base) as u32;
            let b = (last - base) as u32 + 1;
            if count == u64::from(b - a) {
                cover(&mut diff, a, b);
            } else {
                cover(&mut diff, a, a + 1);
                cover(&mut diff, b - 1, b);
                if count > 2 {
                    let q = (count - 2) as u32;
                    *classes.entry((a + 1, b - 1, q)).or_default() += 1;
                    total_quota += u64::from(q);
                }
            }
            let state = heads.entry(key).or_insert(Head {
                epoch: 0,
                groups: 0,
                chain: initial,
                top: 0,
            });
            assert!(state.epoch < epoch);
            state.epoch = epoch;
            state.groups += 1;
            state.chain = h(
                b"GKadd001",
                &[
                    &state.chain,
                    &epoch.to_be_bytes(),
                    &first.to_be_bytes(),
                    &last.to_be_bytes(),
                    &count.to_be_bytes(),
                ],
            );
            let leaf = h(
                b"GKleaf01",
                &[&key, &state.groups.to_be_bytes(), &state.chain],
            );
            let prev = state.top;
            state.top = archive.len();
            archive.push(Record {
                epoch,
                count: 1,
                digest: leaf,
                prev,
            });
        }
        let mut fanout = b"MFfan001".to_vec();
        fanout.extend(n.to_be_bytes());
        let mut live = 0i64;
        let mut sum = 0u64;
        let mut runs = Vec::<(u32, u32, u32)>::new();
        let (mut begin, mut prior) = (0, 0);
        for j in 0..n {
            let f = r.u32();
            assert!(f <= nr);
            fanout.extend(f.to_be_bytes());
            live += diff[j as usize];
            assert!(live >= 0 && live <= i64::from(f));
            let c = f - live as u32;
            sum += u64::from(c);
            if c != prior {
                if prior > 0 {
                    runs.push((begin, j, prior));
                }
                begin = j;
                prior = c;
            }
        }
        if prior > 0 {
            runs.push((begin, n, prior));
        }
        assert_eq!(live + diff[n as usize], 0);
        assert_eq!(sum, total_quota);
        native.add(
            1,
            h(
                &[0],
                &[
                    b"MFframe1",
                    &epoch.to_be_bytes(),
                    &base.to_be_bytes(),
                    &n.to_be_bytes(),
                    &raw,
                    &hash(&bounds),
                    &hash(&totals),
                    &hash(&fanout),
                ],
            ),
        );
        frames.push(Frame {
            base,
            n,
            raw,
            cols: columns(n, &runs),
            types: types(&classes),
        });
        base = end;
    }
    if stop == epochs {
        assert_eq!(base, size);
        assert_eq!(frames.last().unwrap().raw, final_raw);
    }
    if stop == epochs {
        assert_eq!(native.root(), old_frames);
    } else if stop > 0 {
        let mut i = 0;
        assert_eq!(
            prefix_cover(
                &mut r,
                &native.0,
                &mut i,
                0,
                u64::from(epochs),
                u64::from(stop)
            ),
            old_frames
        );
        assert_eq!(i, native.0.len());
    }
    r.done();
    let mut last = None;
    let mut stack = Vec::<(u8, usize)>::new();
    let mut top = 0;
    for (key, head) in heads {
        if let Some(previous) = last {
            let bit = divergence(&previous, &key);
            while stack.last().is_some_and(|x| x.0 > bit) {
                let (b, l) = stack.pop().unwrap();
                top = merge(&mut archive, b, l, top);
            }
            assert!(stack.last().is_none_or(|x| x.0 < bit));
            stack.push((bit, top));
        }
        top = head.top;
        last = Some(key);
    }
    while let Some((b, l)) = stack.pop() {
        top = merge(&mut archive, b, l, top);
    }
    let mut leaves = Vec::new();
    for e in (0..=stop).rev() {
        while top > 0 && archive[top].epoch > e {
            top = archive[top].prev;
        }
        leaves.push(frame_leaf(e, &frames[e as usize], archive[top]));
    }
    let mut table = Peaks::default();
    for l in leaves.into_iter().rev() {
        table.add(1, l);
    }
    let mut output = b"GKclaim1".to_vec();
    output.extend(approved);
    output.extend(epochs.to_be_bytes());
    output.extend(size.to_be_bytes());
    output.extend(final_raw);
    output.extend(dual_root);
    output.extend(old_frames);
    output.extend(stop.to_be_bytes());
    output.extend(table.root());
    env::commit_slice(&output);
}
