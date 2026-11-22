//! Recode a certified uniform chronology into either optimal age/current envelope using shared native subtrees.
#![no_main]
use risc0_zkvm::{guest::env, sha::Digest};
use std::io::Read;
#[allow(dead_code)]
#[path = "../monotone_graph/wire.rs"]
mod wire;
use wire::{h, Hash, Input};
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

#[derive(Default)]
struct Stack(Vec<(i32, Cell)>);
impl Stack {
    fn push(&mut self, mut depth: i32, mut node: Cell) {
        while self.0.last().is_some_and(|(k, _)| *k == depth) {
            node = join(self.0.pop().unwrap().1, node);
            depth -= 1;
        }
        assert!(self.0.last().is_none_or(|(k, _)| *k < depth));
        self.0.push((depth, node));
    }
    fn finish(mut self) -> Cell {
        let mut v = self.0.pop().unwrap().1;
        while let Some((_, a)) = self.0.pop() {
            v = join(a, v);
        }
        v
    }
}

fn omega(mut p: u64) -> u32 {
    let mut z = 1;
    while p > 1 {
        let j = p.ilog2();
        z += j + 1;
        p = u64::from(j);
    }
    z
}

risc0_zkvm::guest::entry!(main);
fn main() {
    let mut data = Vec::new();
    env::stdin().read_to_end(&mut data).unwrap();
    let mut r = Input(&data);
    assert_eq!(r.take(8), b"AVcorein");
    let base = r.hash();
    let journal = r.field();
    env::verify(Digest::from(base), journal).unwrap();
    let mut q = Input(journal);
    assert_eq!(q.take(8), b"AVclm001");
    assert!(q.byte() <= 1 && q.byte() == 1);
    q.take(64 + 4 + 8 + 64);
    let p = q.u32();
    let d = q.u32();
    let n = q.u64();
    let root = q.hash();
    assert!(d <= p && n == 1 + u64::from(p) + 2 * u64::from(d));
    let count = q.byte();
    assert!((1..=2).contains(&count));
    q.take(64 * usize::from(count));
    q.done();
    let a = r.byte();
    let b = r.byte();
    assert!(matches!((a, b), (3, 1) | (2, 3)));
    let tip = u64::BITS - (n - 1).leading_zeros();
    let mut original = Stack::default();
    let mut buckets: Vec<Vec<Cell>> = Vec::new();
    let mut i = 0u64;
    while i < n {
        let birth = i.div_ceil(3).max(1);
        let budget = omega(birth);
        let end = n.min(3 * ((1u64 << (birth.ilog2() + 1)) - 1) + 1);
        while i < end {
            let ht = (end - i).ilog2().min(i.trailing_zeros());
            let size = 1u64 << ht;
            let upper = (budget + u32::from(a)).min(tip + u32::from(b));
            let limit = (upper.checked_sub(ht).unwrap()) as usize;
            let core = (size, r.hash());
            original.push(-(ht as i32), core);
            if limit >= buckets.len() {
                buckets.resize_with(limit + 1, Vec::new);
            }
            buckets[limit].push(core);
            i += size;
        }
    }
    r.done();
    assert_eq!(original.finish(), (n, root));
    let mut alt = Stack::default();
    let bits = buckets.len() - 1;
    let mut mass = 0u64;
    for (depth, nodes) in buckets.into_iter().enumerate() {
        mass = mass
            .checked_add(
                (nodes.len() as u64)
                    .checked_mul(1u64 << (bits - depth))
                    .unwrap(),
            )
            .unwrap();
        for cell in nodes {
            alt.push(depth as i32, cell);
        }
    }
    assert!(mass <= 1u64 << bits);
    let (len, new) = alt.finish();
    assert_eq!(len, n);
    let mut out = b"AVcores1".to_vec();
    out.extend(base);
    out.extend((journal.len() as u32).to_be_bytes());
    out.extend(journal);
    out.extend([a, b]);
    out.extend(new);
    env::commit_slice(&out);
}
