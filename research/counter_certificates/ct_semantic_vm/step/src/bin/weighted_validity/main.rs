//! Certify a proposed static prefix layout and every birth deadline from an original validity receipt.
#![no_main]
use risc0_zkvm::{guest::env, sha::Digest};
use std::io::Read;
#[allow(dead_code)]
#[path = "../../age_geometry.rs"]
mod age;
#[path = "../covering_history/capacities.rs"]
mod limits;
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
    fn leaf(&mut self, mut depth: i32, value: Hash) {
        let mut current = (1, value);
        while self.0.last().is_some_and(|(d, _)| *d == depth) {
            current = join(self.0.pop().unwrap().1, current);
            depth -= 1;
        }
        assert!(self.0.last().is_none_or(|(d, _)| *d < depth));
        self.0.push((depth, current));
    }

    fn finish(mut self) -> Cell {
        let mut current = self.0.pop().unwrap().1;
        while let Some((_, left)) = self.0.pop() {
            current = join(left, current);
        }
        current
    }
}

risc0_zkvm::guest::entry!(main);
fn main() {
    let mut data = Vec::new();
    env::stdin().read_to_end(&mut data).unwrap();
    let mut r = Input(&data);
    assert_eq!(r.take(8), b"AVwgin01");
    let base = r.hash();
    let journal = r.field();
    env::verify(Digest::from(base), journal).unwrap();
    let mut q = Input(journal);
    assert_eq!(q.take(8), b"AVclm001");
    assert!(q.byte() <= 1 && q.byte() == 0);
    q.take(64 + 4 + 8 + 64);
    let occurrences = q.u32();
    let distinct = q.u32();
    let n = q.u64();
    let root = q.hash();
    assert!(distinct <= occurrences && n == 1 + u64::from(occurrences) + 2 * u64::from(distinct));
    let issuers = q.byte();
    assert!((1..=2).contains(&issuers));
    q.take(usize::from(issuers) * 64);
    q.done();
    let extra = r.byte();
    let slack = age::Geometry::new(n, limits::CAPACITY).excess();
    let mut original = Stack::default();
    let mut buckets: Vec<Vec<Hash>> = Vec::new();
    for i in 0..n {
        let value = r.hash();
        let len = r.byte();
        let budget = limits::CAPACITY.partition_point(|v| u64::from(*v) < i.div_ceil(3));
        assert!(len <= 63 && usize::from(len) <= budget + slack as usize + usize::from(extra));
        original.leaf(budget.try_into().unwrap(), value);
        let k = usize::from(len);
        if buckets.len() <= k {
            buckets.resize_with(k + 1, Vec::new);
        }
        buckets[k].push(value);
    }
    r.done();
    assert_eq!(original.finish(), (n, root));
    let mut transformed = Stack::default();
    let mut catalogue = vec![u8::try_from(buckets.len()).unwrap()];
    for (k, bucket) in buckets.into_iter().enumerate() {
        catalogue.extend((bucket.len() as u64).to_be_bytes());
        for v in bucket {
            transformed.leaf(k as i32, v);
        }
    }
    assert_eq!(transformed.0.len(), 1);
    let (level, (leaves, new_root)) = transformed.0[0];
    assert!(level == 0 && leaves == n);
    let mut out = b"AVwgt001".to_vec();
    out.extend(base);
    out.extend((journal.len() as u32).to_be_bytes());
    out.extend(journal);
    out.push(extra);
    out.extend(catalogue);
    out.extend(new_root);
    env::commit_slice(&out);
}
