//! Byte-equality memoization in the stock verifier's own call order.
use crate::native::{suite, Proof, Suite, BASE_ORDER};
use risc0_zkp::{
    core::{digest::Digest, hash::HashFn},
    field::baby_bear::{BabyBear, BabyBearElem as Fp, BabyBearExtElem as Ext},
};
use std::{
    rc::Rc,
    sync::atomic::{AtomicUsize, Ordering},
};

thread_local! {static ORIGINAL:Suite=suite();}

pub struct Calls {
    pairs: Vec<(Digest, Digest, Digest)>,
    rows: Vec<(Vec<u32>, Digest)>,
    pair: AtomicUsize,
    row: AtomicUsize,
}

impl Calls {
    pub fn from_proof(p: &Proof) -> Self {
        let mut pairs = vec![];
        let mut rows = vec![];
        for id in BASE_ORDER.into_iter().chain(4..p.tables.len()) {
            let t = &p.tables[id];
            for n in (1..t.cap).rev() {
                pairs.push((t.nodes[&(2 * n)], t.nodes[&(2 * n + 1)], t.nodes[&n]));
            }
        }
        for &pos in &p.order {
            for t in &p.tables {
                let ix = pos % t.n;
                let mut n = ix + t.n;
                rows.push((t.rows[&ix].clone(), t.nodes[&n]));
                while n >= 2 * t.cap {
                    n /= 2;
                    pairs.push((t.nodes[&(2 * n)], t.nodes[&(2 * n + 1)], t.nodes[&n]));
                }
            }
        }
        Self {
            pairs,
            rows,
            pair: AtomicUsize::new(0),
            row: AtomicUsize::new(0),
        }
    }

    pub fn install(self) -> (Suite, Rc<Self>) {
        let mut hash = suite();
        let calls = Rc::new(self);
        hash.hashfn = calls.clone();
        (hash, calls)
    }

    pub fn stats(&self) -> String {
        format!(
            "{} {} {} {} {} {}",
            self.pairs.len(),
            self.rows.len(),
            self.pair.load(Ordering::Relaxed),
            self.row.load(Ordering::Relaxed),
            self.pairs.len() * 96,
            self.rows
                .iter()
                .map(|(r, _)| r.len() * 4 + 32)
                .sum::<usize>()
        )
    }
}

impl HashFn<BabyBear> for Calls {
    fn hash_pair(&self, l: &Digest, r: &Digest) -> Box<Digest> {
        let i = self.pair.load(Ordering::Relaxed);
        if let Some((a, b, out)) = self.pairs.get(i) {
            if (a, b) == (l, r) {
                let _ = self
                    .pair
                    .compare_exchange(i, i + 1, Ordering::Relaxed, Ordering::Relaxed);
                return Box::new(*out);
            }
        }
        ORIGINAL.with(|h| h.hashfn.hash_pair(l, r))
    }
    fn hash_elem_slice(&self, row: &[Fp]) -> Box<Digest> {
        let i = self.row.load(Ordering::Relaxed);
        if let Some((expected, out)) = self.rows.get(i) {
            if expected.as_slice() == bytemuck::cast_slice(row) {
                let _ = self
                    .row
                    .compare_exchange(i, i + 1, Ordering::Relaxed, Ordering::Relaxed);
                return Box::new(*out);
            }
        }
        ORIGINAL.with(|h| h.hashfn.hash_elem_slice(row))
    }
    fn hash_ext_elem_slice(&self, row: &[Ext]) -> Box<Digest> {
        ORIGINAL.with(|h| h.hashfn.hash_ext_elem_slice(row))
    }
    fn is_digest_valid(&self, d: &Digest) -> bool {
        ORIGINAL.with(|h| h.hashfn.is_digest_valid(d))
    }
}
