use super::{
    cells::{Body, Opened, Rules},
    h,
    index::Hash,
    Input,
};
use std::collections::{BTreeMap, BTreeSet};

fn join(a: &Hash, b: &Hash) -> Hash {
    h(b"MG-join1", &[a, b])
}

fn defaults(rules: &Rules) -> Vec<Hash> {
    let mut table = vec![h(b"MG-empty1", &[&rules.scope])];
    for i in 0..usize::from(rules.bits) + 2 {
        table.push(join(&table[i], &table[i]));
    }
    table
}

pub fn genesis_root(rules: &Rules) -> Hash {
    let zero = defaults(rules);
    let mut a = h(b"MG-leaf1", &[&rules.scope, &rules.genesis_row_wire()]);
    let mut b = h(b"MG-leaf1", &[&rules.scope, &rules.genesis().wire()]);
    for sibling in &zero[..usize::from(rules.bits) + 1] {
        a = join(&a, sibling);
        b = join(&b, sibling);
    }
    join(&a, &b)
}

struct Boundary<'a> {
    leaves: &'a [(u64, Hash, Hash)],
    opaque: &'a [(u32, Hash)],
    visited: u32,
    zero: &'a [Hash],
}

impl Boundary<'_> {
    fn visit(&mut self, lo: u64, level: u8) -> (Hash, Hash) {
        if self
            .leaves
            .first()
            .is_none_or(|v| v.0 >= lo + (1u64 << level))
        {
            let mut digest = self.zero[usize::from(level)];
            if let Some((i, hash)) = self.opaque.first() {
                assert!(*i >= self.visited);
                if *i == self.visited {
                    assert_ne!(*hash, digest);
                    digest = *hash;
                    self.opaque = &self.opaque[1..];
                }
            }
            self.visited = self.visited.checked_add(1).unwrap();
            (digest, digest)
        } else if level == 0 {
            let (i, a, b) = self.leaves[0];
            assert_eq!(i, lo);
            self.leaves = &self.leaves[1..];
            (a, b)
        } else {
            let (a, b) = self.visit(lo, level - 1);
            let (c, d) = self.visit(lo + (1u64 << (level - 1)), level - 1);
            let old = join(&a, &c);
            (old, if a == b && c == d { old } else { join(&b, &d) })
        }
    }
}

fn open(rules: &Rules, before: Hash, after: Hash, wire: &[u8]) -> (Opened, Vec<u64>) {
    let mut r = Input(wire);
    assert_eq!(r.take(8), b"MGpatch1");
    let n = r.u32() as usize;
    assert!(n <= r.0.len() / 13 && n as u64 <= 4 * rules.stride);
    let mut cells: Opened = BTreeMap::new();
    let mut changes = Vec::new();
    let mut leaves = Vec::with_capacity(n);
    let zero = defaults(rules);
    let leaf = |v: &[u8]| {
        if v.is_empty() {
            zero[0]
        } else {
            h(b"MG-leaf1", &[&rules.scope, v])
        }
    };
    for _ in 0..n {
        let i = r.u64();
        assert!(i < 4 * rules.stride && leaves.last().is_none_or(|&(p, _, _)| p < i));
        let flag = r.byte();
        let old = r.field();
        let new = match flag {
            0 => old,
            1 => r.field(),
            _ => panic!("unknown graph operation"),
        };
        let a = leaf(old);
        let b = if flag == 0 {
            a
        } else {
            assert_ne!(old, new);
            changes.push(i);
            leaf(new)
        };
        let previous = Body::parse(old);
        let value = if flag == 0 {
            previous.clone()
        } else {
            Body::parse(new)
        };
        cells.insert(i, (previous, value));
        leaves.push((i, a, b));
    }
    let m = r.u32() as usize;
    assert_eq!(m.checked_mul(36).unwrap(), r.0.len());
    let mut opaque = Vec::with_capacity(m);
    for _ in 0..m {
        let i = r.u32();
        assert!(opaque.last().is_none_or(|&(prior, _)| prior < i));
        opaque.push((i, r.hash()));
    }
    r.done();
    let mut tree = Boundary {
        leaves: &leaves,
        opaque: &opaque,
        visited: 0,
        zero: &zero,
    };
    assert_eq!(tree.visit(0, rules.bits + 2), (before, after));
    assert!(tree.opaque.is_empty() && tree.leaves.is_empty());
    (cells, changes)
}

pub fn verify(rules: &Rules, before: Hash, after: Hash, wire: &[u8]) -> Opened {
    let (cells, changes) = open(rules, before, after, wire);
    let mut needed = BTreeSet::new();
    for i in changes {
        rules.check(&cells, i, &mut needed);
    }
    assert!(needed.iter().eq(cells.keys()));
    cells
}

#[allow(dead_code)] // Used by the separate chain verifier.
pub fn read_one(rules: &Rules, root: Hash, address: u64, wire: &[u8]) -> Body {
    let (mut cells, changes) = open(rules, root, root, wire);
    assert!(changes.is_empty() && cells.len() == 1);
    cells.remove(&address).unwrap().1.unwrap()
}
