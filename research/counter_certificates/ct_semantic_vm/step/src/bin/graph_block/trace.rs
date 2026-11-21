use super::cells::{Body, Cut, Opened, Rules};
use super::wire::{h, Hash, Input};
use std::collections::{BTreeMap, BTreeSet};

pub struct Timeline {
    pub entering: Hash,
    pub changes: Vec<(u64, Hash)>,
}

struct Leaf<'a> {
    address: u64,
    old: &'a [u8],
    new: &'a [u8],
}

fn join(a: &Hash, b: &Hash) -> Hash {
    h(b"MG-join1", &[a, b])
}

fn word(bytes: &[u8]) -> u64 {
    u64::from_be_bytes(bytes.try_into().unwrap())
}

impl Leaf<'_> {
    fn history(&self, scope: &Hash, empty: Hash, lo: u64, hi: u64) -> Timeline {
        let entering = if self.old.is_empty() {
            empty
        } else {
            h(b"MG-leaf1", &[scope, self.old])
        };
        let mut changes = Vec::new();
        if self.old != self.new {
            let v = self.new;
            let full = h(b"MG-leaf1", &[scope, v]);
            // Body::parse and the original graph rules have already checked these canonical wires.
            if v[0] == b'R' {
                let born = word(&v[9..17]);
                let split = v.len() - 16;
                let death = word(&v[split + 8..]);
                let without_spend = || h(b"MG-leaf1", &[scope, &v[..split], &[0; 16]]);
                if self.old.is_empty() {
                    assert!(
                        lo < born && born <= hi && (death == 0 || (born <= death && death <= hi))
                    );
                    if death > born {
                        changes.push((born, without_spend()));
                        changes.push((death, full));
                    } else {
                        changes.push((born, full));
                    }
                } else {
                    assert!(born <= lo && lo < death && death <= hi && entering == without_spend());
                    changes.push((death, full));
                }
            } else {
                let time = match v[0] {
                    b'C' => word(&v[1..9]),
                    b'E' => word(&v[9..17]),
                    _ => panic!("invalid original leaf"),
                };
                assert!(self.old.is_empty() && lo < time && time <= hi);
                changes.push((time, full));
            }
        }
        Timeline { entering, changes }
    }
}

fn merge(left: Timeline, right: Timeline) -> Timeline {
    let (mut a, mut b) = (left.entering, right.entering);
    let entering = join(&a, &b);
    let mut x = left.changes.into_iter().peekable();
    let mut y = right.changes.into_iter().peekable();
    let mut changes = Vec::new();
    loop {
        let time = match (x.peek(), y.peek()) {
            (None, None) => break,
            (Some((t, _)), None) | (None, Some((t, _))) => *t,
            (Some((s, _)), Some((t, _))) => (*s).min(*t),
        };
        if x.peek().is_some_and(|v| v.0 == time) {
            a = x.next().unwrap().1;
        }
        if y.peek().is_some_and(|v| v.0 == time) {
            b = y.next().unwrap().1;
        }
        changes.push((time, join(&a, &b)));
    }
    Timeline { entering, changes }
}

struct Frontier<'a> {
    scope: &'a Hash,
    zeros: Vec<Hash>,
    leaves: &'a [Leaf<'a>],
    opaque: &'a [(u32, Hash)],
    visited: u32,
    lo: u64,
    hi: u64,
}

impl Frontier<'_> {
    fn visit(&mut self, start: u64, height: u8) -> Timeline {
        if self
            .leaves
            .first()
            .is_none_or(|v| v.address >= start + (1u64 << height))
        {
            let zero = self.zeros[usize::from(height)];
            let mut entering = zero;
            if let Some((i, d)) = self.opaque.first() {
                assert!(*i >= self.visited);
                if *i == self.visited {
                    assert_ne!(*d, zero);
                    entering = *d;
                    self.opaque = &self.opaque[1..];
                }
            }
            self.visited = self.visited.checked_add(1).unwrap();
            return Timeline {
                entering,
                changes: Vec::new(),
            };
        }
        if height == 0 {
            let leaf = &self.leaves[0];
            assert_eq!(leaf.address, start);
            self.leaves = &self.leaves[1..];
            return leaf.history(self.scope, self.zeros[0], self.lo, self.hi);
        }
        let left = self.visit(start, height - 1);
        let right = self.visit(start + (1u64 << (height - 1)), height - 1);
        merge(left, right)
    }
}

pub fn derive(
    rules: &Rules,
    a: u64,
    start_cut: &Cut,
    b: u64,
    bytes: &[u8],
) -> (Timeline, Vec<Cut>) {
    let mut r = Input(bytes);
    assert_eq!(r.take(8), b"MGpatch1");
    let n = r.u32() as usize;
    assert!(n <= r.0.len() / 13 && n as u64 <= 4 * rules.stride && a < b && b - a <= n as u64);
    let mut cells: Opened = BTreeMap::new();
    let mut leaves = Vec::with_capacity(n);
    let mut changed = Vec::new();
    let mut cuts = Vec::new();
    for _ in 0..n {
        let address = r.u64();
        assert!(
            address < 4 * rules.stride && leaves.last().is_none_or(|v: &Leaf| v.address < address)
        );
        let flag = r.byte();
        let old = r.field();
        let before = Body::parse(old);
        let (new, after) = match flag {
            0 => (old, before.clone()),
            1 => {
                let v = r.field();
                assert_ne!(old, v);
                changed.push(address);
                (v, Body::parse(v))
            }
            _ => panic!("incorrect native patch flag"),
        };
        if flag == 1 && address >= rules.addr(2, 0) {
            let index = a + 1 + cuts.len() as u64;
            assert!(index <= b && address == rules.addr(2, index) && before.is_none());
            let Some(Body::Cut(c)) = &after else {
                panic!("incorrect cut lane")
            };
            cuts.push(c.clone());
        }
        cells.insert(address, (before, after));
        leaves.push(Leaf { address, old, new });
    }
    assert_eq!(cuts.len() as u64, b - a);
    assert_eq!(
        cells[&rules.addr(2, a)].0.as_ref(),
        Some(&Body::Cut(start_cut.clone()))
    );
    let mut needed = BTreeSet::new();
    for i in changed {
        rules.check(&cells, i, &mut needed);
    }
    assert!(needed.iter().eq(cells.keys()));
    let m = r.u32() as usize;
    assert_eq!(m.checked_mul(36), Some(r.0.len()));
    let mut opaque = Vec::with_capacity(m);
    for _ in 0..m {
        let index = r.u32();
        assert!(opaque.last().is_none_or(|&(prior, _)| prior < index));
        opaque.push((index, r.hash()));
    }
    r.done();
    let mut zeros = vec![h(b"MG-empty1", &[&rules.scope])];
    for _ in 0..rules.bits + 2 {
        let v = zeros.last().unwrap();
        zeros.push(join(v, v));
    }
    let mut f = Frontier {
        scope: &rules.scope,
        zeros,
        leaves: &leaves,
        opaque: &opaque,
        visited: 0,
        lo: start_cut.size,
        hi: cuts.last().unwrap().size,
    };
    let timeline = f.visit(0, rules.bits + 2);
    assert!(f.leaves.is_empty() && f.opaque.is_empty());
    assert_eq!(timeline.changes.len(), cuts.len());
    (timeline, cuts)
}
