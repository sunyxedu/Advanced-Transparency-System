use crate::wire::{h, hash, Hash, Input};
use std::collections::{BTreeMap, BTreeSet};

type Cells = BTreeMap<usize, Hash>;
type Edits = BTreeMap<u64, (Option<Hash>, Hash)>;

fn prefix(x: u64, z: u32) -> u64 {
    x.checked_shr(z).unwrap_or(0)
}
fn digit(x: u64, z: u32, b: u32) -> usize {
    ((x >> z) & ((1u64 << b) - 1)) as usize
}
fn allocated(slots: u64, top: u32, p: u64) -> bool {
    slots > 0 && p <= prefix(slots - 1, top)
}

struct Shape {
    bounds: Vec<u32>,
}
impl Shape {
    fn new(slots: u64) -> Self {
        assert!(slots > 0);
        let high = (64 - (slots - 1).leading_zeros()).max(1);
        let mut z = 0u32;
        let mut bounds = vec![0];
        while z < high {
            z += 32 - (z + 1).leading_zeros();
            bounds.push(z);
        }
        Self { bounds }
    }
    fn at(&self, z: u32) -> usize {
        self.bounds.binary_search(&z).unwrap()
    }
    fn below(&self, top: u32) -> (u32, u32) {
        let j = self.at(top);
        assert!(j > 0);
        let z = self.bounds[j - 1];
        (z, top - z)
    }
}

fn join(tag: &[u8], l: Hash, r: Hash) -> Hash {
    h(tag, &[&l, &r])
}
fn branch(epoch: u64, top: u32, p: u64, v: Hash) -> Hash {
    h(
        b"SpFork01",
        &[
            &epoch.to_be_bytes(),
            &u64::from(top).to_be_bytes(),
            &p.to_be_bytes(),
            &v,
        ],
    )
}
fn terminal(epoch: u64, s: u64, b: Hash) -> Hash {
    h(b"SpLeaf01", &[&epoch.to_be_bytes(), &s.to_be_bytes(), &b])
}
fn spine(epoch: u64, top: u32, bottom: u32, s: u64, child: Hash, v: Hash) -> Hash {
    h(
        b"SpPath01",
        &[
            &epoch.to_be_bytes(),
            &u64::from(top).to_be_bytes(),
            &u64::from(bottom).to_be_bytes(),
            &s.to_be_bytes(),
            &child,
            &v,
        ],
    )
}
fn split(a: usize, n: usize, tail: bool) -> (usize, bool) {
    let b = a.max(1);
    if tail && b < n {
        (b, true)
    } else {
        (1usize << (n - 1).ilog2(), false)
    }
}
fn recover(known: &[(usize, Hash)], n: usize, sides: &[Hash], cols: bool) -> Hash {
    fn visit(
        items: &[(usize, Hash)],
        a: usize,
        n: usize,
        tail: bool,
        tag: &[u8],
        s: &mut std::slice::Iter<Hash>,
    ) -> Hash {
        if items.is_empty() {
            return *s.next().unwrap();
        }
        if n == 1 {
            assert_eq!(items.len(), 1);
            assert_eq!(items[0].0, a);
            return items[0].1;
        }
        let (k, r) = split(a, n, tail);
        let mid = items.partition_point(|x| x.0 < a + k);
        join(
            tag,
            visit(&items[..mid], a, k, false, tag, s),
            visit(&items[mid..], a + k, n - k, r, tag, s),
        )
    }
    assert!(!known.is_empty() && n > 0);
    let mut it = sides.iter();
    let value = visit(
        known,
        0,
        n,
        cols,
        if cols { b"SpCol001" } else { b"SpTab001" },
        &mut it,
    );
    assert!(it.next().is_none());
    value
}
fn vector(xs: &[Hash]) -> Hash {
    fn go(xs: &[Hash], a: usize, tail: bool) -> Hash {
        if xs.len() == 1 {
            return xs[0];
        }
        let (k, r) = split(a, xs.len(), tail);
        join(b"SpCol001", go(&xs[..k], a, false), go(&xs[k..], a + k, r))
    }
    go(xs, 0, true)
}
fn words(r: &mut Input, limit: usize) -> Vec<Hash> {
    let n = r.u32() as usize;
    assert!(n <= limit);
    (0..n).map(|_| r.hash()).collect()
}

struct Table {
    bits: u32,
    cells: Cells,
    sides: Vec<Hash>,
}
impl Table {
    fn old(bits: u32, keys: &[usize], r: &mut Input) -> Self {
        let vals = words(r, keys.len());
        assert_eq!(vals.len(), keys.len());
        let sides = words(r, 1usize << bits);
        Self {
            bits,
            cells: keys.iter().copied().zip(vals).collect(),
            sides,
        }
    }
    fn root(&self) -> Hash {
        recover(
            &self.cells.iter().map(|(&a, &v)| (a, v)).collect::<Vec<_>>(),
            1 << self.bits,
            &self.sides,
            false,
        )
    }
}
enum Saved {
    Proved(Table),
    Virtual(Hash),
}

struct Check<'a, 'b> {
    old: u64,
    nil: Hash,
    empty: Vec<Hash>,
    shape: Shape,
    edits: &'b Edits,
    touched: BTreeMap<(u32, u64), Vec<usize>>,
    found: BTreeSet<u64>,
    cuts: BTreeMap<(u32, u64), Saved>,
    heads: Input<'a>,
    tables: Input<'a>,
    cols: Input<'a>,
}
impl Check<'_, '_> {
    fn visit(&mut self, mut entry: u32, p: u64, known: Hash, parent: u64, rule: u8) {
        if known == self.nil {
            assert!(!allocated(self.old, entry, p));
            return;
        }
        let k = self.heads.byte();
        let epoch = self.heads.u64();
        assert!(match rule {
            1 => epoch == parent,
            2 => epoch < parent,
            _ => epoch <= parent,
        });
        let (top, bottom, coord, child, value) = match k {
            0 => (0, 0, self.heads.u64(), self.nil, self.heads.hash()),
            1 => (
                u32::from(self.heads.byte()),
                0,
                self.heads.u64(),
                self.nil,
                self.heads.hash(),
            ),
            2 => (
                u32::from(self.heads.byte()),
                u32::from(self.heads.byte()),
                self.heads.u64(),
                self.heads.hash(),
                self.heads.hash(),
            ),
            _ => panic!("unknown old token type"),
        };
        let itop = self.shape.at(top);
        let want = match k {
            0 => terminal(epoch, coord, value),
            1 => branch(epoch, top, coord, value),
            _ => spine(epoch, top, bottom, coord, child, value),
        };
        assert_eq!(want, known);
        while top < entry {
            assert_eq!(p, 0);
            assert_eq!(if k == 1 { coord } else { prefix(coord, top) }, 0);
            let (z, _) = self.shape.below(entry);
            let digits = &self.touched[&(entry, p)];
            for &c in digits {
                if c != 0 {
                    assert!(!allocated(self.old, z, c as u64));
                }
            }
            assert!(self
                .cuts
                .insert((entry, p), Saved::Virtual(known))
                .is_none());
            if !digits.contains(&0) {
                return;
            }
            entry = z;
        }
        if k == 0 {
            assert!(
                entry == 0 && coord == p && coord < self.old && self.edits[&p].0 == Some(value)
            );
            assert!(self.found.insert(p));
            return;
        }
        if k == 1 {
            assert!(top == entry && coord == p);
            let (z, b) = self.shape.below(top);
            let ks = &self.touched[&(top, p)];
            let tab = Table::old(b, ks, &mut self.tables);
            assert_eq!(tab.root(), value);
            let exits = tab.cells.iter().map(|(&a, &h)| (a, h)).collect::<Vec<_>>();
            assert!(self.cuts.insert((top, p), Saved::Proved(tab)).is_none());
            for (a, v) in exits {
                self.visit(z, (p << b) + a as u64, v, epoch, 0);
            }
            return;
        }
        assert!(bottom < entry && entry <= top && coord < self.old && prefix(coord, entry) == p);
        let low = self.shape.at(bottom);
        let mut selected = Vec::new();
        let mut sides = Vec::new();
        let mut through = true;
        for j in (low..self.shape.at(entry)).rev() {
            let z = self.shape.bounds[j];
            let t = self.shape.bounds[j + 1];
            let b = t - z;
            let par = prefix(coord, t);
            let own = digit(coord, z, b);
            let ks = &self.touched[&(t, par)];
            let mut opened = ks.clone();
            if let Err(i) = opened.binary_search(&own) {
                opened.insert(i, own);
            }
            let mut tab = Table::old(b, &opened, &mut self.tables);
            assert_eq!(tab.cells[&own], self.nil);
            selected.push((j - low, tab.root()));
            for &a in ks {
                if a != own {
                    sides.push((z, (par << b) + a as u64, tab.cells[&a]));
                }
            }
            tab.cells
                .insert(own, if z == bottom { child } else { known });
            assert!(self.cuts.insert((t, par), Saved::Proved(tab)).is_none());
            if ks.binary_search(&own).is_err() {
                through = false;
                break;
            }
        }
        selected.reverse();
        let frontier = words(&mut self.cols, itop - low);
        assert_eq!(recover(&selected, itop - low, &frontier, true), value);
        for (z, group, v) in sides {
            self.visit(z, group, v, epoch, 2);
        }
        if through {
            self.visit(bottom, prefix(coord, bottom), child, epoch, 1);
        }
    }
    fn replace(&mut self, top: u32, p: u64, changes: Cells) -> Hash {
        let (_z, b) = self.shape.below(top);
        let old = self.cuts.remove(&(top, p));
        if let Some(Saved::Proved(mut tab)) = old {
            for (index, value) in changes {
                *tab.cells.get_mut(&index).unwrap() = value;
            }
            return tab.root();
        }
        let mut vals = changes;
        if let Some(Saved::Virtual(v)) = old {
            vals.entry(0).or_insert(v);
        } else {
            assert!(!allocated(self.old, top, p));
        }
        fn sparse(a: usize, b: u32, x: &[(usize, Hash)], emp: &[Hash]) -> Hash {
            if x.is_empty() {
                return emp[b as usize];
            }
            if b == 0 {
                assert_eq!(x.len(), 1);
                assert_eq!(x[0].0, a);
                return x[0].1;
            }
            let mid = a + (1usize << (b - 1));
            let at = x.partition_point(|v| v.0 < mid);
            join(
                b"SpTab001",
                sparse(a, b - 1, &x[..at], emp),
                sparse(mid, b - 1, &x[at..], emp),
            )
        }
        sparse(0, b, &vals.into_iter().collect::<Vec<_>>(), &self.empty)
    }
    fn publish(&mut self, epoch: u64, depth: usize, entries: &[(u64, Hash)]) -> Hash {
        let (s, body) = entries[0];
        let last = entries.last().unwrap().0;
        if depth == 0 {
            assert_eq!(entries.len(), 1);
            return terminal(epoch, s, body);
        }
        let top = self.shape.bounds[depth];
        let z = self.shape.bounds[depth - 1];
        let b = top - z;
        let p = prefix(s, top);
        if s >> z != last >> z {
            let mut cs = Cells::new();
            for group in entries.chunk_by(|a, b| a.0 >> z == b.0 >> z) {
                cs.insert(
                    digit(group[0].0, z, b),
                    self.publish(epoch, depth - 1, group),
                );
            }
            return branch(epoch, top, p, self.replace(top, p, cs));
        }
        let mut d = depth;
        let mut cols = Vec::new();
        while d > 0 {
            let dz = self.shape.bounds[d - 1];
            let hi = self.shape.bounds[d];
            if s >> dz != last >> dz {
                break;
            }
            cols.push(self.replace(
                hi,
                prefix(s, hi),
                Cells::from([(digit(s, dz, hi - dz), self.nil)]),
            ));
            d -= 1;
        }
        let bottom = self.shape.bounds[d];
        let base = self.publish(epoch, d, entries);
        cols.reverse();
        spine(epoch, top, bottom, s, base, vector(&cols))
    }
}

pub fn apply(
    r: &mut Input,
    old_slots: u64,
    old_token: Hash,
    epoch: u64,
    edits: &Edits,
) -> (u64, Hash) {
    let heads = Input(r.field());
    let tables = Input(r.field());
    let cols = Input(r.field());
    if edits.is_empty() {
        heads.done();
        tables.done();
        cols.done();
        return (old_slots, old_token);
    }
    let mut slots = old_slots;
    let mut last = None;
    let mut changes = Vec::new();
    for (&s, &(past, fresh)) in edits {
        assert!(s <= slots && (s < old_slots) == past.is_some());
        if s == slots {
            slots = slots.checked_add(1).unwrap();
        }
        changes.push((s, fresh));
    }
    let shape = Shape::new(slots);
    let depth = shape.bounds.len() - 1;
    let top = shape.bounds[depth];
    let mut touched: BTreeMap<(u32, u64), Vec<usize>> = BTreeMap::new();
    for &(s, _) in &changes {
        let stop = last.map_or(top, |prev: u64| 64 - (prev ^ s).leading_zeros());
        for w in shape.bounds.windows(2) {
            let z = w[0];
            if z >= stop {
                break;
            }
            touched
                .entry((w[1], prefix(s, w[1])))
                .or_default()
                .push(digit(s, z, w[1] - z));
        }
        last = Some(s);
    }
    let nil = hash(b"SpNil001");
    let mut empty = vec![nil];
    let max = shape.bounds.windows(2).map(|w| w[1] - w[0]).max().unwrap();
    for _ in 0..max {
        let v = *empty.last().unwrap();
        empty.push(join(b"SpTab001", v, v));
    }
    let mut c = Check {
        old: old_slots,
        nil,
        empty,
        shape,
        edits,
        touched,
        found: BTreeSet::new(),
        cuts: BTreeMap::new(),
        heads,
        tables,
        cols,
    };
    c.visit(top, 0, old_token, epoch - 1, 0);
    assert_eq!(
        c.found.len(),
        edits.values().filter(|v| v.0.is_some()).count()
    );
    c.heads.done();
    c.tables.done();
    c.cols.done();
    let value = c.publish(epoch, depth, &changes);
    assert!(c.cuts.is_empty());
    (slots, value)
}
