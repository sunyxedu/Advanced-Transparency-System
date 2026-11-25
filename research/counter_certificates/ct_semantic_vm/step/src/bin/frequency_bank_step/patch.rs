use crate::wire::{h, hash, Hash, Input};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Copy)]
pub struct Pin {
    pub through: u64,
    pub postings: u64,
    pub touches: u64,
    pub names: u64,
    pub births: Hash,
    pub banks: Hash,
}

impl Pin {
    pub fn read(r: &mut Input) -> Self {
        let p = Self {
            through: r.u64(),
            postings: r.u64(),
            touches: r.u64(),
            names: r.u64(),
            births: r.hash(),
            banks: r.hash(),
        };
        assert!(
            p.names <= p.touches
                && p.touches <= p.postings
                && (p.names == 0) == (p.postings == 0)
                && (p.names == 0) == (p.through == 0)
        );
        p
    }
    pub fn write(&self, out: &mut Vec<u8>) {
        for n in [self.through, self.postings, self.touches, self.names] {
            out.extend(n.to_be_bytes());
        }
        out.extend(self.births);
        out.extend(self.banks);
    }
}

fn post(a: Hash, b: Hash) -> Hash {
    h(b"IncPost1", &[&a, &b])
}

fn posting(r: &mut Input, n: u64, atoms: &[Hash]) -> (Option<Hash>, Hash) {
    let total = n.checked_add(atoms.len() as u64).unwrap();
    let top = (n ^ total).ilog2();
    let tail = n & ((1u64 << top) - 1);
    let keep = n - tail;
    let initial = (keep > 0).then(|| r.hash());
    let mut original = initial;
    let mut pieces = Vec::new();
    for level in (0..64).rev().filter(|d| tail >> d & 1 == 1) {
        let value = r.hash();
        original = Some(original.map_or(value, |left| post(left, value)));
        pieces.push((level, value));
    }
    for &atom in atoms {
        let mut z = atom;
        let mut lev = 0;
        while pieces.last().is_some_and(|p| p.0 == lev) {
            z = post(pieces.pop().unwrap().1, z);
            lev += 1;
        }
        pieces.push((lev, z));
    }
    let result = initial
        .into_iter()
        .chain(pieces.into_iter().map(|p| p.1))
        .reduce(post)
        .unwrap();
    (original, result)
}

#[derive(Clone, Copy)]
struct Row {
    key: Hash,
    g: u64,
    n: u64,
    post: Hash,
}

impl Row {
    fn digest(self) -> Hash {
        h(
            b"IncSlot1",
            &[
                &self.key,
                &self.g.to_be_bytes(),
                &self.n.to_be_bytes(),
                &self.post,
            ],
        )
    }
}

#[derive(Default)]
struct Change {
    old: BTreeMap<u64, Row>,
    stay: BTreeMap<u64, Row>,
    depart: BTreeSet<u64>,
    add: Vec<Row>,
}

#[derive(Clone, Copy)]
struct Bank {
    n: u64,
    root: Hash,
}

fn tier(j: u32, b: Bank, below: Hash) -> Hash {
    h(
        b"IncTier1",
        &[&[j as u8], &b.n.to_be_bytes(), &b.root, &below],
    )
}

fn combine(a: Option<Hash>, b: Option<Hash>) -> Option<Hash> {
    if let Some(b) = b {
        Some(h(b"IncBank1", &[&a.unwrap(), &b]))
    } else {
        a
    }
}

struct Array<'a> {
    before: &'a BTreeMap<u64, Row>,
    after: &'a BTreeMap<u64, Row>,
    old: u64,
    new: u64,
    marks: Vec<u64>,
    next: usize,
    remaining: u32,
    empty: Hash,
}

impl Array<'_> {
    fn visit(&mut self, r: &mut Input, start: u128, width: u128) -> (Option<Hash>, Option<Hash>) {
        let marked = self
            .marks
            .get(self.next)
            .is_some_and(|&k| u128::from(k) < start + width);
        let old = u128::from(self.old).saturating_sub(start).min(width);
        let new = u128::from(self.new).saturating_sub(start).min(width);
        if !marked {
            assert_eq!(old, new, "unopened population change");
            if old == 0 {
                return (None, None);
            }
            assert!(self.remaining > 0);
            self.remaining -= 1;
            let v = r.hash();
            assert_ne!(v, self.empty);
            return (Some(v), Some(v));
        }
        if width == 1 {
            let k = self.marks[self.next];
            self.next += 1;
            assert_eq!(u128::from(k), start);
            let a = self.before.get(&k).map(|v| v.digest());
            let b = self.after.get(&k).map(|v| v.digest());
            assert!((old != 0) == a.is_some() && (new != 0) == b.is_some());
            return (a, b);
        }
        let (a, b) = self.visit(r, start, width / 2);
        let (c, d) = self.visit(r, start + width / 2, width / 2);
        (combine(a, c), combine(b, d))
    }
}

fn change_bank(
    r: &mut Input,
    j: u32,
    bank: Bank,
    ch: &mut Change,
    seen: &BTreeSet<Hash>,
    empty: Hash,
) -> Bank {
    assert!(ch.old.keys().all(|&k| k < bank.n));
    let stop = bank.n.checked_sub(ch.depart.len() as u64).unwrap();
    let mut after: BTreeMap<_, _> = ch.stay.range(..stop).map(|(&i, &row)| (i, row)).collect();
    let mut holes = ch.depart.range(..stop);
    let donors = r.u32();
    let mut used = 0u32;
    for slot in stop..bank.n {
        if ch.depart.contains(&slot) {
            continue;
        }
        let hole = *holes.next().unwrap();
        let donor = if let Some(&row) = ch.old.get(&slot) {
            row
        } else {
            assert!(used < donors);
            used += 1;
            let row = Row {
                key: r.hash(),
                g: r.u64(),
                n: r.u64(),
                post: r.hash(),
            };
            assert!(row.g > 0 && row.g <= row.n && row.g.ilog2() == j && !seen.contains(&row.key));
            ch.old.insert(slot, row);
            row
        };
        after.insert(hole, *ch.stay.get(&slot).unwrap_or(&donor));
    }
    assert!(holes.next().is_none() && used == donors);
    let new = stop.checked_add(ch.add.len() as u64).unwrap();
    for (i, row) in ch.add.iter().enumerate() {
        after.insert(stop + i as u64, *row);
    }
    let mut marks: Vec<_> = ch.old.keys().chain(after.keys()).copied().collect();
    marks.sort_unstable();
    marks.dedup();
    assert!(!marks.is_empty());
    let width = u128::from(new.max(bank.n)).next_power_of_two();
    let remaining = r.u32();
    let mut cut = Array {
        before: &ch.old,
        after: &after,
        old: bank.n,
        new,
        marks,
        next: 0,
        remaining,
        empty,
    };
    let (a, b) = cut.visit(r, 0, width);
    assert!(cut.remaining == 0 && cut.next == cut.marks.len());
    assert_eq!(
        a.unwrap_or(empty),
        bank.root,
        "unlicensed old slot, donor, or posting"
    );
    Bank {
        n: new,
        root: b.unwrap_or(empty),
    }
}

pub struct Update {
    prior: Pin,
    pub out: Pin,
    changes: BTreeMap<u32, Change>,
    seen: BTreeSet<Hash>,
    pub fresh: Vec<u32>,
}

impl Update {
    pub fn new(pin: Pin) -> Self {
        Self {
            prior: pin,
            out: pin,
            changes: BTreeMap::new(),
            seen: BTreeSet::new(),
            fresh: Vec::new(),
        }
    }

    pub fn group(&mut self, r: &mut Input, name: u32, key: Hash, last: u64, atoms: &[Hash]) {
        assert!(!atoms.is_empty() && self.seen.insert(key));
        let action = r.byte();
        let (slot, g, n) = match action {
            0 => {
                self.fresh.push(name);
                (0, 0, 0)
            }
            1 => {
                let (s, g, n) = (r.u64(), r.u64(), r.u64());
                assert!(0 < g && g <= self.prior.touches && g <= n && n <= self.prior.postings);
                (s, g, n)
            }
            _ => panic!("invalid old slot action"),
        };
        let (old, post) = posting(r, n, atoms);
        let gnew = g.checked_add(1).unwrap();
        let next = Row {
            key,
            g: gnew,
            n: n.checked_add(atoms.len() as u64).unwrap(),
            post,
        };
        let target = gnew.ilog2();
        if let Some(post) = old {
            let j = g.ilog2();
            let ch = self.changes.entry(j).or_default();
            assert!(ch.old.insert(slot, Row { key, g, n, post }).is_none());
            if target == j {
                ch.stay.insert(slot, next);
            } else {
                ch.depart.insert(slot);
                self.changes.entry(target).or_default().add.push(next);
            }
        } else {
            assert_eq!(action, 0);
            self.changes.entry(target).or_default().add.push(next);
            self.out.names = self.out.names.checked_add(1).unwrap();
        }
        self.out.through = self.out.through.max(last.checked_add(1).unwrap());
        self.out.touches = self.out.touches.checked_add(1).unwrap();
        self.out.postings = self.out.postings.checked_add(atoms.len() as u64).unwrap();
    }

    pub fn finish(mut self, r: &mut Input, births: Hash) -> Pin {
        self.out.births = births;
        if self.changes.is_empty() {
            return self.out;
        }
        let low = *self.changes.first_key_value().unwrap().0;
        let before = 64 - self.prior.touches.leading_zeros();
        let after = 64 - self.out.touches.leading_zeros();
        let empty = hash(b"IncEmpty");
        let mut spine = r.hash();
        if low == 0 {
            assert_eq!(spine, hash(b"IncStack"));
        }
        let mut old_spine = spine;
        let mut banks = Vec::new();
        for j in low..before {
            let n = r.u64();
            assert!(n <= self.prior.names);
            let b = Bank {
                n,
                root: if n == 0 { empty } else { r.hash() },
            };
            old_spine = tier(j, b, old_spine);
            banks.push(b);
        }
        assert_eq!(old_spine, self.prior.banks, "unbound prior bank stack");
        for j in low..after {
            let old = banks
                .get((j - low) as usize)
                .copied()
                .unwrap_or(Bank { n: 0, root: empty });
            let b = if let Some(ch) = self.changes.get_mut(&j) {
                change_bank(r, j, old, ch, &self.seen, empty)
            } else {
                old
            };
            spine = tier(j, b, spine);
        }
        self.out.banks = spine;
        self.out
    }
}
