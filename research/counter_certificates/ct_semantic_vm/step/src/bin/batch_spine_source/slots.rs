use crate::origin::Mapped;
use crate::wire::{h, hash, Hash};
use std::collections::{BTreeMap, BTreeSet};

struct Slot {
    name: Option<usize>,
    next: Option<usize>,
    count: u64,
    peaks: Vec<(u32, Hash)>,
}

fn field(data: &mut Vec<u8>, name: Option<&[u8]>) {
    match name {
        None => data.extend_from_slice(&u32::MAX.to_be_bytes()),
        Some(name) => {
            data.extend_from_slice(&(name.len() as u32).to_be_bytes());
            data.extend_from_slice(name);
        }
    }
}

impl Slot {
    fn add(&mut self, mut node: Hash) {
        let mut level = 0;
        while self.peaks.last().is_some_and(|p| p.0 == level) {
            node = h(&[1], &[&self.peaks.pop().unwrap().1, &node]);
            level += 1;
        }
        self.count = self.count.checked_add(1).unwrap();
        self.peaks.push((level, node));
    }

    fn body(&self, names: &[&[u8]]) -> Hash {
        let mut data = b"RdPay001".to_vec();
        field(&mut data, self.name.map(|i| names[i]));
        field(&mut data, self.next.map(|i| names[i]));
        data.extend_from_slice(&self.count.to_be_bytes());
        let root = self.peaks.iter().rev().map(|p| p.1)
            .reduce(|r, l| h(&[1], &[&l, &r])).unwrap_or_else(|| hash(&[]));
        data.extend_from_slice(&root);
        hash(&data)
    }
}

pub struct Registry {
    slots: Vec<Slot>,
    ids: BTreeMap<usize, usize>,
}

impl Registry {
    pub fn new() -> (Self, Hash) {
        let sentinel = Slot { name: None, next: None, count: 0, peaks: Vec::new() };
        let digest = sentinel.body(&[]);
        (Self { slots: vec![sentinel], ids: BTreeMap::new() }, digest)
    }

    pub fn changes(&mut self, rows: &[Mapped], names: &[&[u8]]) -> Vec<(u64, Hash)> {
        let mut active = BTreeSet::new();
        for row in rows {
            active.extend(row.keys.iter().copied());
        }
        let mut changed = BTreeSet::new();
        for k in active {
            if !self.ids.contains_key(&k) {
                let pred = self.ids.range(..k).next_back().map_or(0, |(_, &slot)| slot);
                let next = self.slots[pred].next;
                self.ids.insert(k, self.slots.len());
                self.slots[pred].next = Some(k);
                self.slots.push(Slot { name: Some(k), next, count: 0, peaks: Vec::new() });
                changed.insert(pred);
            }
            changed.insert(self.ids[&k]);
        }
        for row in rows {
            let point = h(&[0], &[&row.position.to_be_bytes()]);
            for k in &row.keys {
                self.slots[self.ids[k]].add(point);
            }
        }
        changed.into_iter().map(|s| (s as u64, self.slots[s].body(names))).collect()
    }
}
