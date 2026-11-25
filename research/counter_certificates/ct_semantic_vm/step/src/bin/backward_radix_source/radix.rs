use crate::origin::Mapped;
use crate::wire::{h, hash, Hash};
use std::collections::{BTreeMap, BTreeSet};

fn carry(peaks: &mut Vec<(u32, Hash)>, mut value: Hash, tag: &[u8]) {
    let mut level = 0;
    while peaks.last().is_some_and(|p| p.0 == level) {
        value = h(tag, &[&peaks.pop().unwrap().1, &value]);
        level += 1;
    }
    peaks.push((level, value));
}

fn fold(peaks: &[(u32, Hash)], tag: &[u8]) -> Hash {
    peaks.iter().rev().map(|p| p.1).reduce(|r, l| h(tag, &[&l, &r])).unwrap()
}

struct Slot {
    name: Option<usize>,
    next: Option<usize>,
    count: u64,
    posts: Vec<(u32, Hash)>,
}

fn name_field(dst: &mut Vec<u8>, name: Option<&[u8]>) {
    if let Some(value) = name {
        dst.extend_from_slice(&u32::try_from(value.len()).unwrap().to_be_bytes());
        dst.extend_from_slice(value);
    } else {
        dst.extend_from_slice(&u32::MAX.to_be_bytes());
    }
}

impl Slot {
    fn body(&self, names: &[&[u8]]) -> Hash {
        let mut data = b"RdPay001".to_vec();
        name_field(&mut data, self.name.map(|k| names[k]));
        name_field(&mut data, self.next.map(|k| names[k]));
        data.extend_from_slice(&self.count.to_be_bytes());
        let root = if self.count == 0 { hash(&[]) } else { fold(&self.posts, &[1]) };
        data.extend_from_slice(&root);
        hash(&data)
    }
}

struct Table {
    base: usize,
    nodes: Vec<Hash>,
}

impl Table {
    fn new(bits: u32, defaults: &[Hash]) -> Self {
        let base = 1usize.checked_shl(bits).unwrap();
        let mut nodes = vec![defaults[0]; base.checked_mul(2).unwrap()];
        for height in 1..=bits {
            let start = base >> height;
            nodes[start..2 * start].fill(defaults[height as usize]);
        }
        Self { base, nodes }
    }

    fn masked(&self, digit: usize, zero: Hash) -> Hash {
        let mut node = self.base + digit;
        let mut root = zero;
        while node > 1 {
            let side = &self.nodes[node ^ 1];
            root = if node & 1 == 0 { h(b"RdTab001", &[&root, side]) }
                   else { h(b"RdTab001", &[side, &root]) };
            node /= 2;
        }
        root
    }

    fn replace(&mut self, digit: usize, value: Hash) {
        let mut node = self.base + digit;
        self.nodes[node] = value;
        while node > 1 {
            node /= 2;
            self.nodes[node] = h(b"RdTab001", &[&self.nodes[node*2], &self.nodes[node*2+1]]);
        }
    }
}

struct Level {
    low: u32,
    bits: u32,
    tables: BTreeMap<u64, Table>,
}

impl Level {
    fn address(&self, slot: u64) -> (u64, usize) {
        let prefix = slot.checked_shr(self.low + self.bits).unwrap_or(0);
        let digit = (slot >> self.low) & ((1u64 << self.bits) - 1);
        (prefix, digit as usize)
    }
}

pub struct State {
    slots: Vec<Slot>,
    ids: BTreeMap<usize, usize>,
    levels: Vec<Level>,
    defaults: Vec<Hash>,
    pub seq: u64,
    pub slot_count: u64,
    pub last: Hash,
}

impl State {
    pub fn genesis() -> Self {
        let zero = hash(b"RdNil001");
        let mut result = Self {
            slots: vec![Slot { name: None, next: None, count: 0, posts: Vec::new() }],
            ids: BTreeMap::new(), levels: Vec::new(), defaults: vec![zero],
            seq: 0, slot_count: 0, last: zero,
        };
        result.write(0, &[]);
        result
    }

    fn extend(&mut self) {
        let required = (64 - (self.slot_count-1).leading_zeros()).max(1);
        let mut low = self.levels.last().map_or(0, |level| level.low + level.bits);
        while low < required {
            let bits = 32 - (low+1).leading_zeros();
            while self.defaults.len() <= bits as usize {
                let previous = self.defaults.last().unwrap();
                self.defaults.push(h(b"RdTab001", &[previous, previous]));
            }
            let mut tables = BTreeMap::new();
            let mut initial = Table::new(bits, &self.defaults);
            if self.seq > 0 {
                initial.replace(0, self.last);
            }
            tables.insert(0, initial);
            self.levels.push(Level { low, bits, tables });
            low += bits;
        }
    }

    fn write(&mut self, slot: usize, names: &[&[u8]]) {
        let index = slot as u64;
        self.slot_count = self.slot_count.max(index.checked_add(1).unwrap());
        self.extend();
        let mut columns = Vec::new();
        for level in &mut self.levels {
            let (prefix, digit) = level.address(index);
            let table = level.tables.entry(prefix).or_insert_with(|| Table::new(level.bits, &self.defaults));
            carry(&mut columns, table.masked(digit, self.defaults[0]), b"RdCol001");
        }
        let digest = self.slots[slot].body(names);
        self.seq = self.seq.checked_add(1).unwrap();
        self.last = h(b"RdRow001", &[&self.seq.to_be_bytes(), &index.to_be_bytes(),
            &self.slot_count.to_be_bytes(), &digest, &fold(&columns, b"RdCol001")]);
        for level in &mut self.levels {
            let (prefix,digit) = level.address(index);
            level.tables.get_mut(&prefix).unwrap().replace(digit, self.last);
        }
    }

    pub fn update(&mut self, rows: &[Mapped], names: &[&[u8]]) {
        let mut touched = BTreeSet::new();
        for row in rows {
            for &k in &row.keys {
                touched.insert(k);
            }
        }
        let mut dirty = BTreeSet::new();
        for k in touched {
            if self.ids.contains_key(&k) { continue; }
            let pred = self.ids.range(..k).next_back().map_or(0, |(_, &slot)| slot);
            let slot = self.slots.len();
            self.ids.insert(k, slot);
            let next = self.slots[pred].next;
            self.slots[pred].next = Some(k);
            self.slots.push(Slot { name: Some(k), next, count: 0, posts: Vec::new() });
            dirty.insert(pred);
            dirty.insert(slot);
        }
        for row in rows {
            let position = h(&[0], &[&row.position.to_be_bytes()]);
            for &k in &row.keys {
                let slot = self.ids[&k];
                let body = &mut self.slots[slot];
                body.count = body.count.checked_add(1).unwrap();
                carry(&mut body.posts, position, &[1]);
                dirty.insert(slot);
            }
        }
        for slot in dirty {
            self.write(slot, names);
        }
    }
}

pub struct History(Vec<(u32, Hash)>);

impl History {
    pub fn new() -> Self { Self(Vec::new()) }

    pub fn push(&mut self, epoch: u32, end: u64, raw: Hash, chain: Hash, state: &State) {
        let leaf = h(b"RdCut001", &[&epoch.to_be_bytes(), &end.to_be_bytes(), &state.seq.to_be_bytes(),
            &state.slot_count.to_be_bytes(), &raw, &chain, &state.last]);
        carry(&mut self.0, leaf, b"RdHis001");
    }

    pub fn root(&self) -> Hash { fold(&self.0, b"RdHis001") }
}
