use crate::wire::{h, hash, Hash};

#[derive(Default)]
struct Row {
    touches: u64,
    count: u64,
    slot: usize,
    peaks: Vec<(u32, Hash, Hash)>,
    digest: Hash,
}

impl Row {
    fn append(&mut self, key: Hash, atoms: &[Hash]) {
        assert!(!atoms.is_empty());
        self.touches = self.touches.checked_add(1).unwrap();
        self.count = self.count.checked_add(atoms.len() as u64).unwrap();
        for &atom in atoms {
            let mut item = atom;
            let mut level = 0;
            while self.peaks.last().is_some_and(|p| p.0 == level) {
                item = h(b"IncPost1", &[&self.peaks.pop().unwrap().1, &item]);
                level += 1;
            }
            let prefix = self
                .peaks
                .last()
                .map_or(item, |p| h(b"IncPost1", &[&p.2, &item]));
            self.peaks.push((level, item, prefix));
        }
        self.digest = h(
            b"IncSlot1",
            &[
                &key,
                &self.touches.to_be_bytes(),
                &self.count.to_be_bytes(),
                &self.peaks.last().unwrap().2,
            ],
        );
    }
}

#[derive(Default)]
struct Bank {
    slots: Vec<usize>,
    levels: Vec<Vec<Hash>>,
}

impl Bank {
    fn update(&mut self, mut marks: Vec<usize>, old: usize, rows: &[Row]) {
        let n = self.slots.len();
        if self.levels.is_empty() {
            self.levels.push(Vec::new());
        }
        let leaves = &mut self.levels[0];
        assert_eq!(leaves.len(), old);
        leaves.resize(n, [0; 32]);
        marks.extend(n..old);
        marks.sort_unstable();
        marks.dedup();
        for &i in &marks {
            if i < n {
                leaves[i] = rows[self.slots[i]].digest;
            }
        }
        let mut span = n.max(old);
        let mut level = 0;
        while span > 1 {
            if self.levels.len() == level + 1 {
                self.levels.push(Vec::new());
            }
            for i in &mut marks {
                *i >>= 1;
            }
            marks.dedup();
            let (lower, upper) = self.levels.split_at_mut(level + 1);
            let prior = &lower[level];
            let next = &mut upper[0];
            next.resize(prior.len().div_ceil(2), [0; 32]);
            for &i in &marks {
                if i < next.len() {
                    next[i] = if 2 * i + 1 < prior.len() {
                        h(b"IncBank1", &[&prior[2 * i], &prior[2 * i + 1]])
                    } else {
                        prior[2 * i]
                    };
                }
            }
            span = span.div_ceil(2);
            level += 1;
        }
        let needed = if n <= 1 {
            1
        } else {
            (n - 1).ilog2() as usize + 2
        };
        self.levels.truncate(needed);
    }

    fn root(&self, empty: Hash) -> Hash {
        self.levels
            .last()
            .and_then(|l| l.first())
            .copied()
            .unwrap_or(empty)
    }
}

#[derive(Default)]
struct Changes {
    leave: Vec<usize>,
    join: Vec<usize>,
    stay: Vec<usize>,
}

pub struct Banks {
    ids: Vec<Hash>,
    rows: Vec<Row>,
    banks: Vec<Bank>,
    pending: Vec<Changes>,
    pub through: u64,
    pub occurrences: u64,
    pub incidence: u64,
    pub keys: u64,
    empty: Hash,
}

impl Banks {
    pub fn new(ids: Vec<Hash>) -> Self {
        let rows = (0..ids.len()).map(|_| Row::default()).collect();
        Self {
            ids,
            rows,
            banks: Vec::new(),
            pending: Vec::new(),
            through: 0,
            occurrences: 0,
            incidence: 0,
            keys: 0,
            empty: hash(b"IncEmpty"),
        }
    }

    pub fn group(&mut self, k: usize, last: u64, atoms: &[Hash]) -> bool {
        let row = &mut self.rows[k];
        let g = row.touches;
        row.append(self.ids[k], atoms);
        let next = row.touches.ilog2() as usize;
        self.pending
            .resize_with(self.pending.len().max(next + 1), Changes::default);
        if g == 0 {
            self.keys = self.keys.checked_add(1).unwrap();
            self.pending[next].join.push(k);
        } else {
            let prior = g.ilog2() as usize;
            assert_eq!(self.banks[prior].slots[row.slot], k);
            if prior == next {
                self.pending[prior].stay.push(row.slot);
            } else {
                self.pending[prior].leave.push(row.slot);
                self.pending[next].join.push(k);
            }
        }
        self.through = self.through.max(last.checked_add(1).unwrap());
        self.occurrences = self.occurrences.checked_add(atoms.len() as u64).unwrap();
        self.incidence = self.incidence.checked_add(1).unwrap();
        g == 0
    }

    pub fn finish(&mut self) -> Hash {
        let tiers = if self.incidence == 0 {
            0
        } else {
            self.incidence.ilog2() as usize + 1
        };
        self.banks.resize_with(tiers, Bank::default);
        for (j, mut changes) in self.pending.drain(..).enumerate() {
            if changes.leave.is_empty() && changes.join.is_empty() && changes.stay.is_empty() {
                continue;
            }
            let bank = &mut self.banks[j];
            let old = bank.slots.len();
            let stop = old - changes.leave.len();
            changes.leave.sort_unstable();
            let split = changes.leave.partition_point(|&idx| idx < stop);
            let (holes, removed_tail) = changes.leave.split_at(split);
            let mut removed = removed_tail.iter().copied().peekable();
            let mut holes = holes.iter().copied();
            let mut marked = changes.stay;
            marked.retain(|&idx| idx < stop);
            for slot in stop..old {
                if removed.peek() == Some(&slot) {
                    removed.next();
                    continue;
                }
                let i = holes.next().unwrap();
                let donor = bank.slots[slot];
                bank.slots[i] = donor;
                self.rows[donor].slot = i;
                marked.push(i);
            }
            assert!(removed.next().is_none() && holes.next().is_none());
            bank.slots.truncate(stop);
            for k in changes.join {
                let idx = bank.slots.len();
                bank.slots.push(k);
                self.rows[k].slot = idx;
                marked.push(idx);
            }
            bank.update(marked, old, &self.rows);
        }
        let mut spine = hash(b"IncStack");
        for (j, bank) in self.banks.iter().enumerate() {
            spine = h(
                b"IncTier1",
                &[
                    &[j as u8],
                    &(bank.slots.len() as u64).to_be_bytes(),
                    &bank.root(self.empty),
                    &spine,
                ],
            );
        }
        spine
    }
}
