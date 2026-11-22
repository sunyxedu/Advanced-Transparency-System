use crate::original::History;
use crate::wire::{h, Hash};

#[derive(Clone, Copy)]
struct Frontier {
    height: u8,
    value: History,
    previous: Hash,
    saved: Option<usize>,
}

#[derive(Clone, Copy)]
struct Bag {
    rank: u8,
    value: History,
    aggregate: History,
    previous: Option<usize>,
    digest: Hash,
}

pub struct Key {
    groups: u64,
    virtual_end: u128,
    frontier: Vec<Frontier>,
    front_hash: Hash,
    bag: Option<usize>,
    cells: Vec<Bag>,
    empty_bag: Hash,
}

impl Key {
    pub fn new(front: Hash, empty_bag: Hash) -> Self {
        Self { groups: 0, virtual_end: 0, frontier: Vec::new(), front_hash: front, bag: None,
               cells: Vec::new(), empty_bag }
    }

    fn bag_hash(&self, at: Option<usize>) -> Hash {
        at.map_or(self.empty_bag, |i| self.cells[i].digest)
    }

    fn pop_below(&mut self, height: u8, mut suffix: Option<History>) -> Option<History> {
        while self.frontier.last().is_some_and(|p| p.height < height) {
            let peak = self.frontier.pop().unwrap();
            self.front_hash = peak.previous;
            self.bag = peak.saved;
            suffix = Some(suffix.map_or(peak.value, |v| History::join(peak.value, v)));
        }
        suffix
    }

    fn push(&mut self, height: u8, peak: History) {
        let old = self.bag;
        let mut previous = old;
        let mut rank = 0u8;
        let mut value = peak;
        if let Some(i) = old {
            let newer = self.cells[i];
            if let Some(j) = newer.previous {
                let older = self.cells[j];
                assert!(older.rank >= newer.rank);
                if older.rank == newer.rank {
                    rank = newer.rank.checked_add(1).unwrap();
                    value = History::join(older.value, History::join(newer.value, peak));
                    previous = older.previous;
                }
            }
        }
        let aggregate = previous.map_or(value, |i| History::join(self.cells[i].aggregate, value));
        let mut body = Vec::with_capacity(145);
        body.push(rank);
        value.full(&mut body);
        aggregate.full(&mut body);
        body.extend(self.bag_hash(previous));
        self.bag = Some(self.cells.len());
        self.cells.push(Bag { rank, value, aggregate, previous, digest: h(b"OSskew01", &[&body]) });
        let mut body = Vec::with_capacity(121);
        body.push(height);
        peak.full(&mut body);
        body.extend(self.front_hash);
        body.extend(self.bag_hash(old));
        self.frontier.push(Frontier { height, value: peak, previous: self.front_hash, saved: old });
        self.front_hash = h(b"OSfront1", &[&body]);
    }

    fn block(&mut self, start: u128, width: u128, value: Option<History>) -> u128 {
        let end = start.checked_add(width).unwrap();
        let height = u8::try_from(end.trailing_zeros()).unwrap();
        if let Some(value) = self.pop_below(height, value) {
            self.push(height, value);
        }
        end
    }

    pub fn update(&mut self, scope: &Hash, key: &Hash, group: History) -> Hash {
        let prior = self.bag.map(|i| self.cells[i].aggregate);
        assert!(prior.is_none_or(|r| r.last < group.first));
        let height = u64::BITS - (group.count-1).leading_zeros();
        let width = 1u128 << height;
        let mut start = self.virtual_end;
        if start % width != 0 {
            let partial = self.pop_below(height as u8, None);
            start = self.block(start-start%width, width, partial);
        }
        self.virtual_end = self.block(start, width, Some(group));
        self.groups = self.groups.checked_add(1).unwrap();
        let aggregate = self.cells[self.bag.unwrap()].aggregate;
        assert_eq!(aggregate.count, prior.map_or(0, |r| r.count).checked_add(group.count).unwrap());
        assert_eq!(aggregate.first, prior.map_or(group.first, |r| r.first));
        assert_eq!(aggregate.last, group.last);
        assert!(self.groups <= aggregate.count && u128::from(aggregate.count) <= self.virtual_end
                && self.virtual_end < 4 * u128::from(aggregate.count));
        let side = h(b"OSside01", &[&self.groups.to_be_bytes(), &self.virtual_end.to_be_bytes(),
                                  &self.front_hash, &self.bag_hash(self.bag)]);
        let mut bytes = Vec::with_capacity(56);
        aggregate.full(&mut bytes);
        let head = h(b"OSkey001", &[scope, key, &bytes, &side]);
        h(b"BMLEAF01", &[key, &aggregate.last.checked_add(1).unwrap().to_be_bytes(),
                         &aggregate.count.to_be_bytes(), &head])
    }
}
