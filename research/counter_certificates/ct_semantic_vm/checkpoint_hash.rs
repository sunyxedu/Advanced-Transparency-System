use crate::index::{hash, Hash};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct History {
    pub first: u64,
    pub last: u64,
    pub count: u64,
    pub root: Hash,
}

impl History {
    pub fn check(self) {
        assert!(self.first <= self.last && self.last < 1 << 63);
        assert!((1..=self.last-self.first+1).contains(&self.count));
        assert_eq!(self.count == 1, self.first == self.last);
    }

    pub fn full(self, dst: &mut Vec<u8>) {
        self.check();
        dst.extend_from_slice(&self.first.to_be_bytes());
        dst.extend_from_slice(&self.last.to_be_bytes());
        dst.extend_from_slice(&self.count.to_be_bytes());
        dst.extend_from_slice(&self.root);
    }

    pub fn compact(self, dst: &mut Vec<u8>) {
        self.check();
        if self.count == 1 {
            dst.push(0);
            dst.extend_from_slice(&self.first.to_be_bytes());
            dst.extend_from_slice(&self.root);
        } else {
            dst.push(1);
            self.full(dst);
        }
    }

    pub fn atom(position: u64, leaf: Hash) -> Self {
        let mut data = [0; 48];
        data[..8].copy_from_slice(b"NPATOM01");
        data[8..16].copy_from_slice(&position.to_be_bytes());
        data[16..].copy_from_slice(&leaf);
        Self { first: position, last: position, count: 1, root: hash(&data) }
    }

    pub fn join(left: Self, right: Self) -> Self {
        assert!(left.last < right.first);
        let mut data = Vec::with_capacity(120);
        data.extend_from_slice(b"NPJOIN01");
        left.full(&mut data);
        right.full(&mut data);
        Self {
            first: left.first, last: right.last,
            count: left.count.checked_add(right.count).unwrap(), root: hash(&data),
        }
    }
}

#[derive(Default)]
pub struct Group {
    size: usize,
    peaks: Vec<History>,
}

impl Group {
    pub fn push(&mut self, mut child: History) {
        for _ in 0..self.size.trailing_ones() {
            child = History::join(self.peaks.pop().unwrap(), child);
        }
        self.size += 1;
        self.peaks.push(child);
    }

    pub fn root(&self) -> History {
        self.peaks.iter().rev().copied().reduce(|right, left| History::join(left, right)).unwrap()
    }
}

pub fn widths(mut start: u64, mut count: u64) -> Vec<u64> {
    assert!(count > 0 && start.checked_add(count).is_some_and(|n| n < 1 << 63));
    let mut sizes = Vec::new();
    while count != 0 {
        let align = start.trailing_zeros().min(count.ilog2());
        let width = 1u64 << align;
        sizes.push(width);
        count -= width;
        start += width;
    }
    sizes
}

pub fn statement(policy: Hash, base: u64, count: u64, roots: &[Hash], groups: &[(Hash, History)]) -> Vec<u8> {
    assert_eq!(roots.len(), widths(base, count).len());
    let mut forest = b"CPRAWS01".to_vec();
    forest.extend_from_slice(&u32::try_from(roots.len()).unwrap().to_be_bytes());
    for r in roots {
        forest.extend_from_slice(r);
    }
    let distinct = u32::try_from(groups.len()).unwrap().to_be_bytes();
    let mut keys = b"CPGRPS01".to_vec();
    keys.extend_from_slice(&distinct);
    let end = base + count;
    for (key, r) in groups {
        assert!(base <= r.first && r.last < end);
        keys.extend_from_slice(key);
        r.compact(&mut keys);
    }
    let mut out = b"CPSRC001".to_vec();
    out.extend_from_slice(&policy);
    out.extend_from_slice(&base.to_be_bytes());
    out.extend_from_slice(&count.to_be_bytes());
    out.extend_from_slice(&distinct);
    out.extend_from_slice(&hash(&forest));
    out.extend_from_slice(&hash(&keys));
    out
}
