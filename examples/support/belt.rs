//! Benchmark-only implementation of the published Merkle Mountain Belt topology.
//!
//! Source: Cevallos, Hambrock, Stewart, https://arxiv.org/abs/2511.13582,
//! Sections 3 and 5. This is prior art, not an ATS construction. We use RFC-style
//! leaf/branch hashing and omit unary bagging nodes. Roots are not RFC log roots.
//! This manager archives mountain hashes. The separate `belt_proofs.rs` benchmark
//! module adds historical proof serving without changing this append algorithm.

use ats::{Error, Result, hash, hash::Hash};

#[derive(Clone, Copy)]
struct Peak {
    hash: Hash,
    height: u32,
    prev: Option<usize>,
    range: usize,
    range_hash: Hash,
}

#[derive(Clone, Copy)]
struct Range {
    prev: Option<usize>,
    last_peak: usize,
    belt_hash: Hash,
}

struct Arena<T> {
    slots: Vec<Option<T>>,
    free: Vec<usize>,
}

impl<T> Default for Arena<T> {
    fn default() -> Self {
        Self {
            slots: Vec::new(),
            free: Vec::new(),
        }
    }
}

impl<T> Arena<T> {
    fn insert(&mut self, value: T) -> usize {
        if let Some(index) = self.free.pop() {
            self.slots[index] = Some(value);
            index
        } else {
            self.slots.push(Some(value));
            self.slots.len() - 1
        }
    }

    fn get(&self, index: usize) -> &T {
        self.slots[index].as_ref().expect("live arena entry")
    }

    fn get_mut(&mut self, index: usize) -> &mut T {
        self.slots[index].as_mut().expect("live arena entry")
    }

    fn remove(&mut self, index: usize) -> T {
        let value = self.slots[index].take().expect("live arena entry");
        self.free.push(index);
        value
    }

    fn live(&self) -> usize {
        self.slots.len() - self.free.len()
    }

    fn allocated_bytes(&self) -> usize {
        self.slots.capacity() * size_of::<Option<T>>() + self.free.capacity() * size_of::<usize>()
    }
}

#[derive(Default)]
pub struct Belt {
    size: u64,
    peaks: Arena<Peak>,
    ranges: Arena<Range>,
    head: Option<usize>,
    last_range: Option<usize>,
    pairs: Vec<usize>,
    archive: Vec<Hash>,
    internal_hashes: u64,
    max_append_hashes: u64,
}

impl Belt {
    // Used by the full-query benchmark; append-only examples share this module.
    #[allow(dead_code)]
    pub(super) fn mountain_hash(&self, start: u64, height: u32) -> Result<Hash> {
        if height >= 61 {
            return Err(Error("belt mountain height limit"));
        }
        let width = 1u64 << height;
        if start % width != 0 {
            return Err(Error("unaligned belt mountain"));
        }
        // Lemma 24's padded position is 2*start + 3*width. Removing
        // position zero and every power-of-two slot gives this packed index.
        let position = start
            .checked_mul(2)
            .and_then(|a| width.checked_mul(3).and_then(|b| a.checked_add(b)))
            .filter(|p| *p <= 2 * self.size + 2)
            .ok_or(Error("unavailable belt mountain"))?;
        let index = position - position.ilog2() as u64 - 2;
        self.archive
            .get(index as usize)
            .copied()
            .ok_or(Error("unavailable belt archive entry"))
    }

    #[allow(dead_code)]
    pub(super) fn current_bag_hashes(&self) -> Vec<(u64, u64, Hash)> {
        let mut peaks = Vec::with_capacity(self.peak_count());
        let mut next = self.head;
        while let Some(id) = next {
            let peak = *self.peaks.get(id);
            peaks.push(peak);
            next = peak.prev;
        }
        peaks.reverse();
        let mut out = Vec::with_capacity(2 * peaks.len());
        let mut end = 0;
        let mut range_start = 0;
        for (i, peak) in peaks.iter().enumerate() {
            if i == 0 || peaks[i - 1].range != peak.range {
                range_start = end;
            }
            end += 1u64 << peak.height;
            out.push((range_start, end, peak.range_hash));
            if i + 1 == peaks.len() || peaks[i + 1].range != peak.range {
                out.push((0, end, self.ranges.get(peak.range).belt_hash));
            }
        }
        out
    }

    pub fn len(&self) -> u64 {
        self.size
    }

    pub fn root(&self) -> Hash {
        self.last_range
            .map(|r| self.ranges.get(r).belt_hash)
            .unwrap_or_else(hash::empty_log)
    }

    pub fn archived_hashes(&self) -> usize {
        self.archive.len()
    }

    pub fn archive_allocated_bytes(&self) -> usize {
        self.archive.capacity() * size_of::<Hash>()
    }

    pub fn manager_allocated_bytes(&self) -> usize {
        self.peaks.allocated_bytes()
            + self.ranges.allocated_bytes()
            + self.pairs.capacity() * size_of::<usize>()
    }

    pub fn peak_count(&self) -> usize {
        self.peaks.live()
    }

    pub fn range_count(&self) -> usize {
        self.ranges.live()
    }

    pub fn internal_hashes(&self) -> u64 {
        self.internal_hashes
    }

    pub fn max_append_hashes(&self) -> u64 {
        self.max_append_hashes
    }

    fn branch(&mut self, left: &Hash, right: &Hash) -> Hash {
        self.internal_hashes += 1;
        hash::branch(left, right)
    }

    fn split_after(&self, left: usize, right_height: u32) -> bool {
        let peak = self.peaks.get(left);
        peak.height - right_height == 2
            || peak
                .prev
                .is_some_and(|p| self.peaks.get(p).height == peak.height)
    }

    fn refresh_range(&mut self, peak: usize) {
        let node = *self.peaks.get(peak);
        let range_hash = match node.prev {
            Some(prev) if self.peaks.get(prev).range == node.range => {
                let left = self.peaks.get(prev).range_hash;
                self.branch(&left, &node.hash)
            }
            _ => node.hash,
        };
        self.peaks.get_mut(peak).range_hash = range_hash;
        self.ranges.get_mut(node.range).last_peak = peak;
    }

    fn refresh_belt(&mut self, range: usize) {
        let node = *self.ranges.get(range);
        let right = self.peaks.get(node.last_peak).range_hash;
        let belt_hash = match node.prev {
            Some(prev) => {
                let left = self.ranges.get(prev).belt_hash;
                self.branch(&left, &right)
            }
            None => right,
        };
        self.ranges.get_mut(range).belt_hash = belt_hash;
    }

    /// Constant many logical operations and <=5 internal hashes per append.
    /// Vec allocation and the hash archive's growth have amortized costs.
    pub fn append(&mut self, record: &[u8]) -> Result<()> {
        let size = self
            .size
            .checked_add(1)
            // Bound the archive index and the <=5-per-append hash counter too.
            .filter(|n| *n < u64::MAX / 8)
            .ok_or(Error("belt benchmark size limit"))?;
        let before = self.internal_hashes;
        let leaf_hash = hash::leaf(record);
        let leaf = self.peaks.insert(Peak {
            hash: leaf_hash,
            height: 0,
            prev: self.head,
            range: usize::MAX,
            range_hash: leaf_hash,
        });
        let range = match self.head {
            Some(prev) if !self.split_after(prev, 0) => self.peaks.get(prev).range,
            _ => self.ranges.insert(Range {
                prev: self.last_range,
                last_peak: leaf,
                belt_hash: leaf_hash,
            }),
        };
        self.peaks.get_mut(leaf).range = range;
        self.last_range = Some(range);
        if self.head.is_some_and(|p| self.peaks.get(p).height == 0) {
            self.pairs.push(leaf);
        }
        self.head = Some(leaf);
        self.archive.push(leaf_hash);

        let merged = self.pairs.pop();
        if let Some(right) = merged {
            let old = *self.peaks.get(right);
            let left_id = old.prev.expect("merge has left child");
            let left = self.peaks.remove(left_id);
            debug_assert_eq!(left.height, old.height);
            debug_assert_eq!(left.range, old.range);
            let merged_hash = self.branch(&left.hash, &old.hash);
            {
                let parent = self.peaks.get_mut(right);
                parent.hash = merged_hash;
                parent.height += 1;
                parent.prev = left.prev;
            }
            self.archive.push(merged_hash);

            if let Some(prev) = left.prev {
                let height = self.peaks.get(right).height;
                let left_range = self.peaks.get(prev).range;
                if left_range != old.range && !self.split_after(prev, height) {
                    // A two-peak range has collapsed into one peak and now joins
                    // its left range. No surviving prefix inside it needs work.
                    self.peaks.get_mut(right).range = left_range;
                    if self.last_range == Some(old.range) {
                        self.last_range = Some(left_range);
                    } else {
                        let last = self.last_range.expect("nonempty belt");
                        debug_assert_eq!(self.ranges.get(last).prev, Some(old.range));
                        self.ranges.get_mut(last).prev = Some(left_range);
                    }
                    self.ranges.remove(old.range);
                }
                if self.peaks.get(prev).height == height {
                    self.pairs.push(right);
                }
            }
            self.refresh_range(right);
        }
        if merged != Some(leaf) {
            self.refresh_range(leaf);
        }
        let last = self.last_range.expect("nonempty belt");
        if let Some(merged) = merged {
            let range = self.peaks.get(merged).range;
            if range != last {
                debug_assert_eq!(self.ranges.get(last).prev, Some(range));
                self.refresh_belt(range);
            }
        }
        self.refresh_belt(last);
        self.size = size;
        let cost = self.internal_hashes - before;
        self.max_append_hashes = self.max_append_hashes.max(cost);
        debug_assert!(cost <= 5);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Independent, deliberately linear peak-vector updates and full rebuilding
    // of both bagging layers. No arenas, cached range hashes, or pair stack.
    #[derive(Default)]
    struct Reference {
        peaks: Vec<(u32, Hash)>,
    }

    impl Reference {
        fn append(&mut self, record: &[u8]) -> Hash {
            self.peaks.push((0, hash::leaf(record)));
            if let Some(i) = (1..self.peaks.len())
                .rev()
                .find(|i| self.peaks[*i - 1].0 == self.peaks[*i].0)
            {
                let right = self.peaks.remove(i);
                self.peaks[i - 1] = (right.0 + 1, hash::branch(&self.peaks[i - 1].1, &right.1));
            }
            let mut ranges = Vec::new();
            let mut current = self.peaks[0].1;
            for i in 1..self.peaks.len() {
                let split = self.peaks[i - 1].0 - self.peaks[i].0 == 2
                    || (i > 1 && self.peaks[i - 2].0 == self.peaks[i - 1].0);
                if split {
                    ranges.push(current);
                    current = self.peaks[i].1;
                } else {
                    current = hash::branch(&current, &self.peaks[i].1);
                }
            }
            ranges.push(current);
            ranges
                .into_iter()
                .reduce(|a, b| hash::branch(&a, &b))
                .unwrap()
        }
    }

    #[test]
    fn every_root_matches_independent_topology_and_constant_work_bound() {
        let mut belt = Belt::default();
        let mut reference = Reference::default();
        assert_eq!(belt.root(), hash::empty_log());
        for n in 1..=65_537u64 {
            let record = n.to_be_bytes();
            belt.append(&record).unwrap();
            assert_eq!(belt.root(), reference.append(&record), "n={n}");
            let peaks = (n + 1).ilog2() as usize;
            assert_eq!(belt.peak_count(), peaks);
            assert_eq!(belt.archived_hashes(), 2 * n as usize - peaks);
            assert_eq!(belt.len(), n);
            assert!(belt.range_count() <= peaks);
            assert!(belt.peaks.slots.len() <= peaks + 1);
            assert!(belt.ranges.slots.len() <= peaks + 1);
            assert!(belt.max_append_hashes() <= 5);

            let mut p = belt.head;
            for position in 0..peaks {
                let node = belt.peaks.get(p.unwrap());
                let expected = position as u32 + (((n + 1) >> position) & 1) as u32;
                assert_eq!(node.height, expected, "n={n}, position={position}");
                p = node.prev;
            }
            assert!(p.is_none());
        }
        assert!(belt.manager_allocated_bytes() > 0);
        assert!(belt.archive_allocated_bytes() >= 32 * belt.archived_hashes());
        assert!(belt.internal_hashes() > 0);
    }

    #[test]
    fn input_is_length_sensitive_and_overflow_is_transactional() {
        let mut a = Belt::default();
        let mut b = Belt::default();
        for record in [b"".as_slice(), b"a", b"a\0", &[0; 129]] {
            a.append(record).unwrap();
            let mut other = record.to_vec();
            other.push(0);
            b.append(&other).unwrap();
            assert_ne!(a.root(), b.root());
        }
        a.size = u64::MAX / 8 - 1;
        let root = a.root();
        let archive = a.archived_hashes();
        let calls = a.internal_hashes();
        assert!(a.append(b"overflow").is_err());
        assert_eq!(a.root(), root);
        assert_eq!(a.archived_hashes(), archive);
        assert_eq!(a.internal_hashes(), calls);
    }
}
