use crate::{Error, Hash, SegmentWork};
use crate::segments::{Positions, Segments};

#[derive(Clone, Copy, Debug)]
struct Branch { bit: u16, children: [usize; 2] }
#[derive(Debug)]
struct Leaf { key: Hash, first: usize, tail: Option<Box<Segments<usize>>> }
impl Leaf {
    fn positions(&self) -> Positions<'_> { Positions::with_first(&self.first, self.tail.as_deref()) }
    fn heap_bytes(&self) -> usize {
        self.tail.as_ref().map_or(0, |tail| std::mem::size_of::<Segments<usize>>() + tail.heap_bytes())
    }
}

/// Unauthenticated server helper. Compressed bit paths have at most 256
/// branches. This width bound is independent of future source size; an actual
/// lookup path can grow when future appends introduce additional distinct keys.
#[derive(Debug, Default)]
pub(crate) struct Directory { root: Option<usize>, leaves: Segments<Leaf>, branches: Segments<Branch>, work: SegmentWork, tail_allocations: usize, traversal: DirectoryWork }

/// Native digest-key traversal ledger. A key comparison charges its full
/// 32-byte width; differing_bytes counts the additional insertion-cut scan.
/// These are deterministic width bounds, not an expected log(distinct) claim.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct DirectoryWork {
    pub appends: usize, pub search_branches: usize, pub insertion_inspections: usize,
    pub key_comparisons: usize, pub differing_bytes: usize,
}

fn bit(key: &Hash, at: u16) -> usize { (key[at as usize / 8] >> (7 - at % 8) & 1) as usize }
fn leaf_ref(index: usize) -> Result<usize, Error> { index.checked_mul(2).and_then(|i| i.checked_add(1)).ok_or(Error::SizeOverflow) }
fn branch_ref(index: usize) -> Result<usize, Error> { index.checked_mul(2).ok_or(Error::SizeOverflow) }

impl Directory {
    fn find(&self, key: &Hash) -> Option<(usize, usize)> {
        let mut node = self.root?;
        let mut steps = 0;
        while node & 1 == 0 {
            let branch = self.branches[node / 2];
            node = branch.children[bit(key, branch.bit)];
            steps += 1;
        }
        Some((node / 2, steps))
    }

    pub fn get(&self, key: &Hash) -> (Positions<'_>, usize) {
        let Some((leaf, steps)) = self.find(key) else { return (Positions::empty(), 0); };
        if self.leaves[leaf].key == *key { (self.leaves[leaf].positions(), steps) } else { (Positions::empty(), steps) }
    }

    pub fn at(&self, index: usize) -> Option<(Hash, Positions<'_>)> {
        let leaf = self.leaves.get(index)?;
        Some((leaf.key, leaf.positions()))
    }

    pub fn append(&mut self, key: Hash, position: usize) -> Result<usize, Error> {
        self.traversal.appends += 1;
        let Some((existing, steps)) = self.find(&key) else {
            self.work.items += 1; // Inline first position, without a tail allocation.
            self.work += self.leaves.push(Leaf { key, first: position, tail: None })?;
            self.root = Some(leaf_ref(0)?);
            return Ok(0);
        };
        self.traversal.search_branches += steps;
        self.traversal.key_comparisons += 1;
        if self.leaves[existing].key == key {
            let leaf = &mut self.leaves[existing];
            debug_assert!(leaf.positions().last().is_none_or(|&p| p < position));
            if leaf.tail.is_none() { leaf.tail = Some(Box::new(Segments::default())); self.tail_allocations += 1; }
            self.work += leaf.tail.as_mut().unwrap().push(position)?;
            return Ok(existing);
        }
        let differing = self.leaves[existing].key.iter().zip(&key).enumerate()
            .find_map(|(i, (&a, &b))| {
                self.traversal.differing_bytes += 1;
                (a != b).then(|| (8 * i) as u16 + (a ^ b).leading_zeros() as u16)
            }).unwrap();
        let mut at = self.root.unwrap();
        let mut parent = None;
        while at & 1 == 0 {
            self.traversal.insertion_inspections += 1;
            if self.branches[at / 2].bit >= differing { break; }
            let direction = bit(&key, self.branches[at / 2].bit);
            parent = Some((at / 2, direction));
            at = self.branches[at / 2].children[direction];
        }
        let index = self.leaves.len();
        let leaf = leaf_ref(index)?;
        let branch = branch_ref(self.branches.len())?;
        let mut children = [at, at];
        children[bit(&key, differing)] = leaf;
        self.work.items += 1;
        self.work += self.leaves.push(Leaf { key, first: position, tail: None })?;
        self.work += self.branches.push(Branch { bit: differing, children })?;
        if let Some((index, direction)) = parent { self.branches[index].children[direction] = branch; }
        else { self.root = Some(branch); }
        Ok(index)
    }

    pub fn distinct(&self) -> usize { self.leaves.len() }
    pub fn work(&self) -> SegmentWork { self.work }
    pub fn traversal_work(&self) -> DirectoryWork { self.traversal }
    pub fn tail_allocations(&self) -> usize { self.tail_allocations }
    pub fn retained_positions(&self) -> usize { self.leaves.iter().map(|leaf| leaf.positions().len()).sum() }
    pub fn heap_bytes(&self) -> usize {
        self.leaves.heap_bytes() + self.branches.heap_bytes()
            + self.leaves.iter().map(Leaf::heap_bytes).sum::<usize>()
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use super::*;

    #[test]
    fn append_ledger_counts_first_and_last_bit_insertions_and_repeat_searches() {
        let mut d = Directory::default(); let zero = [0; 32]; let mut high = zero; high[0] = 128;
        let mut low = zero; low[31] = 1;
        d.append(zero, 0).unwrap();
        assert_eq!(d.traversal_work(), DirectoryWork { appends: 1, ..Default::default() });
        d.append(high, 1).unwrap(); d.append(low, 2).unwrap(); d.append(zero, 3).unwrap();
        assert_eq!(d.traversal_work(), DirectoryWork { appends: 4, search_branches: 3,
            insertion_inspections: 1, key_comparisons: 3, differing_bytes: 33 });
        assert_eq!(d.get(&zero).0.iter().copied().collect::<Vec<_>>(), [0, 3]);
        assert_eq!(d.tail_allocations(), 1);
    }

    #[test]
    fn compressed_directory_matches_exact_postings_and_handles_all_256_branch_bits() {
        let mut directory = Directory::default();
        let mut oracle = BTreeMap::<Hash, Vec<usize>>::new();
        assert!(directory.get(&[0; 32]).0.is_empty());
        assert_eq!(directory.get(&[0; 32]).1, 0);
        let mut keys = vec![[0; 32]];
        for at in 0..256 {
            let mut key = [0; 32];
            key[at / 8] = 1 << (7 - at % 8);
            keys.push(key);
        }
        // Insert middle, deep and shallow divergence points, then repetitions.
        keys.reverse();
        for i in 0..keys.len() * 3 {
            let key = keys[i % keys.len()];
            let before = directory.work();
            directory.append(key, i).unwrap();
            let after = directory.work();
            assert!(after.items - before.items <= 3);
            assert!(after.descriptor_items_at_growth - before.descriptor_items_at_growth <= 3 * (i + 1).ilog2() as usize + 3);
            oracle.entry(key).or_default().push(i);
            for (q, positions) in &oracle {
                let (actual, steps) = directory.get(q);
                assert_eq!(&actual.iter().copied().collect::<Vec<_>>(), positions);
                assert!(steps <= 256);
            }
            assert_eq!(directory.branches.len() + 1, directory.leaves.len());
            assert_eq!(directory.retained_positions(), i + 1);
        }
        assert_eq!(directory.get(&[0; 32]).1, 256);
        assert!(directory.get(&[255; 32]).0.is_empty());
        assert_eq!(directory.distinct(), 257);
        for branch in directory.branches.iter() {
            for child in branch.children {
                if child & 1 == 0 { assert!(branch.bit < directory.branches[child / 2].bit); }
            }
        }
        assert_eq!(directory.work().items, keys.len() * 3 + 2 * keys.len() - 1);
        assert_eq!(leaf_ref(usize::MAX), Err(Error::SizeOverflow));
        assert_eq!(branch_ref(usize::MAX), Err(Error::SizeOverflow));
    }
}
