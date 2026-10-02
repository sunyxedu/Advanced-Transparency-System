use crate::{Error, Hash, SegmentWork};
use crate::segments::{Positions, Segments};

#[derive(Clone, Copy, Debug)]
struct Branch { bit: u16, children: [usize; 2] }
#[derive(Debug)]
struct Leaf { key: Hash, positions: Segments<usize> }

/// Unauthenticated server helper. Compressed bit paths have at most 256
/// branches; no lookup depends on the number of later source appends.
#[derive(Debug, Default)]
pub(crate) struct Directory { root: Option<usize>, leaves: Segments<Leaf>, branches: Segments<Branch>, work: SegmentWork }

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
        if self.leaves[leaf].key == *key { (Positions::all(&self.leaves[leaf].positions), steps) } else { (Positions::empty(), steps) }
    }

    pub fn append(&mut self, key: Hash, position: usize) -> Result<(), Error> {
        let Some((existing, _)) = self.find(&key) else {
            let mut positions = Segments::default();
            self.work += positions.push(position)?;
            self.work += self.leaves.push(Leaf { key, positions })?;
            self.root = Some(leaf_ref(0)?);
            return Ok(());
        };
        if self.leaves[existing].key == key {
            debug_assert!(Positions::all(&self.leaves[existing].positions).last().is_none_or(|&p| p < position));
            self.work += self.leaves[existing].positions.push(position)?;
            return Ok(());
        }
        let differing = self.leaves[existing].key.iter().zip(&key).enumerate()
            .find_map(|(i, (&a, &b))| (a != b).then(|| (8 * i) as u16 + (a ^ b).leading_zeros() as u16)).unwrap();
        let mut at = self.root.unwrap();
        let mut parent = None;
        while at & 1 == 0 && self.branches[at / 2].bit < differing {
            let direction = bit(&key, self.branches[at / 2].bit);
            parent = Some((at / 2, direction));
            at = self.branches[at / 2].children[direction];
        }
        let leaf = leaf_ref(self.leaves.len())?;
        let branch = branch_ref(self.branches.len())?;
        let mut children = [at, at];
        children[bit(&key, differing)] = leaf;
        let mut positions = Segments::default();
        self.work += positions.push(position)?;
        self.work += self.leaves.push(Leaf { key, positions })?;
        self.work += self.branches.push(Branch { bit: differing, children })?;
        if let Some((index, direction)) = parent { self.branches[index].children[direction] = branch; }
        else { self.root = Some(branch); }
        Ok(())
    }

    pub fn distinct(&self) -> usize { self.leaves.len() }
    pub fn work(&self) -> SegmentWork { self.work }
    pub fn retained_positions(&self) -> usize { self.leaves.iter().map(|leaf| leaf.positions.len()).sum() }
    pub fn heap_bytes(&self) -> usize {
        self.leaves.heap_bytes() + self.branches.heap_bytes()
            + self.leaves.iter().map(|leaf| leaf.positions.heap_bytes()).sum::<usize>()
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use super::*;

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
