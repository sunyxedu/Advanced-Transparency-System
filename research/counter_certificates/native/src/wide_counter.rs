//! Packed counter trees and root-only replay of the same rank commitment.
//! Query trees retain internal rank nodes; root-only replay retains no proofs.
use sha2::{Digest, Sha256};
use crate::{Error, Hash, integer};

#[path = "wide_counter_build.rs"]
mod build;
pub use build::{WideCounterBuilder, WideCounterBuildStage, WideCounterJobWork};
#[path = "wide_counter_root_build.rs"]
mod root_build;
pub use root_build::{WideCounterRootBuilder, WideCounterRootStage, WideCounterRootWork};

const LEAF_DOMAIN: &[u8] = b"ats-wide/leaf/v1\0";
const BRANCH_DOMAIN: &[u8] = b"ats-wide/branch/v1\0";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RankDigest { pub ones: usize, pub hash: Hash }
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct WideCounterRoot { pub block_bits: u32, pub bit_len: usize, pub node: RankDigest }
impl WideCounterRoot {
    fn blocks(self) -> Option<usize> {
        if !(1..=256).contains(&self.block_bits) || self.bit_len == 0 || self.node.ones == 0 || self.node.ones > self.bit_len { return None; }
        Some(self.bit_len.div_ceil(self.block_bits as usize))
    }
    fn range_bits(self, lo: usize, hi: usize) -> Option<usize> {
        let blocks = self.blocks()?;
        if lo >= hi || hi > blocks { return None; }
        let start = lo.checked_mul(self.block_bits as usize)?;
        let end = if hi == blocks { self.bit_len } else { hi.checked_mul(self.block_bits as usize)? };
        end.checked_sub(start)
    }
    pub fn counters(self) -> Option<usize> { self.blocks()?; self.node.ones.checked_sub(1) }
    pub fn total(self) -> Option<usize> { self.blocks()?; self.bit_len.checked_sub(self.node.ones) }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WideSelectProof { pub block_index: usize, pub words: [u64; 4], pub siblings: Vec<RankDigest> }
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WideCounterProof { pub start: WideSelectProof, pub end: WideSelectProof }
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct WideBuildWork {
    pub counters: usize, pub packed_words: usize, pub marker_writes: usize,
    pub leaf_hashes: usize, pub branch_hashes: usize,
    pub hashed_bytes: u128, pub sha256_compressions: u128,
}
impl WideBuildWork {
    pub fn hashes(self) -> usize { self.leaf_hashes + self.branch_hashes }
    fn hash_message(&mut self, bytes: usize, leaf: bool) {
        if leaf { self.leaf_hashes += 1; } else { self.branch_hashes += 1; }
        self.hashed_bytes += bytes as u128;
        self.sha256_compressions += (bytes as u128 + 9).div_ceil(64);
    }
}

fn leaf(bit_len: usize, words: [u64; 4]) -> Option<RankDigest> {
    if !(1..=256).contains(&bit_len) { return None; }
    let count = bit_len.div_ceil(64);
    if words[count..].iter().any(|&word| word != 0)
        || (bit_len % 64 != 0 && words[count - 1] >> (bit_len % 64) != 0) { return None; }
    let ones = words.iter().map(|word| word.count_ones() as usize).sum();
    let mut hash = Sha256::new(); hash.update(LEAF_DOMAIN); hash.update((bit_len as u16).to_be_bytes());
    for word in &words[..count] { hash.update(word.to_le_bytes()); }
    Some(RankDigest { ones, hash: hash.finalize().into() })
}
fn branch(left_len: usize, left: RankDigest, right_len: usize, right: RankDigest) -> Option<RankDigest> {
    if left_len == 0 || right_len == 0 || left.ones > left_len || right.ones > right_len { return None; }
    left_len.checked_add(right_len)?;
    let ones = left.ones.checked_add(right.ones)?;
    let mut hash = Sha256::new(); hash.update(BRANCH_DOMAIN);
    for (len, node) in [(left_len, left), (right_len, right)] {
        integer(&mut hash, len); integer(&mut hash, node.ones); hash.update(node.hash);
    }
    Some(RankDigest { ones, hash: hash.finalize().into() })
}
fn selected_word_bit(mut word: u64, mut ordinal: usize) -> Option<usize> {
    if ordinal >= word.count_ones() as usize { return None; }
    let mut offset = 0;
    for half in [32, 16, 8, 4, 2, 1] {
        let mask = (1u64 << half) - 1;
        let lower = (word & mask).count_ones() as usize;
        if ordinal < lower { word &= mask; }
        else { ordinal -= lower; word >>= half; offset += half; }
    }
    Some(offset)
}
fn selected_block_bit(words: [u64; 4], mut ordinal: usize) -> Option<usize> {
    for (index, word) in words.into_iter().enumerate() {
        let count = word.count_ones() as usize;
        if ordinal < count { return Some(64 * index + selected_word_bit(word, ordinal)?); }
        ordinal -= count;
    }
    None
}

#[derive(Debug)]
pub struct WideCounterTree { root: WideCounterRoot, packed: Vec<u64>, nodes: Vec<RankDigest> }
impl WideCounterTree {
    /// Returns construction work separately; completed trees do not retain it.
    /// Allocation, zeroing and tree construction here are synchronous.
    pub fn build(counters: &[usize], block_bits: u32) -> Result<(Self, WideBuildWork), Error> {
        if !(1..=256).contains(&block_bits) { return Err(Error::InvalidBlockWidth); }
        let ones = counters.len().checked_add(1).ok_or(Error::SizeOverflow)?;
        let total = counters.iter().try_fold(0usize, |a, &b| a.checked_add(b)).ok_or(Error::SizeOverflow)?;
        let bit_len = total.checked_add(ones).ok_or(Error::SizeOverflow)?;
        let words = bit_len.div_ceil(64);
        let blocks = bit_len.div_ceil(block_bits as usize);
        words.checked_mul(8).filter(|&size| size <= isize::MAX as usize).ok_or(Error::SizeOverflow)?;
        (blocks - 1).checked_mul(std::mem::size_of::<RankDigest>()).filter(|&size| size <= isize::MAX as usize).ok_or(Error::SizeOverflow)?;
        let mut tree = Self { root: WideCounterRoot { block_bits, bit_len, node: RankDigest { ones, hash: [0; 32] } },
            packed: vec![0; words], nodes: Vec::with_capacity(blocks - 1) };
        let mut position = 0usize;
        tree.packed[0] = 1;
        for &count in counters {
            position = position.checked_add(count).and_then(|p| p.checked_add(1)).ok_or(Error::SizeOverflow)?;
            tree.packed[position / 64] |= 1u64 << (position % 64);
        }
        assert_eq!(position, bit_len - 1);
        let mut work = WideBuildWork { counters: counters.len(), packed_words: words, marker_writes: ones, ..Default::default() };
        tree.root.node = tree.build_range(0, blocks, &mut work);
        assert_eq!(tree.root.node.ones, ones);
        assert_eq!(tree.nodes.len(), blocks - 1);
        Ok((tree, work))
    }
    fn block(&self, index: usize) -> [u64; 4] {
        let start = index * self.root.block_bits as usize;
        let length = self.root.range_bits(index, index + 1).unwrap();
        let first = start / 64;
        let shift = start % 64;
        let mut result = [0; 4];
        for (slot, word) in result[..length.div_ceil(64)].iter_mut().enumerate() {
            *word = self.packed[first + slot] >> shift;
            if shift != 0 && first + slot + 1 < self.packed.len() { *word |= self.packed[first + slot + 1] << (64 - shift); }
        }
        if length % 64 != 0 { result[length / 64] &= (1u64 << (length % 64)) - 1; }
        result
    }
    fn build_range(&mut self, lo: usize, hi: usize, work: &mut WideBuildWork) -> RankDigest {
        if hi - lo == 1 {
            let length = self.root.range_bits(lo, hi).unwrap();
            work.hash_message(LEAF_DOMAIN.len() + 2 + 8 * length.div_ceil(64), true);
            return leaf(length, self.block(lo)).unwrap();
        }
        let mid = lo + (hi - lo) / 2;
        let left = self.build_range(lo, mid, work); let right = self.build_range(mid, hi, work);
        let node = branch(self.root.range_bits(lo, mid).unwrap(), left, self.root.range_bits(mid, hi).unwrap(), right).unwrap();
        work.hash_message(BRANCH_DOMAIN.len() + 2 * (8 + 8 + 32), false);
        self.nodes.push(node); node
    }
    pub fn root(&self) -> WideCounterRoot { self.root }
    pub fn packed_words(&self) -> usize { self.packed.len() }
    pub fn retained_nodes(&self) -> usize { self.nodes.len() }
    pub fn heap_bytes(&self) -> usize { self.packed.capacity() * 8 + self.nodes.capacity() * std::mem::size_of::<RankDigest>() }
    pub fn open_select(&self, ordinal: usize) -> Result<(usize, WideSelectProof), Error> {
        if ordinal >= self.root.node.ones { return Err(Error::OutsideSelect); }
        let (mut lo, mut hi) = (0, self.root.blocks().unwrap());
        let mut node = self.nodes.len().checked_sub(1);
        let mut local = ordinal;
        let mut siblings = Vec::new();
        while hi - lo > 1 {
            let mid = lo + (hi - lo) / 2;
            let current = node.expect("internal range has a retained node");
            let left_index = (mid - lo > 1).then(|| current - (hi - mid));
            let right_index = (hi - mid > 1).then(|| current - 1);
            let left_words = left_index.is_none().then(|| self.block(lo));
            let left_ones = left_index.map_or_else(|| left_words.unwrap().iter().map(|word| word.count_ones() as usize).sum(), |i| self.nodes[i].ones);
            if local < left_ones {
                let right = right_index.map_or_else(|| leaf(self.root.range_bits(mid, hi).unwrap(), self.block(mid)).unwrap(), |i| self.nodes[i]);
                siblings.push(right); node = left_index; hi = mid;
            } else {
                let left = left_index.map_or_else(|| leaf(self.root.range_bits(lo, mid).unwrap(), left_words.unwrap()).unwrap(), |i| self.nodes[i]);
                local -= left_ones; siblings.push(left); node = right_index; lo = mid;
            }
        }
        siblings.reverse();
        let words = self.block(lo);
        let offset = selected_block_bit(words, local).expect("selected leaf contains requested rank");
        Ok((lo * self.root.block_bits as usize + offset, WideSelectProof { block_index: lo, words, siblings }))
    }
    pub fn open_counter(&self, counter: usize) -> Result<(usize, WideCounterProof), Error> {
        if counter >= self.root.counters().unwrap() { return Err(Error::OutsideCounter); }
        let (first, start) = self.open_select(counter)?;
        let (last, end) = self.open_select(counter + 1)?;
        Ok((last - first - 1, WideCounterProof { start, end }))
    }
}

/// The enclosing commitment must authenticate all root fields, including the
/// block rule. Sibling bit lengths and directions are derived, not supplied.
pub fn verify_wide_select(root: WideCounterRoot, ordinal: usize, proof: &WideSelectProof) -> Option<usize> {
    let blocks = root.blocks()?;
    if ordinal >= root.node.ones || proof.block_index >= blocks { return None; }
    let depth = if blocks == 1 { 0 } else { usize::BITS - (blocks - 1).leading_zeros() };
    if proof.siblings.len() > depth as usize { return None; }
    let (mut lo, mut hi) = (0, blocks);
    let mut ranges = Vec::new();
    while hi - lo > 1 {
        let mid = lo + (hi - lo) / 2;
        if proof.block_index < mid { ranges.push((false, root.range_bits(mid, hi)?)); hi = mid; }
        else { ranges.push((true, root.range_bits(lo, mid)?)); lo = mid; }
    }
    if ranges.len() != proof.siblings.len() { return None; }
    let mut length = root.range_bits(lo, hi)?;
    let mut current = leaf(length, proof.words)?;
    let mut preceding = 0usize;
    for (&sibling, &(right, sibling_length)) in proof.siblings.iter().zip(ranges.iter().rev()) {
        if right { preceding = preceding.checked_add(sibling.ones)?; current = branch(sibling_length, sibling, length, current)?; }
        else { current = branch(length, current, sibling_length, sibling)?; }
        length = length.checked_add(sibling_length)?;
    }
    if length != root.bit_len || current != root.node { return None; }
    let local = ordinal.checked_sub(preceding)?;
    proof.block_index.checked_mul(root.block_bits as usize)?.checked_add(selected_block_bit(proof.words, local)?)
}
pub fn verify_wide_counter(root: WideCounterRoot, counter: usize, value: usize, proof: &WideCounterProof) -> bool {
    let Some(count) = root.counters() else { return false; };
    if counter >= count { return false; }
    let Some(first) = verify_wide_select(root, counter, &proof.start) else { return false; };
    let Some(last) = verify_wide_select(root, counter + 1, &proof.end) else { return false; };
    last.checked_sub(first).and_then(|span| span.checked_sub(1)) == Some(value)
}

#[cfg(test)]
#[path = "wide_counter_tests.rs"]
mod tests;
