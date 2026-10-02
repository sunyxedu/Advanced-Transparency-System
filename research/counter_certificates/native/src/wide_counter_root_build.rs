//! Root-only replay of the existing balanced wide-counter encoding.
use super::{RankDigest, WideBuildWork, WideCounterRoot, LEAF_DOMAIN, BRANCH_DOMAIN, leaf, branch};
use crate::{CounterBuildError, Error};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WideCounterRootStage { ReserveStack, Walk, Finish, Complete, Failed }
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct WideCounterRootWork {
    pub steps: usize, pub allocations: usize, pub tree_visits: usize,
    pub stack_pushes: usize, pub peak_stack: usize,
    /// packed_words remains zero: no complete packed array is allocated.
    /// All leaf/branch byte and compression counts retain their usual meaning.
    pub encoding: WideBuildWork,
}
#[derive(Clone, Copy, Debug)]
struct Frame { lo: usize, hi: usize, phase: u8, left: Option<RankDigest> }
impl Frame { fn new(lo: usize, hi: usize) -> Self { Self { lo, hi, phase: 0, left: None } } }

/// Builds only a root, with the same bytes and hashes as WideCounterTree.
/// For r counters and W blocks, successful construction takes exactly r+4W
/// service steps. Input capacity plus O(log W) frames is the owned heap cost;
/// initialization of input counts and allocation/free latency are separate.
/// This is a replay primitive, not a query archive or a complete log auditor.
#[derive(Debug)]
pub struct WideCounterRootBuilder {
    counters: Vec<usize>, root: WideCounterRoot, blocks: usize, steps: usize,
    marker: usize, next_marker: Option<usize>, words: [u64; 4],
    stack: Vec<Frame>, result: Option<RankDigest>, stage: WideCounterRootStage,
    work: WideCounterRootWork,
}
impl WideCounterRootBuilder {
    pub fn new(counters: Vec<usize>, declared_total: usize, block_bits: u32) -> Result<Self, CounterBuildError> {
        if !(1..=256).contains(&block_bits) { return Err(Error::InvalidBlockWidth.into()); }
        let ones = counters.len().checked_add(1).ok_or(Error::SizeOverflow)?;
        let bit_len = declared_total.checked_add(ones).ok_or(Error::SizeOverflow)?;
        let blocks = bit_len.div_ceil(block_bits as usize);
        let steps = blocks.checked_mul(4).and_then(|n| n.checked_add(counters.len())).ok_or(Error::SizeOverflow)?;
        let root = WideCounterRoot { block_bits, bit_len, node: RankDigest { ones, hash: [0; 32] } };
        Ok(Self { counters, root, blocks, steps, marker: 0, next_marker: Some(0), words: [0; 4],
            stack: Vec::new(), result: None, stage: WideCounterRootStage::ReserveStack, work: WideCounterRootWork::default() })
    }
    pub fn stage(&self) -> WideCounterRootStage { self.stage }
    pub fn complete(&self) -> bool { self.stage == WideCounterRootStage::Complete }
    pub fn work(&self) -> WideCounterRootWork { self.work }
    pub fn root(&self) -> Option<WideCounterRoot> { self.complete().then_some(self.root) }
    pub fn successful_steps(&self) -> usize { self.steps }
    pub fn heap_bytes(&self) -> usize {
        self.counters.capacity() * std::mem::size_of::<usize>() + self.stack.capacity() * std::mem::size_of::<Frame>()
    }
    pub fn advance(&mut self, budget: usize) -> Result<usize, CounterBuildError> {
        if self.stage == WideCounterRootStage::Failed { return Err(CounterBuildError::Failed); }
        let mut used = 0;
        while used < budget && !self.complete() {
            used += 1; self.work.steps += 1;
            if let Err(error) = self.step() { self.stage = WideCounterRootStage::Failed; return Err(error); }
        }
        Ok(used)
    }
    fn push(&mut self, frame: Frame) {
        assert!(self.stack.len() < self.stack.capacity(), "preallocated root-only counter stack");
        self.stack.push(frame); self.work.stack_pushes += 1;
        self.work.peak_stack = self.work.peak_stack.max(self.stack.len());
    }
    fn step(&mut self) -> Result<(), CounterBuildError> {
        use WideCounterRootStage as S;
        self.stage = match self.stage {
            S::ReserveStack => {
                let height = usize::BITS - (self.blocks - 1).leading_zeros();
                self.stack = Vec::with_capacity(height as usize + 1); self.work.allocations += 1;
                self.push(Frame::new(0, self.blocks)); S::Walk
            }
            S::Walk => {
                self.work.tree_visits += 1;
                let index = self.stack.len() - 1; let frame = self.stack[index];
                if frame.hi - frame.lo == 1 {
                    let start = frame.lo.checked_mul(self.root.block_bits as usize).ok_or(Error::SizeOverflow)?;
                    let length = self.root.range_bits(frame.lo, frame.hi).ok_or(Error::SizeOverflow)?;
                    let end = start.checked_add(length).ok_or(Error::SizeOverflow)?;
                    if let Some(position) = self.next_marker.filter(|&p| p < end) {
                        let offset = position.checked_sub(start).ok_or(CounterBuildError::TotalMismatch)?;
                        self.words[offset / 64] |= 1u64 << (offset % 64); self.work.encoding.marker_writes += 1;
                        if self.marker == self.counters.len() {
                            if position.checked_add(1) != Some(self.root.bit_len) { return Err(CounterBuildError::TotalMismatch); }
                            self.next_marker = None; self.counters = Vec::new();
                        } else {
                            let next = position.checked_add(self.counters[self.marker]).and_then(|p| p.checked_add(1)).ok_or(Error::SizeOverflow)?;
                            if next >= self.root.bit_len { return Err(CounterBuildError::TotalMismatch); }
                            self.next_marker = Some(next); self.marker += 1; self.work.encoding.counters += 1;
                        }
                    } else {
                        self.work.encoding.hash_message(LEAF_DOMAIN.len() + 2 + 8 * length.div_ceil(64), true);
                        self.result = leaf(length, self.words);
                        if self.result.is_none() { return Err(CounterBuildError::TotalMismatch); }
                        self.words = [0; 4]; self.stack.pop();
                    }
                } else {
                    let mid = frame.lo + (frame.hi - frame.lo) / 2;
                    match frame.phase {
                        0 => { self.stack[index].phase = 1; self.push(Frame::new(frame.lo, mid)); }
                        1 => {
                            self.stack[index].left = Some(self.result.take().ok_or(CounterBuildError::TotalMismatch)?);
                            self.stack[index].phase = 2; self.push(Frame::new(mid, frame.hi));
                        }
                        2 => {
                            let left = frame.left.ok_or(CounterBuildError::TotalMismatch)?;
                            let right = self.result.take().ok_or(CounterBuildError::TotalMismatch)?;
                            let node = branch(self.root.range_bits(frame.lo, mid).ok_or(Error::SizeOverflow)?, left,
                                self.root.range_bits(mid, frame.hi).ok_or(Error::SizeOverflow)?, right).ok_or(Error::SizeOverflow)?;
                            self.work.encoding.hash_message(BRANCH_DOMAIN.len() + 2 * (8 + 8 + 32), false);
                            self.result = Some(node); self.stack.pop();
                        }
                        _ => unreachable!("private root-only counter traversal phase"),
                    }
                }
                if self.stack.is_empty() { S::Finish } else { S::Walk }
            }
            S::Finish => {
                let root = self.result.take().ok_or(CounterBuildError::TotalMismatch)?;
                if self.next_marker.is_some() || root.ones != self.root.node.ones
                    || self.work.encoding.marker_writes != self.root.node.ones
                    || self.work.encoding.leaf_hashes != self.blocks
                    || self.work.encoding.branch_hashes != self.blocks - 1 { return Err(CounterBuildError::TotalMismatch); }
                self.root.node = root; S::Complete
            }
            S::Complete | S::Failed => unreachable!("inactive root-only counter builder"),
        };
        Ok(())
    }
    pub fn finish(self) -> Result<WideCounterRoot, CounterBuildError> {
        if self.stage == WideCounterRootStage::Failed { return Err(CounterBuildError::Failed); }
        if !self.complete() { return Err(CounterBuildError::Incomplete); }
        Ok(self.root)
    }
}

#[cfg(test)]
#[path = "wide_counter_root_build_tests.rs"]
mod tests;
