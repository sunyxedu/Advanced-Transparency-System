use super::{RankDigest, WideBuildWork, WideCounterRoot, WideCounterTree, LEAF_DOMAIN, BRANCH_DOMAIN, leaf, branch};
use crate::{CounterBuildError, Error};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WideCounterBuildStage { ReserveWords, ZeroWords, Markers, ReserveTree, ReserveStack, Walk, Finish, Complete, Failed }

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct WideCounterJobWork {
    pub steps: usize, pub allocations: usize, pub tree_visits: usize,
    pub stack_pushes: usize, pub peak_stack: usize, pub encoding: WideBuildWork,
}
#[derive(Clone, Copy, Debug)]
struct Frame { lo: usize, hi: usize, phase: u8, left: Option<RankDigest> }
impl Frame { fn new(lo: usize, hi: usize) -> Self { Self { lo, hi, phase: 0, left: None } } }

/// Resumable construction of exactly the synchronous WideCounterTree encoding.
/// For r counters, P packed words and W authentication blocks, a successful job
/// takes r+P+4W+2 service steps. Input initialization and allocation/free latency
/// are separate costs. The owned input is checked incrementally, without a scan
/// in new(); no partially checked root is exposed.
#[derive(Debug)]
pub struct WideCounterBuilder {
    counters: Vec<usize>, tree: WideCounterTree, words: usize, blocks: usize,
    marker: usize, position: usize, stack: Vec<Frame>, result: Option<RankDigest>,
    stage: WideCounterBuildStage, work: WideCounterJobWork,
}
impl WideCounterBuilder {
    pub fn new(counters: Vec<usize>, declared_total: usize, block_bits: u32) -> Result<Self, CounterBuildError> {
        if !(1..=256).contains(&block_bits) { return Err(Error::InvalidBlockWidth.into()); }
        let ones = counters.len().checked_add(1).ok_or(Error::SizeOverflow)?;
        let bit_len = declared_total.checked_add(ones).ok_or(Error::SizeOverflow)?;
        let words = bit_len.div_ceil(64); let blocks = bit_len.div_ceil(block_bits as usize);
        for (count, size) in [(words, 8), (blocks - 1, std::mem::size_of::<RankDigest>())] {
            count.checked_mul(size).filter(|&bytes| bytes <= isize::MAX as usize).ok_or(Error::SizeOverflow)?;
        }
        let root = WideCounterRoot { block_bits, bit_len, node: RankDigest { ones, hash: [0; 32] } };
        Ok(Self { counters, tree: WideCounterTree { root, packed: Vec::new(), nodes: Vec::new() },
            words, blocks, marker: 0, position: 0, stack: Vec::new(), result: None,
            stage: WideCounterBuildStage::ReserveWords, work: WideCounterJobWork::default() })
    }
    pub fn stage(&self) -> WideCounterBuildStage { self.stage }
    pub fn complete(&self) -> bool { self.stage == WideCounterBuildStage::Complete }
    pub fn work(&self) -> WideCounterJobWork { self.work }
    pub fn root(&self) -> Option<WideCounterRoot> { self.complete().then_some(self.tree.root) }
    pub fn successful_steps(&self) -> Option<usize> {
        (self.tree.root.node.ones - 1).checked_add(self.words)?.checked_add(self.blocks.checked_mul(4)?)?.checked_add(2)
    }
    pub fn heap_bytes(&self) -> usize {
        self.tree.heap_bytes() + self.counters.capacity() * std::mem::size_of::<usize>()
            + self.stack.capacity() * std::mem::size_of::<Frame>()
    }
    pub fn advance(&mut self, budget: usize) -> Result<usize, CounterBuildError> {
        if self.stage == WideCounterBuildStage::Failed { return Err(CounterBuildError::Failed); }
        let mut used = 0;
        while used < budget && !self.complete() {
            used += 1; self.work.steps += 1;
            if let Err(error) = self.step() { self.stage = WideCounterBuildStage::Failed; return Err(error); }
        }
        Ok(used)
    }
    fn push(&mut self, frame: Frame) {
        assert!(self.stack.len() < self.stack.capacity(), "preallocated wide-counter traversal stack");
        self.stack.push(frame); self.work.stack_pushes += 1;
        self.work.peak_stack = self.work.peak_stack.max(self.stack.len());
    }
    fn step(&mut self) -> Result<(), CounterBuildError> {
        use WideCounterBuildStage as S;
        self.stage = match self.stage {
            S::ReserveWords => {
                self.tree.packed = Vec::with_capacity(self.words); self.work.allocations += 1; S::ZeroWords
            }
            S::ZeroWords => {
                self.tree.packed.push(0); self.work.encoding.packed_words += 1;
                if self.tree.packed.len() == self.words { S::Markers } else { S::ZeroWords }
            }
            S::Markers => {
                if self.position >= self.tree.root.bit_len { return Err(CounterBuildError::TotalMismatch); }
                self.tree.packed[self.position / 64] |= 1u64 << (self.position % 64);
                self.work.encoding.marker_writes += 1;
                if self.marker == self.counters.len() {
                    if self.position.checked_add(1) != Some(self.tree.root.bit_len) { return Err(CounterBuildError::TotalMismatch); }
                    self.counters = Vec::new(); S::ReserveTree
                } else {
                    self.position = self.position.checked_add(self.counters[self.marker])
                        .and_then(|position| position.checked_add(1)).ok_or(Error::SizeOverflow)?;
                    if self.position >= self.tree.root.bit_len { return Err(CounterBuildError::TotalMismatch); }
                    self.marker += 1; self.work.encoding.counters += 1; S::Markers
                }
            }
            S::ReserveTree => {
                self.tree.nodes = Vec::with_capacity(self.blocks - 1);
                self.work.allocations += usize::from(self.blocks > 1); S::ReserveStack
            }
            S::ReserveStack => {
                let height = usize::BITS - (self.blocks - 1).leading_zeros();
                self.stack = Vec::with_capacity(height as usize + 1); self.work.allocations += 1;
                self.push(Frame::new(0, self.blocks)); S::Walk
            }
            S::Walk => {
                self.work.tree_visits += 1;
                let index = self.stack.len() - 1; let frame = self.stack[index];
                if frame.hi - frame.lo == 1 {
                    let length = self.tree.root.range_bits(frame.lo, frame.hi).ok_or(Error::SizeOverflow)?;
                    self.work.encoding.hash_message(LEAF_DOMAIN.len() + 2 + 8 * length.div_ceil(64), true);
                    self.result = leaf(length, self.tree.block(frame.lo));
                    if self.result.is_none() { return Err(CounterBuildError::TotalMismatch); }
                    self.stack.pop();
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
                            let node = branch(self.tree.root.range_bits(frame.lo, mid).ok_or(Error::SizeOverflow)?, left,
                                self.tree.root.range_bits(mid, frame.hi).ok_or(Error::SizeOverflow)?, right).ok_or(Error::SizeOverflow)?;
                            self.work.encoding.hash_message(BRANCH_DOMAIN.len() + 2 * (8 + 8 + 32), false);
                            self.tree.nodes.push(node); self.result = Some(node); self.stack.pop();
                        }
                        _ => unreachable!("private wide-counter traversal phase"),
                    }
                }
                if self.stack.is_empty() { S::Finish } else { S::Walk }
            }
            S::Finish => {
                let root = self.result.take().ok_or(CounterBuildError::TotalMismatch)?;
                if root.ones != self.tree.root.node.ones || self.tree.nodes.len() != self.blocks - 1 {
                    return Err(CounterBuildError::TotalMismatch);
                }
                self.tree.root.node = root; S::Complete
            }
            S::Complete | S::Failed => unreachable!("inactive wide-counter builder"),
        };
        Ok(())
    }
    pub fn finish(self) -> Result<WideCounterTree, CounterBuildError> {
        if self.stage == WideCounterBuildStage::Failed { return Err(CounterBuildError::Failed); }
        if !self.complete() { return Err(CounterBuildError::Incomplete); }
        Ok(self.tree)
    }
}

#[cfg(test)]
#[path = "wide_counter_build_tests.rs"]
mod tests;
