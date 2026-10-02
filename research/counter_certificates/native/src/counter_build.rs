use crate::{BuildWork, CounterRoot, CounterTree, Error, Summary, leaf_hash, parent};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CounterBuildError { Counter(Error), TotalMismatch, Incomplete, Failed }
impl From<Error> for CounterBuildError { fn from(error: Error) -> Self { Self::Counter(error) } }

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CounterBuildStage { ReserveBlocks, ZeroBlocks, Markers, ReserveTree, ReserveStack, Walk, Finish, Complete, Failed }

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct CounterBuildWork {
    pub steps: usize,
    pub allocations: usize,
    pub counter_reads: usize,
    pub initialized_words: usize,
    pub marker_writes: usize,
    pub tree_visits: usize,
    pub stack_pushes: usize,
    pub peak_stack: usize,
    pub leaf_hashes: usize,
    pub branch_hashes: usize,
}

#[derive(Clone, Copy, Debug)]
struct Frame { lo: usize, hi: usize, phase: u8 }

/// Resumable unary-counter construction with a caller-declared total. The
/// constructor moves its owned input without scanning it. Every counter and
/// marker is checked before a completed root is exposed. A successful build
/// takes exactly r+5W+2 steps, W=ceil((declared_total+r+1)/block_bits).
/// Allocation/free is one model operation; operating-system latency is not
/// bounded by this interface. Initializing the INPUT counters is extra work.
#[derive(Debug)]
pub struct CounterBuilder {
    counters: Vec<usize>,
    tree: CounterTree,
    words: usize,
    node_count: usize,
    position: usize,
    marker: usize,
    stack: Vec<Frame>,
    stage: CounterBuildStage,
    work: CounterBuildWork,
}

impl CounterBuilder {
    pub fn new(counters: Vec<usize>, declared_total: usize, block_bits: u32) -> Result<Self, CounterBuildError> {
        if !(1..=64).contains(&block_bits) { return Err(Error::InvalidBlockWidth.into()); }
        let ones = counters.len().checked_add(1).ok_or(Error::SizeOverflow)?;
        let bit_len = declared_total.checked_add(ones).ok_or(Error::SizeOverflow)?;
        let words = bit_len.div_ceil(block_bits as usize);
        let node_count = words.checked_mul(2).and_then(|value| value.checked_sub(1)).ok_or(Error::SizeOverflow)?;
        for (count, item_size) in [(words, std::mem::size_of::<u64>()), (node_count, std::mem::size_of::<Summary>())] {
            count.checked_mul(item_size).filter(|&bytes| bytes <= isize::MAX as usize).ok_or(Error::SizeOverflow)?;
        }
        let root = CounterRoot { block_bits, summary: Summary { bit_len, ones, hash: [0; 32] } };
        Ok(Self { counters, tree: CounterTree { root, blocks: Vec::new(), nodes: Vec::new(), work: BuildWork::default() },
            words, node_count, position: 0, marker: 0, stack: Vec::new(),
            stage: CounterBuildStage::ReserveBlocks, work: CounterBuildWork::default() })
    }

    pub fn stage(&self) -> CounterBuildStage { self.stage }
    pub fn complete(&self) -> bool { self.stage == CounterBuildStage::Complete }
    pub fn work(&self) -> CounterBuildWork { self.work }
    pub fn root(&self) -> Option<CounterRoot> { self.complete().then_some(self.tree.root) }
    pub fn heap_bytes(&self) -> usize {
        self.tree.heap_bytes() + self.counters.capacity() * std::mem::size_of::<usize>()
            + self.stack.capacity() * std::mem::size_of::<Frame>()
    }
    pub fn successful_steps(&self) -> Option<usize> {
        (self.tree.root.summary.ones - 1).checked_add(self.words.checked_mul(5)?)?.checked_add(2)
    }

    pub fn advance(&mut self, budget: usize) -> Result<usize, CounterBuildError> {
        if self.stage == CounterBuildStage::Failed { return Err(CounterBuildError::Failed); }
        let mut used = 0;
        while used < budget && !self.complete() {
            used += 1;
            self.work.steps += 1;
            if let Err(error) = self.step() { self.stage = CounterBuildStage::Failed; return Err(error); }
        }
        Ok(used)
    }

    fn step(&mut self) -> Result<(), CounterBuildError> {
        self.stage = match self.stage {
            CounterBuildStage::ReserveBlocks => {
                self.tree.blocks = Vec::with_capacity(self.words);
                self.work.allocations += 1;
                CounterBuildStage::ZeroBlocks
            }
            CounterBuildStage::ZeroBlocks => {
                self.tree.blocks.push(0);
                self.work.initialized_words += 1;
                self.tree.work.initialized_words += 1;
                if self.tree.blocks.len() == self.words { CounterBuildStage::Markers } else { CounterBuildStage::ZeroBlocks }
            }
            CounterBuildStage::Markers => {
                if self.position >= self.tree.root.summary.bit_len { return Err(CounterBuildError::TotalMismatch); }
                let width = self.tree.root.block_bits as usize;
                self.tree.blocks[self.position / width] |= 1 << (self.position % width);
                self.work.marker_writes += 1;
                self.tree.work.marker_writes += 1;
                if self.marker == self.counters.len() {
                    if self.position.checked_add(1) != Some(self.tree.root.summary.bit_len) { return Err(CounterBuildError::TotalMismatch); }
                    self.counters = Vec::new();
                    CounterBuildStage::ReserveTree
                } else {
                    self.position = self.position.checked_add(self.counters[self.marker])
                        .and_then(|value| value.checked_add(1)).ok_or(Error::SizeOverflow)?;
                    if self.position >= self.tree.root.summary.bit_len { return Err(CounterBuildError::TotalMismatch); }
                    self.marker += 1;
                    self.work.counter_reads += 1;
                    self.tree.work.counters += 1;
                    CounterBuildStage::Markers
                }
            }
            CounterBuildStage::ReserveTree => {
                self.tree.nodes = Vec::with_capacity(self.node_count);
                self.work.allocations += 1;
                CounterBuildStage::ReserveStack
            }
            CounterBuildStage::ReserveStack => {
                let height = usize::BITS - (self.words - 1).leading_zeros();
                self.stack = Vec::with_capacity(height as usize + 1);
                self.work.allocations += 1;
                self.push(Frame { lo: 0, hi: self.words, phase: 0 });
                CounterBuildStage::Walk
            }
            CounterBuildStage::Walk => {
                self.work.tree_visits += 1;
                let index = self.stack.len() - 1;
                let frame = self.stack[index];
                if frame.hi - frame.lo == 1 {
                    let bit_len = self.tree.root.range_bits(frame.lo, frame.hi).ok_or(Error::SizeOverflow)?;
                    self.tree.nodes.push(leaf_hash(bit_len, self.tree.blocks[frame.lo]));
                    self.work.leaf_hashes += 1;
                    self.tree.work.leaf_hashes += 1;
                    self.stack.pop();
                } else {
                    let mid = frame.lo + (frame.hi - frame.lo) / 2;
                    match frame.phase {
                        0 => {
                            self.stack[index].phase = 1;
                            self.push(Frame { lo: frame.lo, hi: mid, phase: 0 });
                        }
                        1 => {
                            self.stack[index].phase = 2;
                            self.push(Frame { lo: mid, hi: frame.hi, phase: 0 });
                        }
                        2 => {
                            let next = self.tree.nodes.len();
                            let left = next - 2 * (frame.hi - mid);
                            let right = next - 1;
                            let summary = parent(self.tree.nodes[left], self.tree.nodes[right]).ok_or(Error::SizeOverflow)?;
                            self.tree.nodes.push(summary);
                            self.work.branch_hashes += 1;
                            self.tree.work.branch_hashes += 1;
                            self.stack.pop();
                        }
                        _ => unreachable!("internal counter traversal state"),
                    }
                }
                if self.stack.is_empty() { CounterBuildStage::Finish } else { CounterBuildStage::Walk }
            }
            CounterBuildStage::Finish => {
                if self.tree.nodes.len() != self.node_count { return Err(CounterBuildError::TotalMismatch); }
                let summary = *self.tree.nodes.last().ok_or(CounterBuildError::TotalMismatch)?;
                if summary.bit_len != self.tree.root.summary.bit_len || summary.ones != self.tree.root.summary.ones {
                    return Err(CounterBuildError::TotalMismatch);
                }
                self.tree.root.summary = summary;
                CounterBuildStage::Complete
            }
            CounterBuildStage::Complete | CounterBuildStage::Failed => unreachable!("inactive builder"),
        };
        Ok(())
    }

    fn push(&mut self, frame: Frame) {
        assert!(self.stack.len() < self.stack.capacity(), "preallocated counter traversal stack");
        self.stack.push(frame);
        self.work.stack_pushes += 1;
        self.work.peak_stack = self.work.peak_stack.max(self.stack.len());
    }

    pub fn finish(self) -> Result<CounterTree, CounterBuildError> {
        if self.stage == CounterBuildStage::Failed { return Err(CounterBuildError::Failed); }
        if !self.complete() { return Err(CounterBuildError::Incomplete); }
        Ok(self.tree)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::verify_counter;

    fn check(counts: Vec<usize>, width: u32, budget: usize) {
        let original = CounterTree::build(&counts, width).unwrap();
        let words = original.packed_words();
        let mut builder = CounterBuilder::new(counts.clone(), counts.iter().sum(), width).unwrap();
        let exact = counts.len() + 5 * words + 2;
        assert_eq!(builder.successful_steps(), Some(exact));
        assert_eq!(builder.work(), CounterBuildWork::default());
        assert_eq!(builder.heap_bytes(), counts.capacity() * std::mem::size_of::<usize>());
        let mut stage_mask = 0usize;
        while !builder.complete() {
            stage_mask |= 1 << builder.stage() as usize;
            assert_eq!(builder.root(), None);
            assert_eq!(builder.advance(0), Ok(0));
            let old = builder.work();
            let used = builder.advance(budget).unwrap();
            let work = builder.work();
            assert!(used <= budget);
            assert_eq!(work.steps - old.steps, used);
            assert!(work.leaf_hashes + work.branch_hashes - old.leaf_hashes - old.branch_hashes <= used);
        }
        let work = builder.work();
        assert_eq!(work.steps, exact);
        assert_eq!(work.counter_reads, counts.len());
        assert_eq!(work.marker_writes, counts.len() + 1);
        assert_eq!(work.initialized_words, words);
        assert_eq!(work.tree_visits, 4 * words - 3);
        assert_eq!(work.stack_pushes, 2 * words - 1);
        assert_eq!(work.allocations, 3);
        assert!(work.peak_stack <= (usize::BITS - (words - 1).leading_zeros()) as usize + 1);
        assert_eq!(builder.advance(1), Ok(0));
        assert_eq!(builder.root(), Some(original.root()));
        if budget == 1 { assert_eq!(stage_mask, (1 << CounterBuildStage::Complete as usize) - 1); }
        let built = builder.finish().unwrap();
        assert_eq!(built.root(), original.root());
        assert_eq!(built.work(), original.work());
        assert_eq!(built.heap_bytes(), original.heap_bytes());
        for (i, &count) in counts.iter().enumerate() {
            let opened = built.open_counter(i).unwrap();
            assert_eq!(opened, original.open_counter(i).unwrap());
            assert!(verify_counter(built.root(), i, count, &opened.1));
        }
    }

    #[test]
    fn every_paused_counter_stage_preserves_exact_roots_paths_and_step_budgets() {
        for len in 0..=5 {
            for mut value in 0..3usize.pow(len) {
                let counts: Vec<_> = (0..len).map(|_| { let next = value % 3; value /= 3; next }).collect();
                for width in [1, 3, 7, 64] { check(counts.clone(), width, 1); }
            }
        }
        for counts in [vec![4096, 0, 1, 257, 1024], vec![0; 259], vec![1; 257],
            (0..257).map(|i| i * 23 % 71).collect()] {
            for width in [1, 7, 31, 63, 64] {
                for budget in [1, 2, 7, 1000] { check(counts.clone(), width, budget); }
            }
        }
    }

    #[test]
    fn declared_total_mismatches_and_overflow_never_publish_a_partial_root() {
        for (counts, total) in [(vec![], 1), (vec![2], 0), (vec![2], 3), (vec![usize::MAX], 0), (vec![0, 0], 1)] {
            let mut builder = CounterBuilder::new(counts, total, 7).unwrap();
            let mut failed = false;
            while !failed {
                assert!(!builder.complete());
                assert_eq!(builder.root(), None);
                failed = builder.advance(1).is_err();
            }
            assert_eq!(builder.stage(), CounterBuildStage::Failed);
            assert_eq!(builder.root(), None);
            assert_eq!(builder.advance(0), Err(CounterBuildError::Failed));
            assert_eq!(builder.finish().unwrap_err(), CounterBuildError::Failed);
        }
        assert_eq!(CounterBuilder::new(vec![1], usize::MAX, 64).unwrap_err(), CounterBuildError::Counter(Error::SizeOverflow));
        assert_eq!(CounterBuilder::new(vec![], 0, 0).unwrap_err(), CounterBuildError::Counter(Error::InvalidBlockWidth));
        assert_eq!(CounterBuilder::new(vec![], 0, 65).unwrap_err(), CounterBuildError::Counter(Error::InvalidBlockWidth));
        assert_eq!(CounterBuilder::new(vec![1], 1, 1).unwrap().finish().unwrap_err(), CounterBuildError::Incomplete);
    }
}
