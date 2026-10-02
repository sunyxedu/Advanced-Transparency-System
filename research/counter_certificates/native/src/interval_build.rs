use std::ops::AddAssign;
use crate::{ArchiveError, BatchEntry, BucketSeed, CounterBuilder, CounterTree, Hash, Header,
    Interval, branch_root, bucket_count, join_groups};
use crate::archive::{BornAt, Node, Record};
use crate::protocol::{Batch, batch_branch, batch_leaf, empty_batch};
use crate::segments::Segments;

/// Sufficient per-record model-step budget for the entire interval job,
/// including birth-reference copies. Allocation/free latency is not bounded.
pub const INTERVAL_STEP_FACTOR: usize = 192;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum IntervalBuildStage {
    ReserveMerge, Merge, ReserveCounts, ZeroCounts, ReserveBirths, FillCounters,
    StartCounter, Counters, FinishCounter, InitBatch, ReserveBatchHashes,
    ReserveBatchStack, BatchWalk, FinishBatch, BirthNext, BirthCopy, Header,
    Chronicle, Complete, Failed,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct IntervalBuildWork {
    pub steps: usize,
    pub allocations: usize,
    pub merged_keys: usize,
    pub group_joins: usize,
    pub initialized_counters: usize,
    pub bucket_additions: usize,
    pub counter_steps: usize,
    pub counter_hashes: usize,
    pub batch_leaf_hashes: usize,
    pub batch_branch_hashes: usize,
    pub batch_empty_hashes: usize,
    pub birth_visits: usize,
    pub birth_reference_copies: usize,
    pub birth_buffer_growths: usize,
    pub header_hashes: usize,
    pub chronicle_hashes: usize,
}

impl AddAssign for IntervalBuildWork {
    fn add_assign(&mut self, other: Self) {
        self.steps += other.steps;
        self.allocations += other.allocations;
        self.merged_keys += other.merged_keys;
        self.group_joins += other.group_joins;
        self.initialized_counters += other.initialized_counters;
        self.bucket_additions += other.bucket_additions;
        self.counter_steps += other.counter_steps;
        self.counter_hashes += other.counter_hashes;
        self.batch_leaf_hashes += other.batch_leaf_hashes;
        self.batch_branch_hashes += other.batch_branch_hashes;
        self.batch_empty_hashes += other.batch_empty_hashes;
        self.birth_visits += other.birth_visits;
        self.birth_reference_copies += other.birth_reference_copies;
        self.birth_buffer_growths += other.birth_buffer_growths;
        self.header_hashes += other.header_hashes;
        self.chronicle_hashes += other.chronicle_hashes;
    }
}

impl IntervalBuildWork {
    pub fn index_hashes(self) -> usize {
        self.group_joins + self.counter_hashes + self.batch_leaf_hashes + self.batch_branch_hashes
            + self.batch_empty_hashes + self.header_hashes + self.chronicle_hashes
    }
}

#[derive(Clone, Copy, Debug)]
struct Frame { lo: usize, hi: usize, phase: u8 }

#[derive(Debug)]
pub(crate) struct IntervalProduct { pub entries: Vec<BatchEntry>, pub node: Node, pub work: IntervalBuildWork }

/// Child runs must come from semantically checked children. Construction
/// validates their order, interval bounds and total counts incrementally; it
/// does not independently authenticate the caller's child roots. Birth lists
/// remain readable until a growing buffer is atomically replaced.
#[derive(Debug)]
pub(crate) struct IntervalJob {
    context: Hash,
    interval: Interval,
    child_roots: [Hash; 2],
    child_intervals: (Interval, Interval),
    seed: BucketSeed,
    left: Vec<BatchEntry>,
    right: Vec<BatchEntry>,
    a: usize,
    b: usize,
    child_totals: [usize; 2],
    entries: Vec<BatchEntry>,
    births: usize,
    buckets: usize,
    counts: Vec<usize>,
    cursor: usize,
    counter_job: Option<CounterBuilder>,
    counters: Option<CounterTree>,
    batch: Batch,
    stack: Vec<Frame>,
    pending_refs: Option<Vec<BornAt>>,
    copy_at: usize,
    header: Option<Header>,
    header_hash: Hash,
    root: Hash,
    stage: IntervalBuildStage,
    work: IntervalBuildWork,
}

fn reserve_fits<T>(count: usize) -> Result<(), ArchiveError> {
    count.checked_mul(std::mem::size_of::<T>()).filter(|&bytes| bytes <= isize::MAX as usize)
        .map(|_| ()).ok_or(ArchiveError::SizeOverflow)
}

impl IntervalJob {
    pub fn new(context: Hash, interval: Interval, left: Vec<BatchEntry>, right: Vec<BatchEntry>,
        child_roots: [Hash; 2], seed: BucketSeed) -> Result<Self, ArchiveError> {
        let children = interval.children().ok_or(ArchiveError::InvalidInterval)?;
        let half = children.1.start - children.0.start;
        if left.is_empty() || right.is_empty() || left.len() > half || right.len() > half { return Err(ArchiveError::Invariant); }
        reserve_fits::<BatchEntry>(left.len().checked_add(right.len()).ok_or(ArchiveError::SizeOverflow)?)?;
        Ok(Self { context, interval, child_roots, child_intervals: children, seed, left, right,
            a: 0, b: 0, child_totals: [0; 2], entries: Vec::new(), births: 0, buckets: 0,
            counts: Vec::new(), cursor: 0, counter_job: None, counters: None,
            batch: Batch { entries: Vec::new(), hashes: Vec::new(), root: [0; 32] }, stack: Vec::new(),
            pending_refs: None, copy_at: 0, header: None, header_hash: [0; 32], root: [0; 32],
            stage: IntervalBuildStage::ReserveMerge, work: IntervalBuildWork::default() })
    }

    pub fn stage(&self) -> IntervalBuildStage { self.stage }
    pub fn interval(&self) -> Interval { self.interval }
    pub fn seed(&self) -> BucketSeed { self.seed }
    pub fn complete(&self) -> bool { self.stage() == IntervalBuildStage::Complete }
    pub fn work(&self) -> IntervalBuildWork { self.work }
    pub fn root(&self) -> Option<Hash> { self.complete().then_some(self.root) }
    pub fn heap_bytes(&self) -> usize {
        (self.left.capacity() + self.right.capacity() + self.entries.capacity() + self.batch.entries.capacity()) * std::mem::size_of::<BatchEntry>()
            + self.counts.capacity() * std::mem::size_of::<usize>()
            + self.counter_job.as_ref().map_or(0, CounterBuilder::heap_bytes)
            + self.counters.as_ref().map_or(0, CounterTree::heap_bytes)
            + self.batch.hashes.capacity() * std::mem::size_of::<Hash>()
            + self.stack.capacity() * std::mem::size_of::<Frame>()
            + self.pending_refs.as_ref().map_or(0, |refs| refs.capacity() * std::mem::size_of::<BornAt>())
    }

    fn consume(&mut self, right: bool) -> Result<BatchEntry, ArchiveError> {
        let (input, at, interval) = if right { (&self.right, &mut self.b, self.child_intervals.1) }
            else { (&self.left, &mut self.a, self.child_intervals.0) };
        let entry = input[*at];
        if (*at != 0 && input[*at - 1].key >= entry.key)
            || !entry.group.birth().is_some_and(|birth| interval.contains(birth)) { return Err(ArchiveError::Invariant); }
        let total = &mut self.child_totals[usize::from(right)];
        *total = total.checked_add(entry.group.count).ok_or(ArchiveError::SizeOverflow)?;
        if *total > 1usize << interval.height { return Err(ArchiveError::Invariant); }
        *at += 1;
        Ok(entry)
    }

    pub fn advance(&mut self, records: &mut Segments<Record>, budget: usize) -> Result<usize, ArchiveError> {
        if self.stage == IntervalBuildStage::Failed { return Err(ArchiveError::Failed); }
        let mut used = 0;
        while used < budget && !self.complete() {
            used += 1;
            self.work.steps += 1;
            if let Err(error) = self.step(records) { self.stage = IntervalBuildStage::Failed; return Err(error); }
        }
        Ok(used)
    }

    fn step(&mut self, records: &mut Segments<Record>) -> Result<(), ArchiveError> {
        use IntervalBuildStage as S;
        self.stage = match self.stage {
            S::ReserveMerge => {
                self.entries = Vec::with_capacity(self.left.len() + self.right.len());
                self.work.allocations += 1;
                S::Merge
            }
            S::Merge => {
                let entry = if self.b == self.right.len() || (self.a < self.left.len() && self.left[self.a].key < self.right[self.b].key) {
                    self.consume(false)?
                } else if self.a == self.left.len() || self.right[self.b].key < self.left[self.a].key {
                    self.consume(true)?
                } else {
                    let a = self.consume(false)?;
                    let b = self.consume(true)?;
                    let group = join_groups(&self.context, &a.key, a.group, b.group)?;
                    if group.birth() != Some(self.interval) { return Err(ArchiveError::Invariant); }
                    self.births += 1;
                    self.work.group_joins += 1;
                    BatchEntry { key: a.key, group }
                };
                self.entries.push(entry);
                self.work.merged_keys += 1;
                if self.a == self.left.len() && self.b == self.right.len() {
                    let half = 1usize << (self.interval.height - 1);
                    if self.child_totals != [half, half] { return Err(ArchiveError::Invariant); }
                    self.left = Vec::new(); self.right = Vec::new();
                    S::ReserveCounts
                } else { S::Merge }
            }
            S::ReserveCounts => {
                self.buckets = bucket_count(self.entries.len()).ok_or(ArchiveError::SizeOverflow)?;
                reserve_fits::<usize>(self.buckets)?;
                self.counts = Vec::with_capacity(self.buckets);
                self.work.allocations += 1;
                S::ZeroCounts
            }
            S::ZeroCounts => {
                self.counts.push(0);
                self.work.initialized_counters += 1;
                if self.counts.len() == self.buckets { S::ReserveBirths } else { S::ZeroCounts }
            }
            S::ReserveBirths => {
                reserve_fits::<BatchEntry>(self.births)?;
                self.batch.entries = Vec::with_capacity(self.births);
                self.work.allocations += usize::from(self.births != 0);
                self.cursor = 0;
                S::FillCounters
            }
            S::FillCounters => {
                let entry = self.entries[self.cursor];
                let bucket = self.seed.bucket(&entry.key, self.buckets).ok_or(ArchiveError::Invariant)?;
                self.counts[bucket] = self.counts[bucket].checked_add(entry.group.count).ok_or(ArchiveError::SizeOverflow)?;
                if entry.group.birth() == Some(self.interval) { self.batch.entries.push(entry); }
                self.cursor += 1;
                self.work.bucket_additions += 1;
                if self.cursor == self.entries.len() {
                    if self.batch.entries.len() != self.births { return Err(ArchiveError::Invariant); }
                    S::StartCounter
                } else { S::FillCounters }
            }
            S::StartCounter => {
                let end = self.interval.end().ok_or(ArchiveError::InvalidInterval)?;
                self.counter_job = Some(CounterBuilder::new(std::mem::take(&mut self.counts), end - self.interval.start,
                    usize::BITS - end.leading_zeros())?);
                S::Counters
            }
            S::Counters => {
                let builder = self.counter_job.as_mut().ok_or(ArchiveError::Invariant)?;
                let before = builder.work();
                if builder.advance(1)? != 1 { return Err(ArchiveError::Invariant); }
                let after = builder.work();
                self.work.counter_steps += 1;
                self.work.counter_hashes += after.leaf_hashes + after.branch_hashes - before.leaf_hashes - before.branch_hashes;
                self.work.allocations += after.allocations - before.allocations;
                if builder.complete() { S::FinishCounter } else { S::Counters }
            }
            S::FinishCounter => {
                self.counters = Some(self.counter_job.take().ok_or(ArchiveError::Invariant)?.finish()?);
                S::InitBatch
            }
            S::InitBatch => {
                self.batch.root = empty_batch(&self.context, self.interval);
                self.work.batch_empty_hashes += 1;
                S::ReserveBatchHashes
            }
            S::ReserveBatchHashes => {
                let count = self.births.checked_mul(2).ok_or(ArchiveError::SizeOverflow)?.saturating_sub(1);
                reserve_fits::<Hash>(count)?;
                self.batch.hashes = Vec::with_capacity(count);
                self.work.allocations += usize::from(count != 0);
                S::ReserveBatchStack
            }
            S::ReserveBatchStack => {
                if self.births == 0 { S::FinishBatch } else {
                    let height = usize::BITS - (self.births - 1).leading_zeros();
                    self.stack = Vec::with_capacity(height as usize + 1);
                    self.work.allocations += 1;
                    self.stack.push(Frame { lo: 0, hi: self.births, phase: 0 });
                    S::BatchWalk
                }
            }
            S::BatchWalk => {
                let index = self.stack.len() - 1;
                let frame = self.stack[index];
                if frame.hi - frame.lo == 1 {
                    self.batch.hashes.push(batch_leaf(&self.context, self.interval, self.batch.entries[frame.lo]));
                    self.work.batch_leaf_hashes += 1;
                    self.stack.pop();
                } else {
                    let mid = frame.lo + (frame.hi - frame.lo) / 2;
                    match frame.phase {
                        0 | 1 => {
                            self.stack[index].phase += 1;
                            if self.stack.len() == self.stack.capacity() { return Err(ArchiveError::Invariant); }
                            self.stack.push(if frame.phase == 0 { Frame { lo: frame.lo, hi: mid, phase: 0 } }
                                else { Frame { lo: mid, hi: frame.hi, phase: 0 } });
                        }
                        2 => {
                            let end = self.batch.hashes.len();
                            let left = end - 2 * (frame.hi - mid);
                            let right = end - 1;
                            self.batch.hashes.push(batch_branch(&self.context, self.interval, self.batch.hashes[left], self.batch.hashes[right]));
                            self.work.batch_branch_hashes += 1;
                            self.stack.pop();
                        }
                        _ => return Err(ArchiveError::Invariant),
                    }
                }
                if self.stack.is_empty() { S::FinishBatch } else { S::BatchWalk }
            }
            S::FinishBatch => {
                if self.batch.hashes.len() != (2 * self.births).saturating_sub(1) { return Err(ArchiveError::Invariant); }
                if let Some(&root) = self.batch.hashes.last() { self.batch.root = root; }
                self.stack = Vec::new();
                self.cursor = 0;
                S::BirthNext
            }
            S::BirthNext => {
                if self.cursor == self.births { S::Header } else {
                    let entry = self.batch.entries[self.cursor];
                    let refs = &mut records.get_mut(entry.group.first).ok_or(ArchiveError::Invariant)?.born;
                    if refs.last().is_some_and(|reference| reference.height >= self.interval.height)
                        || refs.len().checked_add(2).is_none_or(|count| count > entry.group.count) { return Err(ArchiveError::Invariant); }
                    self.work.birth_visits += 1;
                    if refs.len() < refs.capacity() {
                        refs.push(BornAt { height: self.interval.height, index: self.cursor });
                        self.cursor += 1;
                        S::BirthNext
                    } else {
                        let capacity = refs.len().checked_mul(2).ok_or(ArchiveError::SizeOverflow)?.max(1);
                        reserve_fits::<BornAt>(capacity)?;
                        self.pending_refs = Some(Vec::with_capacity(capacity));
                        self.copy_at = 0;
                        self.work.allocations += 1;
                        self.work.birth_buffer_growths += 1;
                        S::BirthCopy
                    }
                }
            }
            S::BirthCopy => {
                let first = self.batch.entries[self.cursor].group.first;
                let refs = &mut records.get_mut(first).ok_or(ArchiveError::Invariant)?.born;
                if self.copy_at < refs.len() {
                    self.pending_refs.as_mut().ok_or(ArchiveError::Invariant)?.push(refs[self.copy_at]);
                    self.copy_at += 1;
                    self.work.birth_reference_copies += 1;
                    S::BirthCopy
                } else {
                    let mut next = self.pending_refs.take().ok_or(ArchiveError::Invariant)?;
                    next.push(BornAt { height: self.interval.height, index: self.cursor });
                    *refs = next;
                    self.cursor += 1;
                    S::BirthNext
                }
            }
            S::Header => {
                let header = Header { distinct: self.entries.len(), seed: self.seed,
                    counters: self.counters.as_ref().ok_or(ArchiveError::Invariant)?.root(), births: self.births, batch: self.batch.root };
                if !header.valid(self.interval) { return Err(ArchiveError::Invariant); }
                self.header_hash = header.hash(&self.context, self.interval);
                self.header = Some(header);
                self.work.header_hashes += 1;
                S::Chronicle
            }
            S::Chronicle => {
                self.root = branch_root(&self.context, self.interval, self.header_hash, self.child_roots);
                self.work.chronicle_hashes += 1;
                S::Complete
            }
            S::Complete | S::Failed => unreachable!("inactive interval builder"),
        };
        Ok(())
    }

    pub fn finish(self) -> Result<IntervalProduct, ArchiveError> {
        if !self.complete() { return Err(if self.stage == IntervalBuildStage::Failed { ArchiveError::Failed } else { ArchiveError::Invariant }); }
        Ok(IntervalProduct { entries: self.entries, node: Node { header: self.header.ok_or(ArchiveError::Invariant)?,
            header_hash: self.header_hash, root: self.root, counters: self.counters.ok_or(ArchiveError::Invariant)?, batch: self.batch }, work: self.work })
    }
}
