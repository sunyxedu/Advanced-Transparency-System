//! Current-run reconstruction of the existing Compact interval commitment.
use crate::{ArchiveError, BucketSeed, CompactContext, CompactHeader, CompactWork, Hash, Interval,
    SharedLabel, SmallCatalogEntry, WideCounterRoot, WideCounterRootBuilder,
    COMPACT_INTERVAL_STEP_FACTOR, join_groups, shared_branch, small_catalog_digest};
use crate::compact_protocol::{compact_batch_leaf, compact_batch_branch};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CompactRootStage {
    ReserveMerge, Merge, SelectForm, ReserveCounts, ZeroCounts, ReserveBirths,
    FillCounters, StartCounter, Counters, FinishCounter, ReserveBatchStack,
    BatchWalk, FinishBatch, Header, Chronicle, Complete, Failed,
}
#[derive(Debug)]
pub struct CompactRootProduct { pub entries: Vec<SmallCatalogEntry>, pub root: Hash, pub work: CompactWork }
#[derive(Clone, Copy, Debug)]
struct Frame { lo: usize, hi: usize, phase: u8, left: Hash }
impl Frame { fn new(lo: usize, hi: usize) -> Self { Self { lo, hi, phase: 0, left: [0; 32] } } }

/// Child roots and summaries must come from independent source reconstruction.
/// This checks their local ordering/geometry, but does not reauthenticate them.
/// No historical events, directory, counter proofs or batch proofs are retained.
#[derive(Debug)]
pub struct CompactRootIntervalBuilder {
    context: CompactContext, interval: Interval, children: [Hash; 2], seed: Option<BucketSeed>,
    left: Vec<SmallCatalogEntry>, right: Vec<SmallCatalogEntry>, a: usize, b: usize,
    previous: [Option<Hash>; 2], totals: [usize; 2], entries: Vec<SmallCatalogEntry>, births: usize,
    cursor: usize, counts: Vec<usize>, counter_job: Option<WideCounterRootBuilder>, counters: Option<WideCounterRoot>,
    birth_indices: Vec<usize>, stack: Vec<Frame>, result: Option<Hash>, header: Hash, root: Hash,
    stage: CompactRootStage, work: CompactWork,
}
fn capacity<T>(count: usize) -> Result<(), ArchiveError> {
    count.checked_mul(std::mem::size_of::<T>()).filter(|&bytes| bytes <= isize::MAX as usize)
        .ok_or(ArchiveError::SizeOverflow).map(|_| ())
}
fn large_preview(left: &[SmallCatalogEntry], right: &[SmallCatalogEntry], limit: usize) -> (bool, usize) {
    let (mut a, mut b, mut distinct, mut reads) = (0, 0, 0, 0);
    while a < left.len() || b < right.len() {
        let x = left.get(a).map(|entry| { reads += 1; entry.key });
        let y = right.get(b).map(|entry| { reads += 1; entry.key });
        match (x, y) {
            (Some(x), Some(y)) => match x.cmp(&y) {
                std::cmp::Ordering::Less => a += 1,
                std::cmp::Ordering::Greater => b += 1,
                std::cmp::Ordering::Equal => { a += 1; b += 1; }
            },
            (Some(_), None) => a += 1, (None, Some(_)) => b += 1, _ => unreachable!(),
        }
        distinct += 1; if distinct > limit { return (true, reads); }
    }
    (false, reads)
}
impl CompactRootIntervalBuilder {
    pub fn new(context: CompactContext, interval: Interval, left: Vec<SmallCatalogEntry>, right: Vec<SmallCatalogEntry>,
        children: [Hash; 2], sample: &mut impl FnMut(Interval) -> BucketSeed) -> Result<Self, ArchiveError> {
        let (a, b) = interval.children().ok_or(ArchiveError::InvalidInterval)?; let half = b.start - a.start;
        if left.is_empty() || right.is_empty() || left.len() > half || right.len() > half { return Err(ArchiveError::Invariant); }
        capacity::<SmallCatalogEntry>(left.len().checked_add(right.len()).ok_or(ArchiveError::SizeOverflow)?)?;
        let (large, reads) = large_preview(&left, &right, usize::from(context.small().max_keys()));
        let seed = large.then(|| sample(interval));
        let mut job = Self { context, interval, children, seed, left, right, a: 0, b: 0, previous: [None; 2], totals: [0; 2],
            entries: Vec::new(), births: 0, cursor: 0, counts: Vec::new(), counter_job: None, counters: None,
            birth_indices: Vec::new(), stack: Vec::new(), result: None, header: [0; 32], root: [0; 32],
            stage: CompactRootStage::ReserveMerge,
            work: CompactWork { seed_requests: usize::from(large), seed_preview_reads: reads, ..Default::default() } };
        job.work.peak_job_bytes = job.heap_bytes(); Ok(job)
    }
    pub fn interval(&self) -> Interval { self.interval }
    pub fn seed(&self) -> Option<BucketSeed> { self.seed }
    pub fn work(&self) -> CompactWork { self.work }
    pub fn stage(&self) -> CompactRootStage { self.stage }
    pub fn complete(&self) -> bool { self.stage == CompactRootStage::Complete }
    pub fn root(&self) -> Option<Hash> { self.complete().then_some(self.root) }
    pub fn live_entries(&self) -> usize { self.left.len() + self.right.len() + self.entries.len() }
    pub fn entry_capacity(&self) -> usize { self.left.capacity() + self.right.capacity() + self.entries.capacity() }
    pub fn heap_bytes(&self) -> usize {
        self.entry_capacity() * std::mem::size_of::<SmallCatalogEntry>()
            + (self.counts.capacity() + self.birth_indices.capacity()) * std::mem::size_of::<usize>()
            + self.stack.capacity() * std::mem::size_of::<Frame>()
            + self.counter_job.as_ref().map_or(0, WideCounterRootBuilder::heap_bytes)
    }
    fn consume(&mut self, right: bool) -> Result<SmallCatalogEntry, ArchiveError> {
        let side = usize::from(right);
        let (input, at) = if right { (&self.right, &mut self.b) } else { (&self.left, &mut self.a) };
        let entry = input[*at]; let (a, b) = self.interval.children().ok_or(ArchiveError::Invariant)?;
        let child = if right { b } else { a };
        if self.previous[side].is_some_and(|prior| prior >= entry.key)
            || !entry.group.birth().is_some_and(|birth| child.contains(birth)) { return Err(ArchiveError::Invariant); }
        self.totals[side] = self.totals[side].checked_add(entry.group.count).ok_or(ArchiveError::SizeOverflow)?;
        if self.totals[side] > b.start - a.start { return Err(ArchiveError::Invariant); }
        self.previous[side] = Some(entry.key); *at += 1; Ok(entry)
    }
    pub fn advance(&mut self, budget: usize) -> Result<usize, ArchiveError> {
        if self.stage == CompactRootStage::Failed { return Err(ArchiveError::Failed); }
        let mut used = 0;
        while used < budget && !self.complete() {
            used += 1; self.work.job_steps += 1;
            if let Err(error) = self.step() { self.stage = CompactRootStage::Failed; return Err(error); }
            self.work.peak_job_bytes = self.work.peak_job_bytes.max(self.heap_bytes());
        }
        Ok(used)
    }
    fn step(&mut self) -> Result<(), ArchiveError> {
        use CompactRootStage as S;
        self.stage = match self.stage {
            S::ReserveMerge => {
                self.entries = Vec::with_capacity(self.left.len() + self.right.len()); self.work.job_allocations += 1; S::Merge
            }
            S::Merge => {
                let x = self.left.get(self.a).map(|e| { self.work.run_key_reads += 1; e.key });
                let y = self.right.get(self.b).map(|e| { self.work.run_key_reads += 1; e.key });
                let entry = match (x, y) {
                    (Some(x), Some(y)) => match x.cmp(&y) {
                        std::cmp::Ordering::Less => self.consume(false)?,
                        std::cmp::Ordering::Greater => self.consume(true)?,
                        std::cmp::Ordering::Equal => {
                            let left = self.consume(false)?; let right = self.consume(true)?;
                            let group = join_groups(&self.context.chronology().binding(), &x, left.group, right.group)?;
                            if group.birth() != Some(self.interval) { return Err(ArchiveError::Invariant); }
                            self.births += 1; self.work.group_joins += 1;
                            SmallCatalogEntry { key: x, group, last_record: right.last_record }
                        }
                    },
                    (Some(_), None) => self.consume(false)?, (None, Some(_)) => self.consume(true)?,
                    _ => return Err(ArchiveError::Invariant),
                };
                self.entries.push(entry); self.work.merged_keys += 1;
                if self.a == self.left.len() && self.b == self.right.len() {
                    let half = 1usize << (self.interval.height - 1);
                    if self.totals != [half, half] { return Err(ArchiveError::Invariant); }
                    self.left = Vec::new(); self.right = Vec::new(); S::SelectForm
                } else { S::Merge }
            }
            S::SelectForm => {
                let d = self.entries.len();
                if self.seed.is_some() != (d > usize::from(self.context.small().max_keys())) { return Err(ArchiveError::Invariant); }
                if d == 1 {
                    let group = self.entries[0].group; let end = self.interval.end().ok_or(ArchiveError::Invariant)?;
                    if group.count != end - self.interval.start || group.first != self.interval.start || group.last != end - 1 { return Err(ArchiveError::Invariant); }
                    self.root = group.hash; self.work.single_nodes += 1; S::Complete
                } else if self.interval.height == 1 {
                    if d != 2 { return Err(ArchiveError::Invariant); } S::Chronicle
                } else if self.seed.is_none() { S::Header } else { S::ReserveCounts }
            }
            S::ReserveCounts => {
                let r = self.context.buckets(self.entries.len()).ok_or(ArchiveError::SizeOverflow)?;
                capacity::<usize>(r)?; self.counts = Vec::with_capacity(r); self.work.job_allocations += 1; self.work.buckets = r; S::ZeroCounts
            }
            S::ZeroCounts => {
                self.counts.push(0); if self.counts.len() == self.work.buckets { S::ReserveBirths } else { S::ZeroCounts }
            }
            S::ReserveBirths => {
                capacity::<usize>(self.births)?; self.birth_indices = Vec::with_capacity(self.births);
                self.work.job_allocations += usize::from(self.births != 0); self.cursor = 0; S::FillCounters
            }
            S::FillCounters => {
                let entry = self.entries[self.cursor]; self.work.run_key_reads += 1;
                let bucket = self.seed.ok_or(ArchiveError::Invariant)?.bucket(&entry.key, self.counts.len()).ok_or(ArchiveError::Invariant)?;
                self.counts[bucket] = self.counts[bucket].checked_add(entry.group.count).ok_or(ArchiveError::SizeOverflow)?;
                if entry.group.birth() == Some(self.interval) { self.birth_indices.push(self.cursor); self.work.large_birth_entries += 1; }
                self.work.bucket_additions += 1; self.cursor += 1;
                if self.cursor == self.entries.len() {
                    if self.birth_indices.len() != self.births { return Err(ArchiveError::Invariant); } S::StartCounter
                } else { S::FillCounters }
            }
            S::StartCounter => {
                self.counter_job = Some(WideCounterRootBuilder::new(std::mem::take(&mut self.counts), 1usize << self.interval.height, 256)?); S::Counters
            }
            S::Counters => {
                let job = self.counter_job.as_mut().ok_or(ArchiveError::Invariant)?; let before = job.work();
                if job.advance(1)? != 1 { return Err(ArchiveError::Invariant); } let after = job.work();
                self.work.job_allocations += after.allocations - before.allocations;
                self.work.counter_markers += after.encoding.marker_writes - before.encoding.marker_writes;
                self.work.counter_hashes += after.encoding.hashes() - before.encoding.hashes();
                self.work.counter_hashed_bytes += after.encoding.hashed_bytes - before.encoding.hashed_bytes;
                self.work.counter_sha256_compressions += after.encoding.sha256_compressions - before.encoding.sha256_compressions;
                if job.complete() { S::FinishCounter } else { S::Counters }
            }
            S::FinishCounter => { self.counters = Some(self.counter_job.take().ok_or(ArchiveError::Invariant)?.finish()?); S::ReserveBatchStack }
            S::ReserveBatchStack => {
                if self.births == 0 { self.result = Some([0; 32]); S::FinishBatch }
                else {
                    let depth = usize::BITS - (self.births - 1).leading_zeros(); self.stack = Vec::with_capacity(depth as usize + 1);
                    self.work.job_allocations += 1; self.stack.push(Frame::new(0, self.births)); S::BatchWalk
                }
            }
            S::BatchWalk => {
                let index = self.stack.len() - 1; let frame = self.stack[index];
                if frame.hi - frame.lo == 1 {
                    let entry = self.entries[self.birth_indices[frame.lo]];
                    if entry.group.birth() != Some(self.interval) { return Err(ArchiveError::Invariant); }
                    self.work.batch_hashes += 1; self.result = Some(compact_batch_leaf(self.context, self.interval, entry)); self.stack.pop();
                } else {
                    let mid = frame.lo + (frame.hi - frame.lo) / 2;
                    match frame.phase {
                        0 => { self.stack[index].phase = 1; self.push(Frame::new(frame.lo, mid))?; }
                        1 => {
                            self.stack[index].left = self.result.take().ok_or(ArchiveError::Invariant)?;
                            self.stack[index].phase = 2; self.push(Frame::new(mid, frame.hi))?;
                        }
                        2 => {
                            let right = self.result.take().ok_or(ArchiveError::Invariant)?;
                            self.work.batch_hashes += 1;
                            self.result = Some(compact_batch_branch(self.context, self.interval, [frame.left, right])); self.stack.pop();
                        }
                        _ => return Err(ArchiveError::Invariant),
                    }
                }
                if self.stack.is_empty() { S::FinishBatch } else { S::BatchWalk }
            }
            S::FinishBatch => {
                if self.result.is_none() || self.work.batch_hashes != if self.births == 0 { 0 } else { 2 * self.births - 1 } { return Err(ArchiveError::Invariant); }
                self.stack = Vec::new(); self.birth_indices = Vec::new(); S::Header
            }
            S::Header => {
                self.header = if self.seed.is_none() {
                    small_catalog_digest(self.context.small(), self.interval, &self.entries).ok_or(ArchiveError::Invariant)?
                } else {
                    let header = CompactHeader { distinct: self.entries.len(), seed: self.seed.ok_or(ArchiveError::Invariant)?,
                        counters: self.counters.ok_or(ArchiveError::Invariant)?, births: self.births, batch: self.result.ok_or(ArchiveError::Invariant)? };
                    if !header.valid(self.context, self.interval) { return Err(ArchiveError::Invariant); } header.hash(self.context, self.interval)
                };
                self.work.header_hashes += 1; S::Chronicle
            }
            S::Chronicle => {
                self.root = shared_branch(self.context.chronology(), self.interval, SharedLabel::Indexed(self.header), self.children).ok_or(ArchiveError::Invariant)?;
                self.work.chronology_hashes += 1;
                if self.interval.height == 1 { self.work.pair_nodes += 1; }
                else if self.seed.is_none() { self.work.small_nodes += 1; } else { self.work.large_nodes += 1; } S::Complete
            }
            S::Complete | S::Failed => return Err(ArchiveError::Invariant),
        }; Ok(())
    }
    fn push(&mut self, frame: Frame) -> Result<(), ArchiveError> {
        if self.stack.len() == self.stack.capacity() { return Err(ArchiveError::Invariant); } self.stack.push(frame); Ok(())
    }
    pub fn finish(self) -> Result<CompactRootProduct, ArchiveError> {
        if self.stage == CompactRootStage::Failed { return Err(ArchiveError::Failed); }
        if !self.complete() || self.work.job_steps as u128 > COMPACT_INTERVAL_STEP_FACTOR as u128 * (1u128 << self.interval.height) { return Err(ArchiveError::Invariant); }
        Ok(CompactRootProduct { entries: self.entries, root: self.root, work: self.work })
    }
}

#[cfg(test)]
#[path = "compact_root_build_tests.rs"]
mod tests;
