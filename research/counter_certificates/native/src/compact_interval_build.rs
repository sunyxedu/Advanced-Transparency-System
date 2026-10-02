use super::*;
use crate::WideCounterBuilder;

/// Sufficient bound for every supported density and K, including initialization
/// and traversal steps. Allocator/free latency and final pool descriptors are
/// separate costs; each Small publication has at most K<=4 entries.
pub const COMPACT_INTERVAL_STEP_FACTOR: usize = 64;
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CompactIntervalStage {
    ReserveMerge, Merge, SelectForm, ReserveSmall, FillSmall, ReserveCounts, ZeroCounts,
    ReserveBirths, FillCounters, StartCounter, Counters, FinishCounter,
    ReserveBatchHashes, ReserveBatchStack, BatchWalk, FinishBatch, Header, Chronicle, Complete, Failed,
}
#[derive(Debug)]
pub(super) enum CompactNodeProduct {
    Terminal { kind: usize, root: Hash },
    Small { root: Hash, header: Hash, entries: Vec<SmallEntry> },
    Large(LargeNode),
}
#[derive(Debug)]
pub(super) struct CompactIntervalProduct {
    pub entries: Vec<RunEntry>, pub node: CompactNodeProduct, pub work: CompactWork,
}
#[derive(Clone, Copy, Debug)]
struct Frame { lo: usize, hi: usize, phase: u8, left: Hash }
impl Frame { fn new(lo: usize, hi: usize) -> Self { Self { lo, hi, phase: 0, left: [0; 32] } } }

/// Child inputs and roots must already be semantically checked. This builder
/// checks sorted keys, stable posting IDs, geometry and child totals as it goes;
/// it does not reauthenticate the contents of the supplied child commitments.
#[derive(Debug)]
pub(super) struct CompactIntervalJob {
    context: CompactContext, interval: Interval, children: [Hash; 2], seed: Option<BucketSeed>,
    left: Vec<RunEntry>, right: Vec<RunEntry>, a: usize, b: usize,
    previous: [Option<Hash>; 2], totals: [usize; 2], entries: Vec<RunEntry>, births: usize,
    kind: usize, cursor: usize, counts: Vec<usize>, counter_job: Option<WideCounterBuilder>,
    counters: Option<WideCounterTree>, batch: Batch, stack: Vec<Frame>, result: Option<Hash>,
    full: Vec<SmallCatalogEntry>, small: Vec<SmallEntry>, header: Hash, root: Hash,
    stage: CompactIntervalStage, work: CompactWork,
}
fn key(directory: &Directory, entry: RunEntry) -> Result<Hash, ArchiveError> {
    directory.at(entry.posting).map(|(key, _)| key).ok_or(ArchiveError::Invariant)
}
fn large_preview(left: &[RunEntry], right: &[RunEntry], directory: &Directory, limit: usize) -> Result<(bool, usize), ArchiveError> {
    let (mut a, mut b, mut distinct, mut reads) = (0, 0, 0, 0);
    while a < left.len() || b < right.len() {
        let x = if a < left.len() { reads += 1; Some(key(directory, left[a])?) } else { None };
        let y = if b < right.len() { reads += 1; Some(key(directory, right[b])?) } else { None };
        match (x, y) {
            (Some(x), Some(y)) => match x.cmp(&y) {
                std::cmp::Ordering::Less => a += 1,
                std::cmp::Ordering::Greater => b += 1,
                std::cmp::Ordering::Equal => { a += 1; b += 1; }
            },
            (Some(_), None) => a += 1,
            (None, Some(_)) => b += 1,
            _ => return Err(ArchiveError::Invariant),
        }
        distinct += 1; if distinct > limit { return Ok((true, reads)); }
    }
    Ok((false, reads))
}
impl CompactIntervalJob {
    pub fn new(context: CompactContext, interval: Interval, left: Vec<RunEntry>, right: Vec<RunEntry>,
        children: [Hash; 2], directory: &Directory, sample: &mut impl FnMut(Interval) -> BucketSeed) -> Result<Self, ArchiveError> {
        let (a, b) = interval.children().ok_or(ArchiveError::InvalidInterval)?; let half = b.start - a.start;
        if left.is_empty() || right.is_empty() || left.len() > half || right.len() > half { return Err(ArchiveError::Invariant); }
        capacity::<RunEntry>(left.len().checked_add(right.len()).ok_or(ArchiveError::SizeOverflow)?)?;
        let (large, reads) = large_preview(&left, &right, directory, usize::from(context.small().max_keys()))?;
        let seed = large.then(|| sample(interval));
        let mut job = Self { context, interval, children, seed, left, right, a: 0, b: 0, previous: [None; 2], totals: [0; 2],
            entries: Vec::new(), births: 0, kind: SINGLE, cursor: 0, counts: Vec::new(), counter_job: None, counters: None,
            batch: Batch { entries: Vec::new(), hashes: Vec::new() }, stack: Vec::new(), result: None,
            full: Vec::new(), small: Vec::new(), header: [0; 32], root: [0; 32], stage: CompactIntervalStage::ReserveMerge,
            work: CompactWork { seed_requests: usize::from(large), seed_preview_reads: reads, ..Default::default() } };
        job.work.peak_job_bytes = job.heap_bytes(); Ok(job)
    }
    pub fn interval(&self) -> Interval { self.interval }
    pub fn seed(&self) -> Option<BucketSeed> { self.seed }
    pub fn work(&self) -> CompactWork { self.work }
    pub fn stage(&self) -> CompactIntervalStage { self.stage }
    pub fn complete(&self) -> bool { self.stage() == CompactIntervalStage::Complete }
    pub fn root(&self) -> Option<Hash> { self.complete().then_some(self.root) }
    pub fn heap_bytes(&self) -> usize {
        (self.left.capacity() + self.right.capacity() + self.entries.capacity()) * std::mem::size_of::<RunEntry>()
            + self.counts.capacity() * std::mem::size_of::<usize>() + self.batch.heap_bytes()
            + self.stack.capacity() * std::mem::size_of::<Frame>()
            + self.full.capacity() * std::mem::size_of::<SmallCatalogEntry>()
            + self.small.capacity() * std::mem::size_of::<SmallEntry>()
            + self.counter_job.as_ref().map_or(0, WideCounterBuilder::heap_bytes)
            + self.counters.as_ref().map_or(0, WideCounterTree::heap_bytes)
    }
    fn consume(&mut self, right: bool, exact_key: Hash) -> Result<RunEntry, ArchiveError> {
        let side = usize::from(right);
        let (input, at) = if right { (&self.right, &mut self.b) } else { (&self.left, &mut self.a) };
        let entry = input[*at]; let (a, b) = self.interval.children().ok_or(ArchiveError::InvalidInterval)?;
        let child = if right { b } else { a };
        if self.previous[side].is_some_and(|previous| previous >= exact_key)
            || !entry.group.birth().is_some_and(|birth| child.contains(birth)) { return Err(ArchiveError::Invariant); }
        self.totals[side] = self.totals[side].checked_add(entry.group.count).ok_or(ArchiveError::SizeOverflow)?;
        if self.totals[side] > b.start - a.start { return Err(ArchiveError::Invariant); }
        self.previous[side] = Some(exact_key); *at += 1; Ok(entry)
    }
    pub fn advance(&mut self, events: &Segments<Event>, directory: &Directory, budget: usize) -> Result<usize, ArchiveError> {
        if self.stage == CompactIntervalStage::Failed { return Err(ArchiveError::Failed); }
        let mut used = 0;
        while used < budget && !self.complete() {
            used += 1; self.work.job_steps += 1;
            if let Err(error) = self.step(events, directory) { self.stage = CompactIntervalStage::Failed; return Err(error); }
            self.work.peak_job_bytes = self.work.peak_job_bytes.max(self.heap_bytes());
        }
        Ok(used)
    }
    fn step(&mut self, events: &Segments<Event>, directory: &Directory) -> Result<(), ArchiveError> {
        use CompactIntervalStage as S;
        self.stage = match self.stage {
            S::ReserveMerge => {
                self.entries = Vec::with_capacity(self.left.len() + self.right.len()); self.work.job_allocations += 1; S::Merge
            }
            S::Merge => {
                let x = if self.a < self.left.len() { self.work.run_key_reads += 1; Some(key(directory, self.left[self.a])?) } else { None };
                let y = if self.b < self.right.len() { self.work.run_key_reads += 1; Some(key(directory, self.right[self.b])?) } else { None };
                let entry = match (x, y) {
                    (Some(x), Some(y)) => match x.cmp(&y) {
                        std::cmp::Ordering::Less => self.consume(false, x)?,
                        std::cmp::Ordering::Greater => self.consume(true, y)?,
                        std::cmp::Ordering::Equal => {
                            let left = self.consume(false, x)?; let right = self.consume(true, y)?;
                            if left.posting != right.posting { return Err(ArchiveError::Invariant); }
                            let group = join_groups(&self.context.chronology().binding(), &x, left.group, right.group)?;
                            if group.birth() != Some(self.interval) { return Err(ArchiveError::Invariant); }
                            self.births += 1; self.work.group_joins += 1; RunEntry { group, posting: left.posting }
                        }
                    },
                    (Some(x), None) => self.consume(false, x)?,
                    (None, Some(y)) => self.consume(true, y)?,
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
                    self.kind = SINGLE; self.root = group.hash; self.work.single_nodes += 1; S::Complete
                } else if self.interval.height == 1 {
                    if d != 2 { return Err(ArchiveError::Invariant); }
                    self.kind = PAIR; S::Chronicle
                } else if self.seed.is_none() { self.kind = SMALL; S::ReserveSmall }
                else { self.kind = LARGE; S::ReserveCounts }
            }
            S::ReserveSmall => {
                self.small = Vec::with_capacity(self.entries.len()); self.full = Vec::with_capacity(self.entries.len());
                self.work.job_allocations += 2; self.cursor = 0; S::FillSmall
            }
            S::FillSmall => {
                let entry = self.entries[self.cursor]; let key = key(directory, entry)?; self.work.run_key_reads += 1;
                let event = events.get(entry.group.last).ok_or(ArchiveError::Invariant)?; self.work.source_event_reads += 1;
                if event.key != key { return Err(ArchiveError::Invariant); }
                self.full.push(SmallCatalogEntry { key, group: entry.group, last_record: event.record });
                self.small.push(SmallEntry { posting: entry.posting, hash: entry.group.hash }); self.cursor += 1;
                if self.cursor == self.entries.len() { S::Header } else { S::FillSmall }
            }
            S::ReserveCounts => {
                let buckets = self.context.buckets(self.entries.len()).ok_or(ArchiveError::SizeOverflow)?;
                capacity::<usize>(buckets)?; self.counts = Vec::with_capacity(buckets);
                self.work.job_allocations += 1; self.work.buckets = buckets; S::ZeroCounts
            }
            S::ZeroCounts => {
                self.counts.push(0); if self.counts.len() == self.work.buckets { S::ReserveBirths } else { S::ZeroCounts }
            }
            S::ReserveBirths => {
                capacity::<Group>(self.births)?; self.batch.entries = Vec::with_capacity(self.births);
                self.work.job_allocations += usize::from(self.births != 0); self.cursor = 0; S::FillCounters
            }
            S::FillCounters => {
                let entry = self.entries[self.cursor]; let key = key(directory, entry)?; self.work.run_key_reads += 1;
                let bucket = self.seed.ok_or(ArchiveError::Invariant)?.bucket(&key, self.counts.len()).ok_or(ArchiveError::Invariant)?;
                self.counts[bucket] = self.counts[bucket].checked_add(entry.group.count).ok_or(ArchiveError::SizeOverflow)?;
                if entry.group.birth() == Some(self.interval) { self.batch.entries.push(entry.group); self.work.large_birth_entries += 1; }
                self.work.bucket_additions += 1; self.cursor += 1;
                if self.cursor == self.entries.len() {
                    if self.batch.entries.len() != self.births { return Err(ArchiveError::Invariant); }
                    S::StartCounter
                } else { S::FillCounters }
            }
            S::StartCounter => {
                self.counter_job = Some(WideCounterBuilder::new(std::mem::take(&mut self.counts), 1usize << self.interval.height, 256)?); S::Counters
            }
            S::Counters => {
                let job = self.counter_job.as_mut().ok_or(ArchiveError::Invariant)?; let before = job.work();
                if job.advance(1)? != 1 { return Err(ArchiveError::Invariant); }
                let after = job.work();
                self.work.job_allocations += after.allocations - before.allocations;
                self.work.counter_words += after.encoding.packed_words - before.encoding.packed_words;
                self.work.counter_markers += after.encoding.marker_writes - before.encoding.marker_writes;
                self.work.counter_hashes += after.encoding.hashes() - before.encoding.hashes();
                self.work.counter_hashed_bytes += after.encoding.hashed_bytes - before.encoding.hashed_bytes;
                self.work.counter_sha256_compressions += after.encoding.sha256_compressions - before.encoding.sha256_compressions;
                if job.complete() { S::FinishCounter } else { S::Counters }
            }
            S::FinishCounter => { self.counters = Some(self.counter_job.take().ok_or(ArchiveError::Invariant)?.finish()?); S::ReserveBatchHashes }
            S::ReserveBatchHashes => {
                let count = self.births.saturating_sub(1); capacity::<Hash>(count)?;
                self.batch.hashes = Vec::with_capacity(count); self.work.job_allocations += usize::from(count != 0); S::ReserveBatchStack
            }
            S::ReserveBatchStack => {
                if self.births == 0 { self.result = Some([0; 32]); S::FinishBatch }
                else {
                    let depth = usize::BITS - (self.births - 1).leading_zeros();
                    self.stack = Vec::with_capacity(depth as usize + 1); self.work.job_allocations += 1;
                    self.stack.push(Frame::new(0, self.births)); S::BatchWalk
                }
            }
            S::BatchWalk => {
                let index = self.stack.len() - 1; let frame = self.stack[index];
                if frame.hi - frame.lo == 1 {
                    let (entry, reads) = source_entry(events, self.batch.entries[frame.lo])?;
                    if entry.group.birth() != Some(self.interval) { return Err(ArchiveError::Invariant); }
                    self.work.source_event_reads += reads; self.work.batch_hashes += 1;
                    self.result = Some(compact_batch_leaf(self.context, self.interval, entry)); self.stack.pop();
                } else {
                    let mid = frame.lo + (frame.hi - frame.lo) / 2;
                    match frame.phase {
                        0 => { self.stack[index].phase = 1; self.push_frame(Frame::new(frame.lo, mid))?; }
                        1 => {
                            self.stack[index].left = self.result.take().ok_or(ArchiveError::Invariant)?;
                            self.stack[index].phase = 2; self.push_frame(Frame::new(mid, frame.hi))?;
                        }
                        2 => {
                            let right = self.result.take().ok_or(ArchiveError::Invariant)?;
                            let root = compact_batch_branch(self.context, self.interval, [frame.left, right]);
                            self.work.batch_hashes += 1; self.batch.hashes.push(root); self.result = Some(root); self.stack.pop();
                        }
                        _ => return Err(ArchiveError::Invariant),
                    }
                }
                if self.stack.is_empty() { S::FinishBatch } else { S::BatchWalk }
            }
            S::FinishBatch => {
                if self.batch.hashes.len() != self.births.saturating_sub(1) || self.result.is_none() { return Err(ArchiveError::Invariant); }
                self.stack = Vec::new(); S::Header
            }
            S::Header => {
                self.header = if self.kind == SMALL {
                    let header = small_catalog_digest(self.context.small(), self.interval, &self.full).ok_or(ArchiveError::Invariant)?;
                    self.full = Vec::new(); header
                } else {
                    let header = CompactHeader { distinct: self.entries.len(), seed: self.seed.ok_or(ArchiveError::Invariant)?,
                        counters: self.counters.as_ref().ok_or(ArchiveError::Invariant)?.root(), births: self.births,
                        batch: self.result.ok_or(ArchiveError::Invariant)? };
                    if !header.valid(self.context, self.interval) { return Err(ArchiveError::Invariant); }
                    header.hash(self.context, self.interval)
                };
                self.work.header_hashes += 1; S::Chronicle
            }
            S::Chronicle => {
                self.root = shared_branch(self.context.chronology(), self.interval, SharedLabel::Indexed(self.header), self.children).ok_or(ArchiveError::Invariant)?;
                self.work.chronology_hashes += 1;
                match self.kind { PAIR => self.work.pair_nodes += 1, SMALL => self.work.small_nodes += 1,
                    LARGE => self.work.large_nodes += 1, _ => return Err(ArchiveError::Invariant) }
                S::Complete
            }
            S::Complete | S::Failed => return Err(ArchiveError::Invariant),
        };
        Ok(())
    }
    fn push_frame(&mut self, frame: Frame) -> Result<(), ArchiveError> {
        if self.stack.len() == self.stack.capacity() { return Err(ArchiveError::Invariant); }
        self.stack.push(frame); Ok(())
    }
    pub fn finish(self) -> Result<CompactIntervalProduct, ArchiveError> {
        if self.stage == CompactIntervalStage::Failed { return Err(ArchiveError::Failed); }
        if !self.complete() || self.work.job_steps as u128 > COMPACT_INTERVAL_STEP_FACTOR as u128 * (1u128 << self.interval.height) {
            return Err(ArchiveError::Invariant);
        }
        let node = match self.kind {
            SINGLE | PAIR => CompactNodeProduct::Terminal { kind: self.kind, root: self.root },
            SMALL => CompactNodeProduct::Small { root: self.root, header: self.header, entries: self.small },
            LARGE => CompactNodeProduct::Large(LargeNode { root: self.root, distinct: self.entries.len(),
                seed: self.seed.ok_or(ArchiveError::Invariant)?, counters: self.counters.ok_or(ArchiveError::Invariant)?, batch: self.batch }),
            _ => return Err(ArchiveError::Invariant),
        };
        Ok(CompactIntervalProduct { entries: self.entries, node, work: self.work })
    }
}

#[cfg(test)]
#[path = "compact_interval_build_tests.rs"]
mod tests;
