//! Forward-only Compact reconstruction with the original publication schedule.
use crate::{ArchiveError, BucketSeed, Checkpoint, CompactRootIntervalBuilder, CompactWork, Event,
    Hash, Interval, Occurrence, PublicationWork, ReadyCheckpointCache, ScheduledAppendWork,
    ScheduledCompactContext, SchedulerWork, SmallCatalogEntry, COMPACT_INTERVAL_STEP_FACTOR, singleton_group};

#[derive(Debug)]
struct Run { interval: Interval, entries: Vec<SmallCatalogEntry>, root: Hash }
#[derive(Debug)]
struct Queue { slots: [Option<Run>; 4], head: usize, len: usize }
impl Default for Queue {
    fn default() -> Self { Self { slots: std::array::from_fn(|_| None), head: 0, len: 0 } }
}
impl Queue {
    fn push(&mut self, run: Run) -> Result<(), ArchiveError> {
        if self.len == 4 { return Err(ArchiveError::Invariant); }
        if self.len != 0 {
            let prior = self.slots[(self.head + self.len - 1) % 4].as_ref().ok_or(ArchiveError::Invariant)?;
            if prior.interval.height != run.interval.height || prior.interval.end() != Some(run.interval.start) { return Err(ArchiveError::Invariant); }
        }
        self.slots[(self.head + self.len) % 4] = Some(run); self.len += 1; Ok(())
    }
    fn pop(&mut self) -> Option<Run> {
        if self.len == 0 { return None; }
        let run = self.slots[self.head].take(); self.head = (self.head + 1) % 4; self.len -= 1; run
    }
}
#[derive(Clone, Copy, Debug)]
struct RootAt { interval: Interval, root: Hash }
#[derive(Debug)]
struct Level { ready: Queue, active: Option<CompactRootIntervalBuilder>, recent: [Option<RootAt>; 4] }
impl Default for Level {
    fn default() -> Self { Self { ready: Queue::default(), active: None, recent: [None; 4] } }
}
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct StreamingCompactMemory {
    pub levels: usize, pub queued_entries: usize, pub active_jobs: usize, pub publication: usize,
    pub live_entries: usize, pub entry_capacity: usize, pub recent_roots: usize,
    pub heights: usize, pub queued_runs: usize, pub pending_jobs: usize,
}
impl StreamingCompactMemory {
    pub fn heap_bytes(self) -> usize { self.levels + self.queued_entries + self.active_jobs + self.publication }
}
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct StreamingCompactAppendWork {
    pub scheduler: ScheduledAppendWork, pub source_run_allocations: usize,
    pub recent_roots_written: usize, pub recent_root_reads: usize,
}
impl StreamingCompactAppendWork {
    pub fn hashes(self) -> usize { 1 + self.scheduler.job_hashes + self.scheduler.publication_hashes }
}
fn recent(levels: &[Level], interval: Interval) -> Result<Hash, ArchiveError> {
    interval.end().ok_or(ArchiveError::Invariant)?;
    let slot = (interval.start >> interval.height) % 4;
    let value = levels.get(interval.height as usize).and_then(|l| l.recent[slot]).ok_or(ArchiveError::Invariant)?;
    if value.interval != interval { return Err(ArchiveError::Invariant); } Ok(value.root)
}
fn quota(base: u32) -> usize { (((2 * COMPACT_INTERVAL_STEP_FACTOR) as u128) << base).min(usize::MAX as u128) as usize }

/// Retains only current runs, active jobs, recent roots and publication folds.
/// All inputs must be replayed. This owns no event/history archive or queries,
/// supplies no signature, and provides no durable restart/rollback protection.
/// For fixed base/density/K, interval service per event is O(log L). Allocation,
/// fixed-size source encoding and seed generation are separate costs.
#[derive(Debug)]
pub struct StreamingCompactArchive {
    context: ScheduledCompactContext, count: usize, levels: Vec<Level>, publication: ReadyCheckpointCache,
    finished: CompactWork, work: SchedulerWork, live_jobs: usize, failed: bool,
}
impl StreamingCompactArchive {
    pub fn new(context: ScheduledCompactContext) -> Self {
        let publication = ReadyCheckpointCache::with_binding(context.timing(), context.compact().chronology().binding(), 0);
        Self { context, count: 0, levels: Vec::new(), publication, finished: CompactWork::default(),
            work: SchedulerWork::default(), live_jobs: 0, failed: false }
    }
    pub fn context(&self) -> ScheduledCompactContext { self.context }
    pub fn len(&self) -> usize { self.count }
    pub fn is_empty(&self) -> bool { self.count == 0 }
    pub fn work(&self) -> SchedulerWork { self.work }
    pub fn publication_work(&self) -> PublicationWork { self.publication.work() }
    pub fn compact_work(&self) -> CompactWork {
        let mut work = self.finished;
        for job in self.levels.iter().filter_map(|level| level.active.as_ref()) { work += job.work(); }
        work.publication_hashes = self.publication.work().hashes(); work
    }
    /// Actual work through this tick, including partial jobs. Earlier job
    /// completions need not match a full archival builder's per-tick hashes.
    pub fn index_hashes(&self) -> usize { self.finished.source_hashes + self.work.job_hashes + self.publication.work().hashes() }
    pub fn checkpoint(&self) -> Result<Checkpoint, ArchiveError> {
        if self.failed { Err(ArchiveError::Failed) } else { self.publication.checkpoint() }
    }
    pub fn memory(&self) -> StreamingCompactMemory {
        let mut memory = StreamingCompactMemory { levels: self.levels.capacity() * std::mem::size_of::<Level>(),
            publication: self.publication.heap_bytes(), heights: self.levels.len(), pending_jobs: self.live_jobs, ..Default::default() };
        for level in &self.levels {
            memory.recent_roots += level.recent.iter().flatten().count(); memory.queued_runs += level.ready.len;
            for run in level.ready.slots.iter().flatten() {
                memory.live_entries += run.entries.len(); memory.entry_capacity += run.entries.capacity();
                memory.queued_entries += run.entries.capacity() * std::mem::size_of::<SmallCatalogEntry>();
            }
            if let Some(job) = &level.active {
                memory.live_entries += job.live_entries(); memory.entry_capacity += job.entry_capacity(); memory.active_jobs += job.heap_bytes();
            }
        } memory
    }
    fn enqueue(&mut self, run: Run) -> Result<(), ArchiveError> {
        let height = run.interval.height as usize; let slot = (run.interval.start >> run.interval.height) % 4;
        let level = self.levels.get_mut(height).ok_or(ArchiveError::Invariant)?;
        let root = RootAt { interval: run.interval, root: run.root }; level.ready.push(run)?; level.recent[slot] = Some(root);
        self.work.queue_pushes += 1; self.work.peak_queue_len = self.work.peak_queue_len.max(level.ready.len); Ok(())
    }
    pub fn append(&mut self, event: Event, mut sample: impl FnMut(Interval) -> BucketSeed) -> Result<StreamingCompactAppendWork, ArchiveError> {
        if self.failed { return Err(ArchiveError::Failed); } self.failed = true;
        let before = self.work; let old_publication = self.publication.work().hashes();
        let count = self.count.checked_add(1).ok_or(ArchiveError::SizeOverflow)?;
        let group = singleton_group(&self.context.compact().chronology().binding(), &event.key,
            Occurrence { position: self.count, record: event.record })?;
        let entry = SmallCatalogEntry { key: event.key, group, last_record: event.record };
        self.finished.source_hashes += 1; let interval = Interval { start: self.count, height: 0 };
        let wanted = count.ilog2() as usize + 1;
        if self.levels.len() < wanted {
            if self.levels.len() == self.levels.capacity() { self.work.level_items_at_growth += self.levels.len(); }
            self.levels.push(Level::default());
        }
        self.enqueue(Run { interval, entries: vec![entry], root: group.hash })?; self.count = count; self.work.height_visits += 1;
        for height in 1..wanted {
            self.work.height_visits += 1;
            if let Some(interval) = self.context.timing().released(count, height as u32) {
                if self.levels[height].active.is_some() { return Err(ArchiveError::Invariant); }
                let (a, b) = interval.children().ok_or(ArchiveError::Invariant)?;
                let available = if height as u32 <= self.context.base_height() { count } else { count - 1 };
                if !self.context.timing().ready(a, available) || !self.context.timing().ready(b, available) { return Err(ArchiveError::Invariant); }
                let left = self.levels[height - 1].ready.pop().ok_or(ArchiveError::Invariant)?;
                let right = self.levels[height - 1].ready.pop().ok_or(ArchiveError::Invariant)?;
                if (left.interval, right.interval) != (a, b) { return Err(ArchiveError::Invariant); }
                self.work.queue_pops += 2;
                self.levels[height].active = Some(CompactRootIntervalBuilder::new(self.context.compact(), interval,
                    left.entries, right.entries, [left.root, right.root], &mut sample)?);
                self.live_jobs += 1; self.work.jobs_started += 1; self.work.peak_live_jobs = self.work.peak_live_jobs.max(self.live_jobs);
            }
            if let Some(job) = self.levels[height].active.as_mut() {
                let prior = job.work(); let used = job.advance(quota(self.context.base_height()))?; let after = job.work();
                self.work.job_steps += used; self.work.job_hashes += after.index_hashes() - prior.index_hashes();
                self.work.job_allocations += after.job_allocations - prior.job_allocations;
                let deadline = self.context.timing().ready_at(job.interval()).ok_or(ArchiveError::Invariant)?;
                if deadline < count || (deadline == count && !job.complete()) { return Err(ArchiveError::Invariant); }
                if job.complete() {
                    let interval = job.interval(); let product = self.levels[height].active.take().ok_or(ArchiveError::Invariant)?.finish()?;
                    self.finished += product.work; self.live_jobs -= 1; self.work.jobs_completed += 1;
                    self.enqueue(Run { interval, entries: product.entries, root: product.root })?;
                }
            }
        }
        let mut reads = 0;
        self.publication.advance(count, |interval| { reads += 1; recent(&self.levels, interval) })?;
        self.work.appends += 1; self.failed = false;
        Ok(StreamingCompactAppendWork { scheduler: ScheduledAppendWork { count, height_visits: self.work.height_visits - before.height_visits,
            job_steps: self.work.job_steps - before.job_steps,
            job_step_limit: (((2 * COMPACT_INTERVAL_STEP_FACTOR) as u128) << self.context.base_height()) * wanted as u128,
            job_hashes: self.work.job_hashes - before.job_hashes, publication_hashes: self.publication.work().hashes() - old_publication,
            storage_descriptors_at_growth: 0, level_items_at_growth: self.work.level_items_at_growth - before.level_items_at_growth },
            source_run_allocations: 1, recent_roots_written: self.work.queue_pushes - before.queue_pushes, recent_root_reads: reads })
    }
}

#[cfg(test)]
#[path = "compact_streaming_tests.rs"]
mod tests;
