use crate::{ArchiveError, ArchiveMemory, BatchEntry, BucketSeed, Checkpoint, EagerArchive, Event,
    ExtensionProof, Hash, HistoryProof, INTERVAL_STEP_FACTOR, Interval, IntervalBuildWork,
    IntervalProof, LatestProof, LatestWork, PublicationWork, QueryWork, ReadyCheckpointCache,
    ScheduledContext, SourceProof, SummaryProof};
use crate::interval_build::IntervalJob;

#[derive(Debug)]
struct Run { interval: Interval, entries: Vec<BatchEntry> }

#[derive(Debug)]
struct RunQueue { slots: [Option<Run>; 4], head: usize, len: usize }
impl Default for RunQueue {
    fn default() -> Self { Self { slots: std::array::from_fn(|_| None), head: 0, len: 0 } }
}
impl RunQueue {
    fn push(&mut self, run: Run) -> Result<(), ArchiveError> {
        if self.len == 4 { return Err(ArchiveError::Invariant); }
        if self.len != 0 {
            let last = self.slots[(self.head + self.len - 1) % 4].as_ref().ok_or(ArchiveError::Invariant)?;
            if last.interval.height != run.interval.height || last.interval.end() != Some(run.interval.start) { return Err(ArchiveError::Invariant); }
        }
        self.slots[(self.head + self.len) % 4] = Some(run);
        self.len += 1;
        Ok(())
    }
    fn pop(&mut self) -> Option<Run> {
        if self.len == 0 { return None; }
        let value = self.slots[self.head].take();
        self.head = (self.head + 1) % 4;
        self.len -= 1;
        value
    }
    fn heap_bytes(&self) -> usize {
        self.slots.iter().flatten().map(|run| run.entries.capacity() * std::mem::size_of::<BatchEntry>()).sum()
    }
}

#[derive(Debug, Default)]
struct Level { ready: RunQueue, active: Option<IntervalJob> }

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct SchedulerWork {
    pub appends: usize,
    pub height_visits: usize,
    pub jobs_started: usize,
    pub jobs_completed: usize,
    pub job_steps: usize,
    pub job_hashes: usize,
    pub job_allocations: usize,
    pub queue_pushes: usize,
    pub queue_pops: usize,
    pub peak_queue_len: usize,
    pub peak_live_jobs: usize,
    pub level_items_at_growth: usize,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ScheduledAppendWork {
    pub count: usize,
    pub height_visits: usize,
    pub job_steps: usize,
    pub job_step_limit: u128,
    pub job_hashes: usize,
    pub publication_hashes: usize,
    pub storage_descriptors_at_growth: usize,
    pub level_items_at_growth: usize,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ScheduledMemory {
    pub archive: ArchiveMemory,
    pub queued_runs: usize,
    pub active_jobs: usize,
    pub levels: usize,
    pub publication: usize,
    pub pending_jobs: usize,
}
impl ScheduledMemory {
    pub fn heap_bytes(self) -> usize { self.archive.heap_bytes() + self.queued_runs + self.active_jobs + self.levels + self.publication }
}

fn quota(base: u32) -> usize {
    (((2 * INTERVAL_STEP_FACTOR) as u128) << base).min(usize::MAX as u128) as usize
}

/// Logical append-clock controller over mapped event digests. For fixed base
/// height b, interval service is bounded by O(2^b log L) model steps per event.
/// Allocator/OS latency, raw CT hashing/parsing, random sampling and signing are
/// separate costs. Checkpoints still require full semantic audit/authentication.
#[derive(Debug)]
pub struct ScheduledArchive {
    context: ScheduledContext,
    core: EagerArchive,
    levels: Vec<Level>,
    publication: ReadyCheckpointCache,
    live_jobs: usize,
    work: SchedulerWork,
}

impl ScheduledArchive {
    pub fn new(context: ScheduledContext) -> Self {
        let publication = ReadyCheckpointCache::new(context);
        let core = EagerArchive::scheduled(context, &publication);
        Self { context, core, levels: Vec::new(), publication, live_jobs: 0, work: SchedulerWork::default() }
    }
    pub fn context(&self) -> ScheduledContext { self.context }
    pub fn bound_context(&self) -> Hash { self.publication.bound_context() }
    pub fn len(&self) -> usize { self.core.len() }
    pub fn is_empty(&self) -> bool { self.core.is_empty() }
    pub fn distinct(&self) -> usize { self.core.distinct() }
    pub fn work(&self) -> SchedulerWork { self.work }
    pub fn publication_work(&self) -> PublicationWork { self.publication.work() }
    pub fn build_work(&self) -> IntervalBuildWork {
        let mut work = self.core.build_work();
        for job in self.levels.iter().filter_map(|level| level.active.as_ref()) { work += job.work(); }
        work
    }
    /// Actual fixed-input index calls so far, including work in incomplete jobs
    /// and one initial profile-context hash. Does not include caller seed work.
    pub fn index_hashes(&self) -> usize { self.core.work().source_hashes + self.work.job_hashes + self.publication.work().hashes() }
    pub fn memory(&self) -> ScheduledMemory {
        ScheduledMemory { archive: self.core.memory(), queued_runs: self.levels.iter().map(|level| level.ready.heap_bytes()).sum(),
            active_jobs: self.levels.iter().filter_map(|level| level.active.as_ref()).map(IntervalJob::heap_bytes).sum(),
            levels: self.levels.capacity() * std::mem::size_of::<Level>(), publication: self.publication.heap_bytes(), pending_jobs: self.live_jobs }
    }
    pub fn checkpoint(&self, count: usize) -> Result<Checkpoint, ArchiveError> { self.core.checkpoint(count) }
    pub(crate) fn historical_positions(&self, count: usize, key: &Hash) -> Result<(crate::segments::Positions<'_>, usize), ArchiveError> {
        self.core.historical_positions(count, key)
    }
    pub fn prove_history(&self, count: usize, key: &Hash) -> Result<(HistoryProof, QueryWork), ArchiveError> { self.core.prove_history(count, key) }
    pub fn prove_summary(&self, count: usize, key: &Hash) -> Result<(SummaryProof, QueryWork), ArchiveError> { self.core.prove_summary(count, key) }
    pub fn prove_latest(&self, count: usize, key: &Hash) -> Result<(LatestProof, LatestWork), ArchiveError> { self.core.prove_latest(count, key) }
    pub fn prove_suffix_absence(&self, count: usize, key: &Hash, start: usize) -> Result<(LatestProof, LatestWork), ArchiveError> { self.core.prove_suffix_absence(count, key, start) }
    pub fn prove_extension(&self, old: usize, new: usize) -> Result<ExtensionProof, ArchiveError> { self.core.prove_extension(old, new) }
    pub fn prove_interval(&self, count: usize, interval: Interval) -> Result<IntervalProof, ArchiveError> { self.core.prove_interval(count, interval) }
    pub fn prove_source(&self, count: usize, position: usize) -> Result<SourceProof, ArchiveError> { self.core.prove_source(count, position) }

    /// Seeds first requested at this source tick, in increasing released
    /// height. Includes active jobs; later completion never changes a seed.
    pub fn seed_transcript(&self, count: usize) -> Result<Vec<BucketSeed>, ArchiveError> {
        self.checkpoint(count)?;
        let mut seeds = Vec::new();
        if count == 0 { return Ok(seeds); }
        for height in 1..=count.ilog2() {
            if let Some(interval) = self.context.released(count, height) {
                let seed = match self.core.node(interval) {
                    Ok(node) => node.header.seed,
                    Err(_) => {
                        let job = self.levels.get(height as usize).and_then(|level| level.active.as_ref()).ok_or(ArchiveError::Invariant)?;
                        if job.interval() != interval { return Err(ArchiveError::Invariant); }
                        job.seed()
                    }
                };
                seeds.push(seed);
            }
        }
        Ok(seeds)
    }

    fn enqueue(&mut self, run: Run) -> Result<(), ArchiveError> {
        let height = run.interval.height as usize;
        self.levels[height].ready.push(run)?;
        self.work.queue_pushes += 1;
        self.work.peak_queue_len = self.work.peak_queue_len.max(self.levels[height].ready.len);
        Ok(())
    }

    pub fn append(&mut self, event: Event, mut seed: impl FnMut(Interval) -> BucketSeed) -> Result<ScheduledAppendWork, ArchiveError> {
        self.core.begin_append()?;
        let before = self.work;
        let old_hashes = self.publication.work().hashes();
        let old_descriptors = self.core.storage_work().descriptor_items_at_growth + self.core.directory_work().descriptor_items_at_growth;
        let (interval, entry) = self.core.ingest(event)?;
        let count = self.len();
        let wanted = count.ilog2() as usize + 1;
        if self.levels.len() < wanted {
            if self.levels.len() == self.levels.capacity() { self.work.level_items_at_growth += self.levels.len(); }
            self.levels.push(Level::default());
        }
        self.enqueue(Run { interval, entries: vec![entry] })?;
        self.work.height_visits += 1;
        for height in 1..wanted {
            self.work.height_visits += 1;
            if let Some(interval) = self.context.released(count, height as u32) {
                if self.levels[height].active.is_some() { return Err(ArchiveError::Invariant); }
                let (a, b) = interval.children().ok_or(ArchiveError::Invariant)?;
                let available = if height as u32 <= self.context.base_height() { count } else { count - 1 };
                if !self.context.ready(a, available) || !self.context.ready(b, available) { return Err(ArchiveError::Invariant); }
                let left = self.levels[height - 1].ready.pop().ok_or(ArchiveError::Invariant)?;
                let right = self.levels[height - 1].ready.pop().ok_or(ArchiveError::Invariant)?;
                if (left.interval, right.interval) != (a, b) { return Err(ArchiveError::Invariant); }
                self.work.queue_pops += 2;
                let roots = [self.core.root(a)?, self.core.root(b)?];
                let job = IntervalJob::new(self.bound_context(), interval, left.entries, right.entries, roots, seed(interval))?;
                self.levels[height].active = Some(job);
                self.live_jobs += 1;
                self.work.jobs_started += 1;
                self.work.peak_live_jobs = self.work.peak_live_jobs.max(self.live_jobs);
            }
            if let Some(job) = self.levels[height].active.as_mut() {
                let previous = job.work();
                let used = self.core.advance_job(job, quota(self.context.base_height()))?;
                let now = job.work();
                self.work.job_steps += used;
                self.work.job_hashes += now.index_hashes() - previous.index_hashes();
                self.work.job_allocations += now.allocations - previous.allocations;
                let deadline = self.context.ready_at(job.interval()).ok_or(ArchiveError::Invariant)?;
                if deadline < count || (deadline == count && !job.complete()) { return Err(ArchiveError::Invariant); }
                if job.complete() {
                    let interval = job.interval();
                    if job.work().steps as u128 > INTERVAL_STEP_FACTOR as u128 * (1u128 << height) { return Err(ArchiveError::Invariant); }
                    let built = self.levels[height].active.take().ok_or(ArchiveError::Invariant)?.finish()?;
                    let entries = self.core.accept_product(interval, built)?;
                    self.live_jobs -= 1;
                    self.work.jobs_completed += 1;
                    self.enqueue(Run { interval, entries })?;
                }
            }
        }
        let cp = self.publication.advance(count, |interval| self.core.root(interval))?;
        let publication = self.publication.work();
        self.core.publish_checkpoint(cp, publication.fold_hashes + publication.wrapper_hashes + publication.empty_hashes)?;
        self.work.appends += 1;
        self.core.finish_append();
        Ok(ScheduledAppendWork { count, height_visits: self.work.height_visits - before.height_visits,
            job_steps: self.work.job_steps - before.job_steps,
            job_step_limit: (((2 * INTERVAL_STEP_FACTOR) as u128) << self.context.base_height()) * wanted as u128,
            job_hashes: self.work.job_hashes - before.job_hashes,
            publication_hashes: self.publication.work().hashes() - old_hashes,
            storage_descriptors_at_growth: self.core.storage_work().descriptor_items_at_growth + self.core.directory_work().descriptor_items_at_growth - old_descriptors,
            level_items_at_growth: self.work.level_items_at_growth - before.level_items_at_growth })
    }
}

#[cfg(test)]
#[path = "scheduled_tests.rs"]
mod tests;
