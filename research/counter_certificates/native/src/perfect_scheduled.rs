//! Complete producer with fixed search, disclosure and finalization windows.
use super::*;
use crate::{PerfectScheduledAppendWork, PerfectSeedRelease, PublicationWork, ReadyCheckpointCache,
    ScheduledAppendWork, ScheduledPerfectContext, SchedulerWork, SharedExtensionProof, SharedSourceProof,
    PerfectHistoryProof, PerfectSummaryProof};
use crate::perfect_schedule::{ReadyQueue, TimedRun};

#[derive(Debug, Default)]
struct Level { ready: ReadyQueue<RunEntry>, active: Option<PerfectIntervalJob>, disclosed: Option<PerfectSeedRelease> }
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ScheduledPerfectMemory {
    pub archive: PerfectMemory, pub levels: usize, pub queued_runs: usize, pub active_jobs: usize,
    pub publication: usize, pub pending_jobs: usize,
}
impl ScheduledPerfectMemory {
    /// Actual current capacities, including active jobs. This getter does not
    /// measure a transient process/allocator peak and is not an append action.
    pub fn heap_bytes(self) -> usize { self.archive.heap_bytes() + self.levels + self.queued_runs + self.active_jobs + self.publication }
}
struct Service<'a> { job: &'a mut PerfectIntervalJob, scheduler: &'a mut SchedulerWork, before: PerfectWork }
impl Drop for Service<'_> {
    fn drop(&mut self) {
        let after = self.job.work();
        self.scheduler.job_steps += after.interval_prepare_steps + after.interval_finalize_steps
            - self.before.interval_prepare_steps - self.before.interval_finalize_steps;
        self.scheduler.job_hashes += after.index_hashes() - self.before.index_hashes();
        self.scheduler.job_allocations += after.interval_allocations - self.before.interval_allocations;
    }
}

/// Logical-event deadlines and capped native service, with retained old
/// checkpoints/proofs. Successful delivery is conditional on seed availability
/// and capped search within the shared preparation allowance. No independent
/// sampler, raw authentication, signatures, durable recovery or wall-clock
/// latency guarantee is supplied.
#[derive(Debug)]
pub struct ScheduledPerfectArchive {
    context: ScheduledPerfectContext, core: PerfectArchive, levels: Vec<Level>, publication: ReadyCheckpointCache,
    work: SchedulerWork, live_jobs: usize, publication_recomputed_hashes: usize,
}
impl ScheduledPerfectArchive {
    pub fn new(context: ScheduledPerfectContext) -> Self {
        let publication = ReadyCheckpointCache::with_binding(context.timing(), context.perfect().chronology().binding(), 0);
        let mut core = PerfectArchive::from_publication(context.perfect(), 1, publication.empty(), publication.checkpoint().expect("initial publication"));
        core.schedule = Some(context.timing());
        Self { context, core, levels: Vec::new(), publication, work: SchedulerWork::default(), live_jobs: 0, publication_recomputed_hashes: 0 }
    }
    pub fn context(&self) -> ScheduledPerfectContext { self.context }
    pub fn len(&self) -> usize { self.core.len() }
    pub fn is_empty(&self) -> bool { self.core.is_empty() }
    pub fn is_failed(&self) -> bool { self.core.is_failed() }
    pub fn work(&self) -> SchedulerWork { self.work }
    pub fn publication_work(&self) -> PublicationWork { self.publication.work() }
    pub fn publication_recomputed_hashes(&self) -> usize { self.publication_recomputed_hashes }
    pub fn directory_work(&self) -> SegmentWork { self.core.directory_work() }
    pub fn perfect_work(&self) -> PerfectWork {
        let mut work = self.core.work();
        for job in self.levels.iter().filter_map(|level| level.active.as_ref()) { work += job.work(); } work
    }
    pub fn index_hashes(&self) -> usize { self.perfect_work().index_hashes() }
    pub fn memory(&self) -> ScheduledPerfectMemory {
        ScheduledPerfectMemory { archive: self.core.memory(), levels: self.levels.capacity() * std::mem::size_of::<Level>(),
            queued_runs: self.levels.iter().map(|level| level.ready.heap_bytes()).sum(),
            active_jobs: self.levels.iter().filter_map(|level| level.active.as_ref()).map(PerfectIntervalJob::heap_bytes).sum(),
            publication: self.publication.heap_bytes(), pending_jobs: self.live_jobs }
    }
    pub fn checkpoint(&self, count: usize) -> Result<Checkpoint, PerfectArchiveError> { self.core.checkpoint(count) }
    pub fn prove_history(&self, count: usize, key: &Hash) -> Result<(PerfectHistoryProof, PerfectQueryWork), PerfectArchiveError> { self.core.prove_history(count, key) }
    pub fn prove_summary(&self, count: usize, key: &Hash) -> Result<(PerfectSummaryProof, PerfectQueryWork), PerfectArchiveError> { self.core.prove_summary(count, key) }
    pub fn prove_suffix_absence(&self, count: usize, key: &Hash, start: usize) -> Result<(PerfectSummaryProof, PerfectQueryWork), PerfectArchiveError> {
        self.core.prove_suffix_absence(count, key, start)
    }
    pub fn prove_source(&self, count: usize, position: usize) -> Result<(SharedSourceProof, PerfectQueryWork), PerfectArchiveError> { self.core.prove_source(count, position) }
    pub fn prove_extension(&self, old: usize, new: usize) -> Result<(SharedExtensionProof, PerfectQueryWork), PerfectArchiveError> { self.core.prove_extension(old, new) }
    fn disclosure_at(&self, count: usize) -> Result<Option<PerfectSeedRelease>, PerfectArchiveError> {
        let Some(interval) = self.context.disclosure(count) else { return Ok(None); };
        let seed = if let Ok(reference) = self.core.node(interval) {
            (reference.kind() == LARGE).then(|| self.core.large[reference.index()].table.root().seed)
        } else {
            let release = self.levels.get(interval.height as usize).and_then(|level| level.disclosed).ok_or(PerfectArchiveError::Invariant)?;
            if release.interval != interval { return Err(PerfectArchiveError::Invariant); } release.seed
        };
        Ok(Some(PerfectSeedRelease { interval, seed }))
    }
    /// At most one geometrically identified release, including explicit None
    /// for a non-Large interval. Earlier releases remain retrievable later.
    pub fn seed_transcript(&self, count: usize) -> Result<Option<PerfectSeedRelease>, PerfectArchiveError> {
        self.checkpoint(count)?; self.disclosure_at(count)
    }
    fn enqueue(&mut self, run: TimedRun<RunEntry>) -> Result<(), PerfectArchiveError> {
        let height = run.interval.height as usize; self.levels[height].ready.push(run)?;
        self.work.queue_pushes += 1; self.work.peak_queue_len = self.work.peak_queue_len.max(self.levels[height].ready.len); Ok(())
    }
    pub fn append(&mut self, event: Event, sample: impl FnMut(Interval, usize) -> Option<Hash>) -> Result<PerfectScheduledAppendWork, PerfectArchiveError> {
        self.append_budgeted(event, sample, usize::MAX)
    }
    // A private ceiling permits fault-injection of reduced service. It cannot
    // raise the public profile's allowance or move disclosure/publication.
    fn append_budgeted(&mut self, event: Event, mut sample: impl FnMut(Interval, usize) -> Option<Hash>, prepare_ceiling: usize)
        -> Result<PerfectScheduledAppendWork, PerfectArchiveError>
    {
        let before = self.work; let old_publication = self.core.work.publication_hashes;
        let old_descriptors = self.core.work.storage.descriptor_items_at_growth + self.core.directory.work().descriptor_items_at_growth;
        let (interval, entry) = self.core.ingest(event)?; let count = self.core.events.len(); let wanted = count.ilog2() as usize + 1;
        let mut preparation = self.context.prepare_step_limit(count).min(prepare_ceiling);
        if self.levels.len() < wanted {
            if self.levels.len() == self.levels.capacity() { self.work.level_items_at_growth += self.levels.len(); }
            self.levels.push(Level::default());
        }
        self.enqueue(TimedRun { interval, entries: vec![entry], root: entry.group.hash })?; self.work.height_visits += 1;
        for height in 1..wanted {
            self.work.height_visits += 1;
            let mut disclosed = None;
            if let Some(interval) = self.context.producer_release(count, height as u32) {
                if self.levels[height].active.is_some() { return Err(PerfectArchiveError::Invariant); }
                let (a, b) = interval.children().ok_or(PerfectArchiveError::Invariant)?;
                if !self.context.timing().ready(a, count - 1) || !self.context.timing().ready(b, count - 1) { return Err(PerfectArchiveError::Invariant); }
                let left = self.levels[height - 1].ready.pop().ok_or(PerfectArchiveError::Invariant)?;
                let right = self.levels[height - 1].ready.pop().ok_or(PerfectArchiveError::Invariant)?;
                if (left.interval, right.interval) != (a, b) { return Err(PerfectArchiveError::Invariant); } self.work.queue_pops += 2;
                let window = self.context.window(interval).ok_or(PerfectArchiveError::Invariant)?;
                self.levels[height].active = Some(PerfectIntervalJob::new(self.context.perfect(), interval, left.entries, right.entries,
                    [left.root, right.root], window.trial_limit)?);
                self.live_jobs += 1; self.work.jobs_started += 1; self.work.peak_live_jobs = self.work.peak_live_jobs.max(self.live_jobs);
            }
            if let Some(job) = self.levels[height].active.as_mut() {
                let window = self.context.window(job.interval()).ok_or(PerfectArchiveError::Invariant)?;
                {
                    let before = job.work(); let guard = Service { job, scheduler: &mut self.work, before };
                    if window.disclosure.is_none() || count <= window.disclosure.unwrap() {
                        let used = guard.job.advance_prepare(&self.core.directory, preparation, &mut sample)?;
                        preparation = preparation.checked_sub(used).ok_or(PerfectArchiveError::Invariant)?;
                        if (window.disclosure == Some(count) || count >= window.finalize_start) && !guard.job.prepared() {
                            return Err(PerfectArchiveError::PreparationDeadline(guard.job.interval()));
                        }
                    }
                    if count >= window.finalize_start {
                        guard.job.advance_finalize(&self.core.events, &self.core.directory, window.finalize_quota)?;
                    }
                }
                if window.disclosure == Some(count) {
                    if !job.prepared() { return Err(PerfectArchiveError::Invariant); }
                    disclosed = Some(PerfectSeedRelease { interval: job.interval(), seed: job.accepted_seed() });
                }
                if count > window.deadline || (count == window.deadline && !job.complete()) { return Err(PerfectArchiveError::Invariant); }
                if job.complete() {
                    let interval = job.interval(); let root = job.root().ok_or(PerfectArchiveError::Invariant)?;
                    let job = self.levels[height].active.take().ok_or(PerfectArchiveError::Invariant)?;
                    self.live_jobs -= 1; self.core.work += job.work(); let entries = self.core.accept_product(interval, job.finish()?)?;
                    self.levels[height].disclosed = None;
                    self.work.jobs_completed += 1; self.enqueue(TimedRun { interval, entries, root })?;
                }
            }
            if let Some(release) = disclosed { self.levels[height].disclosed = Some(release); }
        }
        let disclosure = self.disclosure_at(count)?;
        let mut reads = 0; let mut root_work = PerfectQueryWork::default();
        let result = self.publication.advance(count, |interval| {
            reads += 1; self.core.root(interval, &mut root_work).map_err(|_| ArchiveError::Invariant)
        });
        self.publication_recomputed_hashes += root_work.outer_recomputed_hashes; self.core.work.source_event_reads += root_work.source_event_reads;
        self.core.work.publication_hashes = self.publication.work().hashes() + self.publication_recomputed_hashes;
        let cp = result?; self.core.work.storage += self.core.checkpoints.push(cp.root)?;
        self.work.appends += 1; self.core.failed = false;
        Ok(PerfectScheduledAppendWork { scheduler: ScheduledAppendWork { count, height_visits: self.work.height_visits - before.height_visits,
            job_steps: self.work.job_steps - before.job_steps, job_step_limit: self.context.producer_step_limit(count),
            job_hashes: self.work.job_hashes - before.job_hashes, publication_hashes: self.core.work.publication_hashes - old_publication,
            storage_descriptors_at_growth: self.core.work.storage.descriptor_items_at_growth + self.core.directory.work().descriptor_items_at_growth - old_descriptors,
            level_items_at_growth: self.work.level_items_at_growth - before.level_items_at_growth }, disclosure,
            source_run_allocations: 1, publication_root_reads: reads, recent_roots_written: 0 })
    }
}

#[cfg(test)]
#[path = "perfect_scheduled_tests.rs"]
mod tests;
