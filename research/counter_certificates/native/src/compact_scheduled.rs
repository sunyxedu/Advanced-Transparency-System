use super::*;
use sha2::{Digest, Sha256};
use crate::{CompactAnswer, CompactHistoryProof, CompactSummaryProof, PublicationWork,
    ReadyCheckpointCache, ScheduledAppendWork, ScheduledContext, SchedulerWork, SharedExtensionProof,
    SharedSourceProof, shared_leaf, verify_shared_path};
use crate::compact_protocol::verify_roots_for;
use crate::protocol::checkpoint_for_cover;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ScheduledCompactContext { compact: CompactContext, timing: ScheduledContext }
impl ScheduledCompactContext {
    pub fn new(log_context: Hash, density: u8, max_keys: u8, base_height: u32) -> Result<Self, ArchiveError> {
        let timing = ScheduledContext::new(log_context, base_height)?;
        let mut hash = Sha256::new(); hash.update(b"ats-compact/scheduled-profile/v1\0");
        hash.update(log_context); hash.update((base_height as u64).to_be_bytes());
        let compact = CompactContext::new(hash.finalize().into(), density, max_keys).ok_or(ArchiveError::InvalidInterval)?;
        Ok(Self { compact, timing })
    }
    pub fn compact(self) -> CompactContext { self.compact }
    pub fn timing(self) -> ScheduledContext { self.timing }
    pub fn base_height(self) -> u32 { self.timing.base_height() }
    pub fn cover(self, count: usize) -> Vec<Interval> { self.timing.cover(count) }
    pub fn checkpoint(self, count: usize, roots: &[Hash]) -> Option<Checkpoint> {
        checkpoint_for_cover(&self.compact.chronology().binding(), count, &self.cover(count), roots)
    }
}

pub fn verify_scheduled_compact_history(context: ScheduledCompactContext, cp: Checkpoint, key: &Hash, proof: &CompactHistoryProof) -> Option<Vec<Occurrence>> {
    Some(verify_roots_for(context.compact, cp, &context.cover(cp.count), key, &proof.roots, true)?.1)
}
pub fn verify_scheduled_compact_summary(context: ScheduledCompactContext, cp: Checkpoint, key: &Hash, proof: &CompactSummaryProof) -> Option<CompactAnswer> {
    Some(verify_roots_for(context.compact, cp, &context.cover(cp.count), key, &proof.roots, false)?.0)
}
pub fn verify_scheduled_compact_latest(context: ScheduledCompactContext, cp: Checkpoint, key: &Hash, proof: &CompactSummaryProof) -> Option<Option<Occurrence>> {
    Some(verify_scheduled_compact_summary(context, cp, key, proof)?.latest)
}
pub fn verify_scheduled_compact_suffix_absence(context: ScheduledCompactContext, cp: Checkpoint, key: &Hash, start: usize, proof: &CompactSummaryProof) -> bool {
    start <= cp.count && verify_scheduled_compact_latest(context, cp, key, proof).is_some_and(|last| last.is_none_or(|last| last.position < start))
}
pub fn verify_scheduled_compact_source(context: ScheduledCompactContext, cp: Checkpoint, position: usize, proof: &SharedSourceProof) -> Option<Event> {
    if position >= cp.count || context.checkpoint(cp.count, &proof.inclusion.roots)? != cp { return None; }
    let intervals = context.cover(cp.count); let target = Interval { start: position, height: 0 };
    let (index, ancestor) = intervals.into_iter().enumerate().find(|(_, interval)| interval.contains(target))?;
    let root = shared_leaf(context.compact.chronology(), position, proof.event)?;
    (verify_shared_path(context.compact.chronology(), target, ancestor, root, &proof.inclusion.path)? == proof.inclusion.roots[index]).then_some(proof.event)
}
/// Chronological preservation only. All compact index semantics require audit.
pub fn verify_scheduled_compact_extension(context: ScheduledCompactContext, old: Checkpoint, new: Checkpoint, proof: &SharedExtensionProof) -> bool {
    let Some(suffix) = context.timing.range(old.count, new.count, new.count) else { return false; };
    let prior = context.cover(old.count);
    if proof.suffix_roots.len() != suffix.len() || context.checkpoint(old.count, &proof.old_roots) != Some(old) { return false; }
    let mut labels = proof.merge_labels.iter(); let mut stack = Vec::<(Interval, Hash)>::new();
    for (interval, &root) in prior.into_iter().zip(&proof.old_roots).chain(suffix.into_iter().zip(&proof.suffix_roots)) {
        stack.push((interval, root));
        while stack.len() >= 2 {
            let len = stack.len(); let (a, left) = stack[len - 2]; let (b, right) = stack[len - 1];
            let Some(parent) = crate::chronology::parent(a, b) else { break; };
            if !context.timing.ready(parent, new.count) { break; }
            let Some(&label) = labels.next() else { return false; };
            let Some(root) = shared_branch(context.compact.chronology(), parent, label, [left, right]) else { return false; };
            stack.truncate(len - 2); stack.push((parent, root));
        }
    }
    if labels.next().is_some() { return false; }
    let intervals = context.cover(new.count);
    if stack.len() != intervals.len() || !stack.iter().zip(intervals).all(|((actual, _), expected)| *actual == expected) { return false; }
    let roots: Vec<_> = stack.into_iter().map(|(_, root)| root).collect();
    context.checkpoint(new.count, &roots) == Some(new)
}

#[derive(Debug)]
struct QueuedRun { interval: Interval, entries: Vec<RunEntry>, root: Hash }
#[derive(Debug)]
struct Queue { slots: [Option<QueuedRun>; 4], head: usize, len: usize }
impl Default for Queue { fn default() -> Self { Self { slots: std::array::from_fn(|_| None), head: 0, len: 0 } } }
impl Queue {
    fn push(&mut self, run: QueuedRun) -> Result<(), ArchiveError> {
        if self.len == 4 { return Err(ArchiveError::Invariant); }
        if self.len != 0 {
            let previous = self.slots[(self.head + self.len - 1) % 4].as_ref().ok_or(ArchiveError::Invariant)?;
            if previous.interval.height != run.interval.height || previous.interval.end() != Some(run.interval.start) { return Err(ArchiveError::Invariant); }
        }
        self.slots[(self.head + self.len) % 4] = Some(run); self.len += 1; Ok(())
    }
    fn pop(&mut self) -> Option<QueuedRun> {
        if self.len == 0 { return None; }
        let value = self.slots[self.head].take(); self.head = (self.head + 1) % 4; self.len -= 1; value
    }
    fn heap_bytes(&self) -> usize { self.slots.iter().flatten().map(|run| run.entries.capacity() * std::mem::size_of::<RunEntry>()).sum() }
}
#[derive(Debug, Default)]
struct Level { ready: Queue, active: Option<CompactIntervalJob> }
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ScheduledCompactMemory { pub archive: CompactMemory, pub levels: usize, pub queued_runs: usize,
    pub active_jobs: usize, pub publication: usize, pub pending_jobs: usize }
impl ScheduledCompactMemory {
    pub fn heap_bytes(self) -> usize { self.archive.heap_bytes() + self.levels + self.queued_runs + self.active_jobs + self.publication }
}
fn quota(base: u32) -> usize { (((2 * COMPACT_INTERVAL_STEP_FACTOR) as u128) << base).min(usize::MAX as u128) as usize }

/// Complete digest-event controller. For fixed b, every append uses at most
/// O(kappa + 2^b log L) model work. Allocation/free latency, raw work, randomness
/// and signatures are additional. Its checkpoints still require semantic audit.
#[derive(Debug)]
pub struct ScheduledCompactArchive {
    context: ScheduledCompactContext, core: CompactArchive, levels: Vec<Level>,
    publication: ReadyCheckpointCache, work: SchedulerWork, live_jobs: usize,
    publication_recomputed_hashes: usize,
}
impl ScheduledCompactArchive {
    pub fn new(context: ScheduledCompactContext) -> Self {
        let publication = ReadyCheckpointCache::with_binding(context.timing, context.compact.chronology().binding(), 0);
        let mut core = CompactArchive::from_publication(context.compact, publication.empty(), publication.checkpoint().expect("new fold cache"));
        core.schedule = Some(context.timing);
        Self { context, core, levels: Vec::new(), publication, work: SchedulerWork::default(), live_jobs: 0,
            publication_recomputed_hashes: 0 }
    }
    pub fn context(&self) -> ScheduledCompactContext { self.context }
    pub fn len(&self) -> usize { self.core.len() }
    pub fn is_empty(&self) -> bool { self.core.is_empty() }
    pub fn distinct(&self) -> usize { self.core.distinct() }
    pub fn work(&self) -> SchedulerWork { self.work }
    pub fn publication_work(&self) -> PublicationWork { self.publication.work() }
    pub fn publication_recomputed_hashes(&self) -> usize { self.publication_recomputed_hashes }
    pub fn compact_work(&self) -> CompactWork {
        let mut work = self.core.work;
        for job in self.levels.iter().filter_map(|level| level.active.as_ref()) { work += job.work(); }
        work
    }
    /// Includes incomplete jobs and publication-root recomputation. Excludes
    /// the caller's four-hash context construction, randomness and later queries.
    pub fn index_hashes(&self) -> usize { self.core.work.source_hashes + self.work.job_hashes + self.publication.work().hashes() + self.publication_recomputed_hashes }
    pub fn memory(&self) -> ScheduledCompactMemory {
        ScheduledCompactMemory { archive: self.core.memory(), levels: self.levels.capacity() * std::mem::size_of::<Level>(),
            queued_runs: self.levels.iter().map(|level| level.ready.heap_bytes()).sum(),
            active_jobs: self.levels.iter().filter_map(|level| level.active.as_ref()).map(CompactIntervalJob::heap_bytes).sum(),
            publication: self.publication.heap_bytes(), pending_jobs: self.live_jobs }
    }
    pub fn checkpoint(&self, count: usize) -> Result<Checkpoint, ArchiveError> { self.core.checkpoint(count) }
    pub fn prove_history(&self, count: usize, key: &Hash) -> Result<(CompactHistoryProof, CompactQueryWork), ArchiveError> { self.core.prove_history(count, key) }
    pub fn prove_summary(&self, count: usize, key: &Hash) -> Result<(CompactSummaryProof, CompactQueryWork), ArchiveError> { self.core.prove_summary(count, key) }
    pub fn prove_suffix_absence(&self, count: usize, key: &Hash, start: usize) -> Result<(CompactSummaryProof, CompactQueryWork), ArchiveError> { self.core.prove_suffix_absence(count, key, start) }
    pub fn prove_source(&self, count: usize, position: usize) -> Result<(SharedSourceProof, CompactQueryWork), ArchiveError> { self.core.prove_source(count, position) }
    pub fn prove_extension(&self, old: usize, new: usize) -> Result<(SharedExtensionProof, CompactQueryWork), ArchiveError> { self.core.prove_extension(old, new) }
    pub fn seed_transcript(&self, count: usize) -> Result<Vec<BucketSeed>, ArchiveError> {
        self.checkpoint(count)?; let mut seeds = Vec::new(); if count == 0 { return Ok(seeds); }
        for height in 1..=count.ilog2() {
            if let Some(interval) = self.context.timing.released(count, height) {
                let seed = if let Ok(reference) = self.core.node(interval) {
                    if reference.kind() == LARGE { Some(self.core.large[reference.index()].seed) } else { None }
                } else {
                    let job = self.levels.get(height as usize).and_then(|level| level.active.as_ref()).ok_or(ArchiveError::Invariant)?;
                    if job.interval() != interval { return Err(ArchiveError::Invariant); } job.seed()
                };
                if let Some(seed) = seed { seeds.push(seed); }
            }
        }
        Ok(seeds)
    }
    fn enqueue(&mut self, run: QueuedRun) -> Result<(), ArchiveError> {
        let level = run.interval.height as usize; self.levels[level].ready.push(run)?;
        self.work.queue_pushes += 1; self.work.peak_queue_len = self.work.peak_queue_len.max(self.levels[level].ready.len); Ok(())
    }
    pub fn append(&mut self, event: Event, mut sample: impl FnMut(Interval) -> BucketSeed) -> Result<ScheduledAppendWork, ArchiveError> {
        let before = self.work; let old_publication = self.publication.work().hashes() + self.publication_recomputed_hashes;
        let old_descriptors = self.core.work.storage.descriptor_items_at_growth + self.core.directory.work().descriptor_items_at_growth;
        let (interval, entry) = self.core.ingest(event)?; let count = self.len(); let wanted = count.ilog2() as usize + 1;
        if self.levels.len() < wanted {
            if self.levels.len() == self.levels.capacity() { self.work.level_items_at_growth += self.levels.len(); }
            self.levels.push(Level::default());
        }
        self.enqueue(QueuedRun { interval, entries: vec![entry], root: entry.group.hash })?;
        self.work.height_visits += 1;
        for height in 1..wanted {
            self.work.height_visits += 1;
            if let Some(interval) = self.context.timing.released(count, height as u32) {
                if self.levels[height].active.is_some() { return Err(ArchiveError::Invariant); }
                let (a, b) = interval.children().ok_or(ArchiveError::Invariant)?;
                let available = if height as u32 <= self.context.base_height() { count } else { count - 1 };
                if !self.context.timing.ready(a, available) || !self.context.timing.ready(b, available) { return Err(ArchiveError::Invariant); }
                let left = self.levels[height - 1].ready.pop().ok_or(ArchiveError::Invariant)?;
                let right = self.levels[height - 1].ready.pop().ok_or(ArchiveError::Invariant)?;
                if (left.interval, right.interval) != (a, b) { return Err(ArchiveError::Invariant); }
                self.work.queue_pops += 2;
                let job = CompactIntervalJob::new(self.context.compact, interval, left.entries, right.entries,
                    [left.root, right.root], &self.core.directory, &mut sample)?;
                self.levels[height].active = Some(job); self.live_jobs += 1; self.work.jobs_started += 1;
                self.work.peak_live_jobs = self.work.peak_live_jobs.max(self.live_jobs);
            }
            if let Some(job) = self.levels[height].active.as_mut() {
                let previous = job.work(); let used = job.advance(&self.core.events, &self.core.directory, quota(self.context.base_height()))?;
                let after = job.work(); self.work.job_steps += used;
                self.work.job_hashes += after.index_hashes() - previous.index_hashes();
                self.work.job_allocations += after.job_allocations - previous.job_allocations;
                let deadline = self.context.timing.ready_at(job.interval()).ok_or(ArchiveError::Invariant)?;
                if deadline < count || (deadline == count && !job.complete()) { return Err(ArchiveError::Invariant); }
                if job.complete() {
                    let interval = job.interval(); let root = job.root().ok_or(ArchiveError::Invariant)?;
                    let product = self.levels[height].active.take().ok_or(ArchiveError::Invariant)?.finish()?;
                    let entries = self.core.accept_product(interval, product)?; self.live_jobs -= 1; self.work.jobs_completed += 1;
                    self.enqueue(QueuedRun { interval, entries, root })?;
                }
            }
        }
        let mut root_work = CompactQueryWork::default();
        let cp = self.publication.advance(count, |interval| self.core.root(interval, &mut root_work))?;
        self.publication_recomputed_hashes += root_work.outer_recomputed_hashes;
        self.core.work.source_event_reads += root_work.source_event_reads;
        self.core.work.publication_hashes = self.publication.work().hashes() + self.publication_recomputed_hashes;
        self.core.work.storage += self.core.checkpoints.push(cp.root)?;
        self.work.appends += 1; self.core.failed = false;
        Ok(ScheduledAppendWork { count, height_visits: self.work.height_visits - before.height_visits,
            job_steps: self.work.job_steps - before.job_steps,
            job_step_limit: (((2 * COMPACT_INTERVAL_STEP_FACTOR) as u128) << self.context.base_height()) * wanted as u128,
            job_hashes: self.work.job_hashes - before.job_hashes,
            publication_hashes: self.core.work.publication_hashes - old_publication,
            storage_descriptors_at_growth: self.core.work.storage.descriptor_items_at_growth + self.core.directory.work().descriptor_items_at_growth - old_descriptors,
            level_items_at_growth: self.work.level_items_at_growth - before.level_items_at_growth })
    }
}

#[cfg(test)]
#[path = "compact_scheduled_tests.rs"]
mod tests;
