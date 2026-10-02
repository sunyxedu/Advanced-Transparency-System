//! Independent source reconstruction in the fixed post-disclosure quarter.
use super::*;
use crate::{PerfectScheduledAppendWork, PerfectSeedRelease, PublicationWork, ReadyCheckpointCache,
    ScheduledAppendWork, ScheduledPerfectContext, SchedulerWork};
use crate::perfect_schedule::{ReadyQueue, TimedRun};

#[derive(Clone, Copy, Debug)]
struct RootAt { interval: Interval, root: Hash }
#[derive(Debug)]
struct Active { job: PerfectReplayJob, seed: Option<Option<Hash>> }
#[derive(Debug, Default)]
struct Level {
    ready: ReadyQueue<SmallCatalogEntry>, active: Option<Active>, pending: Option<PerfectSeedRelease>, recent: [Option<RootAt>; 4],
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ScheduledPerfectArchive, Event};
    use crate::perfect_oracle::{digest, events};
    #[test]
    fn scheduled_perfect_replay_overflow_missing_disclosure_and_recent_alias_fail_closed() {
        let context = ScheduledPerfectContext::new([25; 32], 4, 1).unwrap(); let mut audit = ScheduledPerfectAudit::new(context);
        audit.count = usize::MAX;
        assert_eq!(audit.append(Event { key: [0; 32], record: [0; 32] }, None, Checkpoint { count: 0, root: [0; 32] }), Err(PerfectAuditError::SizeOverflow));
        assert_eq!(audit.checkpoint(), Err(PerfectAuditError::Failed)); assert_eq!(audit.audit_work().source_hashes, 0);
        let input = events(0, 8); let mut producer = ScheduledPerfectArchive::new(context); let mut audit = ScheduledPerfectAudit::new(context);
        for (i, &event) in input.iter().enumerate() {
            let release = producer.append(event, |interval, trial| {
                let mut bytes = b"perfect-protocol-fixture/".to_vec();
                for n in [interval.start, interval.height as usize, trial] { bytes.extend((n as u64).to_be_bytes()); } Some(digest(&bytes))
            }).unwrap().disclosure;
            if i == 7 {
                assert!(audit.levels[2].pending.take().is_some());
                assert_eq!(audit.append(event, release, producer.checkpoint(8).unwrap()), Err(PerfectAuditError::DisclosureMismatch));
                assert_eq!(audit.len(), 7); assert_eq!(audit.checkpoint(), Err(PerfectAuditError::Failed));
                let w = audit.audit_work(); assert_eq!(w.interval_prepare_steps + w.interval_finalize_steps, audit.work().job_steps);
            } else { audit.append(event, release, producer.checkpoint(i + 1).unwrap()).unwrap(); }
        }
        let mut level = Level::default(); let old = Interval { start: 0, height: 0 };
        level.recent[0] = Some(RootAt { interval: old, root: [7; 32] });
        assert_eq!(recent(&[level], Interval { start: 4, height: 0 }), Err(crate::ArchiveError::Invariant));
    }
}
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ScheduledPerfectAuditMemory {
    pub levels: usize, pub queued_entries: usize, pub active_jobs: usize, pub publication: usize,
    pub live_entries: usize, pub entry_capacity: usize, pub recent_roots: usize, pub pending_disclosures: usize,
    pub heights: usize, pub queued_runs: usize, pub pending_jobs: usize,
}
impl ScheduledPerfectAuditMemory {
    pub fn heap_bytes(self) -> usize { self.levels + self.queued_entries + self.active_jobs + self.publication }
}
struct Service<'a> { active: &'a mut Active, scheduler: &'a mut SchedulerWork, before: PerfectAuditWork }
impl Drop for Service<'_> {
    fn drop(&mut self) {
        let after = self.active.job.work();
        self.scheduler.job_steps += after.interval_prepare_steps + after.interval_finalize_steps
            - self.before.interval_prepare_steps - self.before.interval_finalize_steps;
        self.scheduler.job_hashes += after.index_hashes() - self.before.index_hashes();
        self.scheduler.job_allocations += after.interval_allocations - self.before.interval_allocations;
    }
}
fn recent(levels: &[Level], interval: Interval) -> Result<Hash, crate::ArchiveError> {
    interval.end().ok_or(crate::ArchiveError::Invariant)?; let slot = (interval.start >> interval.height) % 4;
    let value = levels.get(interval.height as usize).and_then(|l| l.recent[slot]).ok_or(crate::ArchiveError::Invariant)?;
    if value.interval != interval { return Err(crate::ArchiveError::Invariant); } Ok(value.root)
}

/// Only own current runs/jobs, one pending disclosure per height, recent roots
/// and publication folds are kept. No event history or producer table is used.
/// Every checkpoint is reconstructed before acceptance. Source authentication,
/// raw mapping, signatures and durable restart protection are external.
#[derive(Debug)]
pub struct ScheduledPerfectAudit {
    context: ScheduledPerfectContext, count: usize, levels: Vec<Level>, publication: ReadyCheckpointCache,
    finished: PerfectAuditWork, work: SchedulerWork, live_jobs: usize, failed: bool,
}
impl ScheduledPerfectAudit {
    pub fn new(context: ScheduledPerfectContext) -> Self {
        let publication = ReadyCheckpointCache::with_binding(context.timing(), context.perfect().chronology().binding(), 0);
        Self { context, count: 0, levels: Vec::new(), publication, finished: PerfectAuditWork::default(),
            work: SchedulerWork::default(), live_jobs: 0, failed: false }
    }
    pub fn context(&self) -> ScheduledPerfectContext { self.context }
    pub fn len(&self) -> usize { self.count }
    pub fn is_empty(&self) -> bool { self.count == 0 }
    pub fn is_failed(&self) -> bool { self.failed }
    pub fn work(&self) -> SchedulerWork { self.work }
    pub fn publication_work(&self) -> PublicationWork { self.publication.work() }
    pub fn audit_work(&self) -> PerfectAuditWork {
        let mut work = self.finished;
        for active in self.levels.iter().filter_map(|l| l.active.as_ref()) { work += active.job.work(); }
        work.publication_hashes = self.publication.work().hashes(); work
    }
    pub fn index_hashes(&self) -> usize { self.audit_work().index_hashes() }
    pub fn checkpoint(&self) -> Result<Checkpoint, PerfectAuditError> {
        if self.failed { Err(PerfectAuditError::Failed) } else { Ok(self.publication.checkpoint()?) }
    }
    pub fn memory(&self) -> ScheduledPerfectAuditMemory {
        let mut memory = ScheduledPerfectAuditMemory { levels: self.levels.capacity() * size_of::<Level>(),
            publication: self.publication.heap_bytes(), heights: self.levels.len(), pending_jobs: self.live_jobs, ..Default::default() };
        for level in &self.levels {
            memory.recent_roots += level.recent.iter().flatten().count(); memory.pending_disclosures += usize::from(level.pending.is_some());
            memory.queued_runs += level.ready.len; memory.queued_entries += level.ready.heap_bytes();
            for run in level.ready.slots.iter().flatten() { memory.live_entries += run.entries.len(); memory.entry_capacity += run.entries.capacity(); }
            if let Some(active) = &level.active {
                memory.live_entries += active.job.live_entries(); memory.entry_capacity += active.job.entry_capacity(); memory.active_jobs += active.job.heap_bytes();
            }
        } memory
    }
    fn enqueue(&mut self, run: TimedRun<SmallCatalogEntry>) -> Result<(), PerfectAuditError> {
        let height = run.interval.height as usize; let slot = (run.interval.start >> run.interval.height) % 4;
        let level = self.levels.get_mut(height).ok_or(PerfectAuditError::Invariant)?;
        let root = RootAt { interval: run.interval, root: run.root }; level.ready.push(run)?; level.recent[slot] = Some(root);
        self.work.queue_pushes += 1; self.work.peak_queue_len = self.work.peak_queue_len.max(level.ready.len); Ok(())
    }
    pub fn append(&mut self, event: Event, disclosure: Option<PerfectSeedRelease>, expected: Checkpoint)
        -> Result<PerfectScheduledAppendWork, PerfectAuditError>
    {
        if self.failed { return Err(PerfectAuditError::Failed); } self.failed = true;
        let count = self.count.checked_add(1).ok_or(PerfectAuditError::SizeOverflow)?;
        if expected.count != count { return Err(PerfectAuditError::CheckpointMismatch); }
        if disclosure.map(|r| r.interval) != self.context.disclosure(count) { return Err(PerfectAuditError::DisclosureMismatch); }
        let before = self.work; let old_publication = self.publication.work().hashes();
        let group = singleton_group(&self.context.perfect().chronology().binding(), &event.key, Occurrence { position: self.count, record: event.record })?;
        self.finished.source_hashes += 1; let mut entries = reserved(1)?;
        entries.push(SmallCatalogEntry { key: event.key, group, last_record: event.record }); self.finished.source_run_allocations += 1;
        let wanted = count.ilog2() as usize + 1;
        if self.levels.len() < wanted {
            if self.levels.len() == self.levels.capacity() { self.work.level_items_at_growth += self.levels.len(); }
            self.levels.push(Level::default());
        }
        if let Some(release) = disclosure {
            let level = self.levels.get_mut(release.interval.height as usize).ok_or(PerfectAuditError::Invariant)?;
            if level.pending.is_some() { return Err(PerfectAuditError::Invariant); } level.pending = Some(release);
        }
        self.enqueue(TimedRun { interval: Interval { start: self.count, height: 0 }, entries, root: group.hash })?;
        self.work.height_visits += 1;
        for height in 1..wanted {
            self.work.height_visits += 1;
            if let Some(interval) = self.context.audit_release(count, height as u32) {
                if self.levels[height].active.is_some() { return Err(PerfectAuditError::Invariant); }
                let (a, b) = interval.children().ok_or(PerfectAuditError::Invariant)?;
                if !self.context.timing().ready(a, count - 1) || !self.context.timing().ready(b, count - 1) { return Err(PerfectAuditError::Invariant); }
                let seed = if height == 1 { None } else {
                    let release = self.levels[height].pending.take().ok_or(PerfectAuditError::DisclosureMismatch)?;
                    if release.interval != interval { return Err(PerfectAuditError::DisclosureMismatch); } release.seed
                };
                let left = self.levels[height - 1].ready.pop().ok_or(PerfectAuditError::Invariant)?;
                let right = self.levels[height - 1].ready.pop().ok_or(PerfectAuditError::Invariant)?;
                if (left.interval, right.interval) != (a, b) { return Err(PerfectAuditError::Invariant); } self.work.queue_pops += 2;
                self.levels[height].active = Some(Active { job: PerfectReplayJob::new(self.context.perfect(), interval, left.entries, right.entries, [left.root, right.root])?, seed: Some(seed) });
                self.live_jobs += 1; self.work.jobs_started += 1; self.work.peak_live_jobs = self.work.peak_live_jobs.max(self.live_jobs);
            }
            if let Some(active) = self.levels[height].active.as_mut() {
                let interval = active.job.interval(); let window = self.context.window(interval).ok_or(PerfectAuditError::Invariant)?;
                {
                    let before = active.job.work(); let guard = Service { active, scheduler: &mut self.work, before };
                    let mut remaining = window.audit_quota;
                    if guard.active.seed.is_some() {
                        remaining -= guard.active.job.advance_prepare(remaining)?;
                        if guard.active.job.prepared() && remaining > 0 {
                            guard.active.job.bind_seed(guard.active.seed.take().ok_or(PerfectAuditError::Invariant)?)?; remaining -= 1;
                        }
                    }
                    if guard.active.seed.is_none() { guard.active.job.advance_finalize(remaining)?; }
                }
                if count > window.deadline || (count == window.deadline && !active.job.complete()) { return Err(PerfectAuditError::Invariant); }
                if active.job.complete() {
                    let active = self.levels[height].active.take().ok_or(PerfectAuditError::Invariant)?;
                    self.live_jobs -= 1; self.finished += active.job.work(); let product = active.job.finish()?;
                    self.work.jobs_completed += 1; self.enqueue(TimedRun { interval, entries: product.entries, root: product.root })?;
                }
            }
        }
        let mut reads = 0;
        let checkpoint = self.publication.advance(count, |interval| { reads += 1; recent(&self.levels, interval) })?;
        if checkpoint != expected { return Err(PerfectAuditError::CheckpointMismatch); }
        self.count = count; self.work.appends += 1; self.failed = false;
        Ok(PerfectScheduledAppendWork { scheduler: ScheduledAppendWork { count, height_visits: self.work.height_visits - before.height_visits,
            job_steps: self.work.job_steps - before.job_steps, job_step_limit: self.context.audit_step_limit(count),
            job_hashes: self.work.job_hashes - before.job_hashes, publication_hashes: self.publication.work().hashes() - old_publication,
            storage_descriptors_at_growth: 0, level_items_at_growth: self.work.level_items_at_growth - before.level_items_at_growth },
            disclosure, source_run_allocations: 1, publication_root_reads: reads, recent_roots_written: self.work.queue_pushes - before.queue_pushes })
    }
}
