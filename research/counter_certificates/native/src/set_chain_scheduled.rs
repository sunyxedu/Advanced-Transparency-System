//! Event-driven construction of the original set-chain checkpoint grammar.
//! Active-height visits consume service or complete one job. No all-height
//! polling occurs in append; memory reporting separately scans retained state.
use super::*;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SetChainScheduledAppend { pub checkpoint: Checkpoint, pub disclosures: Vec<SetChainSeed> }
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct SetChainControlWork {
    pub appends: usize, pub release_checks: usize, pub phase_checks: usize, pub disclosure_checks: usize,
    pub jobs_started: usize, pub jobs_completed: usize, pub prepare_visits: usize, pub finalize_visits: usize,
    pub disclosed: usize, pub queue_pushes: usize, pub queue_pops: usize, pub peak_queue_len: usize,
    pub peak_live_jobs: usize, pub level_allocations: usize, pub level_items_at_growth: usize,
}
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct SetChainControlMemory {
    pub height_rows: usize, pub row_capacity: usize, pub pending_jobs: usize,
    pub queued_runs: usize, pub queued_rows: usize, pub queued_row_capacity: usize,
    pub row_heap_bytes: usize, pub queue_heap_bytes: usize, pub job_heap_bytes: usize, pub header_bytes: usize,
}
impl SetChainControlMemory { pub fn heap_bytes(self) -> usize { self.row_heap_bytes + self.queue_heap_bytes + self.job_heap_bytes } }
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ScheduledSetChainMemory { pub archive: SetChainArchiveMemory, pub control: SetChainControlMemory, pub header_bytes: usize }
impl ScheduledSetChainMemory { pub fn heap_bytes(self) -> usize { self.archive.heap_bytes() + self.control.heap_bytes() } }
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ScheduledSetChainAuditMemory { pub audit: SetChainAuditMemory, pub control: SetChainControlMemory, pub header_bytes: usize }
impl ScheduledSetChainAuditMemory { pub fn heap_bytes(self) -> usize { self.audit.heap_bytes() + self.control.heap_bytes() } }

#[derive(Debug, Default)]
struct Queue { slots: [Option<(SetRun, Hash)>; 4], head: usize, len: usize }
impl Queue {
    fn push(&mut self, run: (SetRun, Hash)) -> Result<()> {
        if self.len == 4 { return Err(SetChainArchiveError::Invariant); }
        if self.len > 0 {
            let prior = &self.slots[(self.head + self.len - 1) & 3].as_ref().ok_or(SetChainArchiveError::Invariant)?.0;
            if prior.interval().height != run.0.interval().height || prior.interval().end() != Some(run.0.interval().start) {
                return Err(SetChainArchiveError::Invariant);
            }
        }
        self.slots[(self.head + self.len) & 3] = Some(run); self.len += 1; Ok(())
    }
    fn pop(&mut self) -> Option<(SetRun, Hash)> {
        if self.len == 0 { return None; }
        let run = self.slots[self.head].take(); self.head = (self.head + 1) & 3; self.len -= 1; run
    }
}
#[derive(Debug, Default)]
struct Level { queue: Queue, job: Option<SetIntervalJob>, disclosed: Option<SetChainSeed> }
#[derive(Debug, Default)]
struct Controller { levels: Vec<Level>, preparing: usize, finalizing: usize, live: usize, work: SetChainControlWork }
impl Controller {
    fn level(&mut self, height: usize) -> Result<()> {
        if height > self.levels.len() || height >= usize::BITS as usize { return Err(SetChainArchiveError::Invariant); }
        if height == self.levels.len() {
            if height == self.levels.capacity() {
                let capacity = height.checked_mul(2).ok_or(SetChainArchiveError::SizeOverflow)?.max(1);
                capacity.checked_mul(size_of::<Level>()).filter(|&b| b <= isize::MAX as usize).ok_or(SetChainArchiveError::SizeOverflow)?;
                self.levels.try_reserve_exact(capacity - height).map_err(|_| SetChainArchiveError::Allocation)?;
                self.work.level_allocations += 1; self.work.level_items_at_growth += height;
            }
            self.levels.push(Level::default());
        }
        Ok(())
    }
    fn enqueue(&mut self, run: (SetRun, Hash)) -> Result<()> {
        let height = run.0.interval().height as usize; self.level(height)?;
        self.levels[height].queue.push(run)?; self.work.queue_pushes += 1;
        self.work.peak_queue_len = self.work.peak_queue_len.max(self.levels[height].queue.len); Ok(())
    }
    fn start(&mut self, context: SetChainContext, interval: Interval, mode: PackedSetMode, cap: usize,
        ledger: &mut SetChainIntervalWork) -> Result<()>
    {
        let height = interval.height as usize; self.level(height)?;
        if height == 0 || self.levels[height].job.is_some() || self.levels[height].disclosed.is_some() {
            return Err(SetChainArchiveError::Invariant);
        }
        let (a, b) = interval.children().ok_or(SetChainArchiveError::Invariant)?;
        let left = self.levels[height - 1].queue.pop().ok_or(SetChainArchiveError::Invariant)?; self.work.queue_pops += 1;
        let right = self.levels[height - 1].queue.pop().ok_or(SetChainArchiveError::Invariant)?; self.work.queue_pops += 1;
        if (left.0.interval(), right.0.interval()) != (a, b) { return Err(SetChainArchiveError::Invariant); }
        let job = SetIntervalJob::new(context, left, right, mode, cap)?;
        ledger.include(job.work(), false); self.levels[height].job = Some(job);
        self.live += 1; self.work.jobs_started += 1; self.work.peak_live_jobs = self.work.peak_live_jobs.max(self.live); Ok(())
    }
    fn take_complete(&mut self, height: usize) -> Result<SetIntervalProduct> {
        if !self.levels[height].job.as_ref().is_some_and(SetIntervalJob::complete) { return Err(SetChainArchiveError::Invariant); }
        let product = self.levels[height].job.take().unwrap().finish()?;
        self.preparing &= !(1usize << height); self.finalizing &= !(1usize << height);
        self.live -= 1; self.work.jobs_completed += 1; Ok(product)
    }
    fn memory(&self) -> SetChainControlMemory {
        let mut m = SetChainControlMemory { height_rows: self.levels.len(), row_capacity: self.levels.capacity(),
            pending_jobs: self.live, row_heap_bytes: self.levels.capacity() * size_of::<Level>(), header_bytes: size_of::<Self>(), ..Default::default() };
        for level in &self.levels {
            for (run, _) in level.queue.slots.iter().flatten() {
                let r = run.memory(); m.queued_runs += 1; m.queued_rows += r.entries;
                m.queued_row_capacity += r.entry_capacity; m.queue_heap_bytes += r.heap_bytes;
            }
            m.job_heap_bytes += level.job.as_ref().map_or(0, SetIntervalJob::heap_bytes);
        }
        m
    }
}
struct Service<'a> { job: &'a mut SetIntervalJob, ledger: &'a mut SetChainIntervalWork, before: SetChainIntervalWork }
impl<'a> Service<'a> {
    fn new(job: &'a mut SetIntervalJob, ledger: &'a mut SetChainIntervalWork) -> Self {
        let before = SetChainIntervalWork::snapshot(job); Self { job, ledger, before }
    }
}
impl Drop for Service<'_> { fn drop(&mut self) {
    self.ledger.include_delta(self.before, SetChainIntervalWork::snapshot(self.job));
} }

#[path = "set_chain_scheduled_producer.rs"]
mod producer;
pub use producer::ScheduledSetChainArchive;
#[path = "set_chain_scheduled_audit.rs"]
mod audit;
pub use audit::ScheduledSetChainAudit;
#[cfg(test)]
#[path = "set_chain_scheduled_tests.rs"]
mod tests;
