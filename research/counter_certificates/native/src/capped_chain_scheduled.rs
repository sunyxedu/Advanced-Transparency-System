//! Bounded mixed-node service on the unchanged global windows. Classification
//! is frozen at source closure, not reconstructed from a later distinct count.
//! Plain starts consume children but allocate no set job or seed disclosure.
use super::*;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CappedScheduledAppend { pub checkpoint: Checkpoint, pub disclosures: Vec<SetChainSeed> }
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct CappedControlWork {
    pub service: SetChainControlWork, pub classified: usize, pub full_classified: usize, pub plain_classified: usize,
    pub classification_peeks: usize, pub classification_pops: usize, pub peak_classification_len: usize,
    pub plain_completed: usize,
}
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct CappedControlMemory {
    pub height_rows: usize, pub row_capacity: usize, pub pending_classifications: usize, pub pending_jobs: usize,
    pub queued_entries: usize, pub queued_runs: usize, pub queued_rows: usize, pub queued_row_capacity: usize,
    pub queued_mass: usize, pub job_mass: usize, pub row_heap_bytes: usize, pub queue_heap_bytes: usize,
    pub job_heap_bytes: usize, pub header_bytes: usize,
}
impl CappedControlMemory { pub fn heap_bytes(self) -> usize { self.row_heap_bytes + self.queue_heap_bytes + self.job_heap_bytes } }
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ScheduledCappedMemory { pub archive: CappedArchiveMemory, pub control: CappedControlMemory, pub header_bytes: usize }
impl ScheduledCappedMemory { pub fn heap_bytes(self) -> usize { self.archive.heap_bytes() + self.control.heap_bytes() } }
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ScheduledCappedAuditMemory { pub audit: CappedAuditMemory, pub control: CappedControlMemory, pub header_bytes: usize }
impl ScheduledCappedAuditMemory { pub fn heap_bytes(self) -> usize { self.audit.heap_bytes() + self.control.heap_bytes() } }

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Classification { interval: Interval, indexed: bool }
#[derive(Debug, Default)]
struct Classes { slots: [Option<Classification>; 2], head: usize, len: usize }
impl Classes {
    fn push(&mut self, value: Classification) -> Result<()> {
        if self.len == 2 { return Err(CappedArchiveError::Invariant); }
        if self.len > 0 {
            let prior = self.slots[(self.head + self.len - 1) & 1].ok_or(CappedArchiveError::Invariant)?;
            if prior.interval.height != value.interval.height || prior.interval.end() != Some(value.interval.start) {
                return Err(CappedArchiveError::Invariant);
            }
        }
        self.slots[(self.head + self.len) & 1] = Some(value); self.len += 1; Ok(())
    }
    fn first(&self) -> Option<Classification> { if self.len == 0 { None } else { self.slots[self.head] } }
    fn pop(&mut self) -> Option<Classification> {
        if self.len == 0 { return None; }
        let value = self.slots[self.head].take(); self.head ^= 1; self.len -= 1; value
    }
}
#[derive(Debug, Default)]
struct Queue { slots: [Option<Front>; 4], head: usize, len: usize }
impl Queue {
    fn push(&mut self, value: Front) -> Result<()> {
        if self.len == 4 { return Err(CappedArchiveError::Invariant); }
        if self.len > 0 {
            let prior = &self.slots[(self.head + self.len - 1) & 3].as_ref().ok_or(CappedArchiveError::Invariant)?.interval;
            if prior.height != value.interval.height || prior.end() != Some(value.interval.start) { return Err(CappedArchiveError::Invariant); }
        }
        self.slots[(self.head + self.len) & 3] = Some(value); self.len += 1; Ok(())
    }
    fn pop(&mut self) -> Option<Front> {
        if self.len == 0 { return None; }
        let value = self.slots[self.head].take(); self.head = (self.head + 1) & 3; self.len -= 1; value
    }
}
#[derive(Debug, Default)]
struct Level {
    queue: Queue, classes: Classes, job: Option<SetIntervalJob>, disclosed: Option<SetChainSeed>, plain: Option<Interval>,
}
#[derive(Debug, Default)]
struct Controller { levels: Vec<Level>, preparing: usize, finalizing: usize, live: usize, work: CappedControlWork }
impl Controller {
    fn level(&mut self, height: usize) -> Result<()> {
        if height > self.levels.len() || height >= usize::BITS as usize { return Err(CappedArchiveError::Invariant); }
        if height == self.levels.len() {
            if height == self.levels.capacity() {
                let capacity = height.checked_mul(2).ok_or(CappedArchiveError::SizeOverflow)?.max(1);
                capacity.checked_mul(size_of::<Level>()).filter(|&b| b <= isize::MAX as usize).ok_or(CappedArchiveError::SizeOverflow)?;
                self.levels.try_reserve_exact(capacity - height).map_err(|_| CappedArchiveError::Allocation)?;
                self.work.service.level_allocations += 1; self.work.service.level_items_at_growth += height;
            }
            self.levels.push(Level::default());
        }
        Ok(())
    }
    fn enqueue(&mut self, front: Front) -> Result<()> {
        let height = front.interval.height as usize; self.level(height)?;
        self.levels[height].queue.push(front)?; self.work.service.queue_pushes += 1;
        self.work.service.peak_queue_len = self.work.service.peak_queue_len.max(self.levels[height].queue.len); Ok(())
    }
    /// O(v_2(count)) body, O(L) total. Both replay roles call this immediately
    /// after their own canonical Event, before processing this tick's releases.
    fn classify(&mut self, count: usize, distinct: usize) -> Result<()> {
        if count == 0 || distinct == 0 || distinct > count { return Err(CappedArchiveError::Invariant); }
        for height in 1..=count.trailing_zeros() {
            let mass = 1usize << height; let interval = Interval { start: count - mass, height };
            self.level(height as usize)?; let classes = &mut self.levels[height as usize].classes;
            classes.push(Classification { interval, indexed: mass <= distinct })?;
            self.work.classified += 1; self.work.full_classified += usize::from(mass <= distinct);
            self.work.plain_classified += usize::from(mass > distinct);
            self.work.peak_classification_len = self.work.peak_classification_len.max(classes.len);
        }
        Ok(())
    }
    fn indexed(&mut self, interval: Interval) -> Result<bool> {
        self.work.classification_peeks += 1;
        let value = self.levels.get(interval.height as usize).and_then(|l| l.classes.first()).ok_or(CappedArchiveError::Invariant)?;
        if value.interval != interval { return Err(CappedArchiveError::Invariant); } Ok(value.indexed)
    }
    /// Returns a completed Plain node, or starts one resumable FullSet job.
    fn start(&mut self, context: CappedChainContext, interval: Interval, mode: PackedSetMode, cap: usize,
        work: &mut CappedChronologyWork) -> Result<Option<Front>>
    {
        let height = interval.height as usize;
        let level = self.levels.get_mut(height).ok_or(CappedArchiveError::Invariant)?;
        if height == 0 || level.job.is_some() || level.disclosed.is_some() { return Err(CappedArchiveError::Invariant); }
        let class = level.classes.pop().ok_or(CappedArchiveError::Invariant)?; self.work.classification_pops += 1;
        if class.interval != interval { return Err(CappedArchiveError::Invariant); }
        let (a,b) = interval.children().ok_or(CappedArchiveError::Invariant)?;
        let left = self.levels[height - 1].queue.pop().ok_or(CappedArchiveError::Invariant)?; self.work.service.queue_pops += 1;
        let right = self.levels[height - 1].queue.pop().ok_or(CappedArchiveError::Invariant)?; self.work.service.queue_pops += 1;
        if (left.interval,right.interval) != (a,b) { return Err(CappedArchiveError::Invariant); }
        if !class.indexed {
            let front = plain_front(context,interval,left,right,work)?;
            self.levels[height].plain = Some(interval); self.work.plain_completed += 1; Ok(Some(front))
        } else {
            let left = (left.run.ok_or(CappedArchiveError::Invariant)?,left.root);
            let right = (right.run.ok_or(CappedArchiveError::Invariant)?,right.root);
            let job = SetIntervalJob::new(context.chain(),left,right,mode,cap)?;
            work.intervals.include(job.work(),false); self.levels[height].job = Some(job); self.levels[height].plain = None;
            self.live += 1; self.work.service.jobs_started += 1;
            self.work.service.peak_live_jobs = self.work.service.peak_live_jobs.max(self.live); Ok(None)
        }
    }
    fn plain_phase(&self, interval: Interval) -> Result<bool> {
        let l = self.levels.get(interval.height as usize).ok_or(CappedArchiveError::Invariant)?;
        if l.plain == Some(interval) { return Ok(true); }
        if !l.job.as_ref().is_some_and(|j|j.interval() == interval) { return Err(CappedArchiveError::Invariant); } Ok(false)
    }
    fn take_complete(&mut self, height: usize, work: &mut CappedChronologyWork) -> Result<(Front,Option<SetIntervalTable>)> {
        if !self.levels[height].job.as_ref().is_some_and(SetIntervalJob::complete) { return Err(CappedArchiveError::Invariant); }
        let product = self.levels[height].job.take().unwrap().finish()?;
        self.preparing &= !(1usize << height); self.finalizing &= !(1usize << height);
        self.live -= 1; self.work.service.jobs_completed += 1;
        Ok(full_front(product,work))
    }
    /// Reporting only; operational ticks iterate release events and active bits.
    fn memory(&self) -> CappedControlMemory {
        let mut m = CappedControlMemory { height_rows:self.levels.len(),row_capacity:self.levels.capacity(),pending_jobs:self.live,
            row_heap_bytes:self.levels.capacity()*size_of::<Level>(),header_bytes:size_of::<Self>(),..Default::default() };
        for level in &self.levels {
            m.pending_classifications += level.classes.len; m.queued_entries += level.queue.len;
            for front in level.queue.slots.iter().flatten() {
                if let Some(run) = &front.run {
                    let r = run.memory(); m.queued_runs += 1; m.queued_rows += r.entries;
                    m.queued_row_capacity += r.entry_capacity; m.queue_heap_bytes += r.heap_bytes;
                    m.queued_mass += 1usize << front.interval.height;
                }
            }
            if let Some(job) = &level.job { m.job_mass += 1usize << job.interval().height; m.job_heap_bytes += job.heap_bytes(); }
        }
        m
    }
}
struct Service<'a> { job: &'a mut SetIntervalJob, ledger: &'a mut SetChainIntervalWork, before: SetChainIntervalWork }
impl<'a> Service<'a> {
    fn new(job: &'a mut SetIntervalJob, ledger: &'a mut SetChainIntervalWork) -> Self {
        let before = SetChainIntervalWork::snapshot(job); Self { job,ledger,before }
    }
}
impl Drop for Service<'_> { fn drop(&mut self) { self.ledger.include_delta(self.before,SetChainIntervalWork::snapshot(self.job)); } }

#[path = "capped_chain_scheduled_producer.rs"]
mod producer;
pub use producer::ScheduledCappedChainArchive;
#[path = "capped_chain_scheduled_audit.rs"]
mod audit;
pub use audit::ScheduledCappedChainAudit;
#[cfg(test)]
#[path = "capped_chain_scheduled_tests.rs"]
mod tests;
