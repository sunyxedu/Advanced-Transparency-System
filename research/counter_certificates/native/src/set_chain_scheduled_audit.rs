use super::*;

/// Own-source replay in the fixed finalization windows. Only pending
/// disclosures, current key heads, bounded queues/jobs and recent roots survive.
#[derive(Debug)]
pub struct ScheduledSetChainAudit {
    schedule: SetChainSchedule, pub(super) core: SetChainAudit, pub(super) control: Controller,
    pending: [Option<SetChainSeed>; 2],
}
impl ScheduledSetChainAudit {
    pub fn new(schedule: SetChainSchedule) -> Self {
        Self { schedule, core: SetChainAudit::new(schedule.context()), control: Controller::default(), pending: [None; 2] }
    }
    pub fn context(&self) -> SetChainContext { self.schedule.context() }
    pub fn schedule(&self) -> SetChainSchedule { self.schedule }
    pub fn current(&self) -> Result<Checkpoint> { self.core.current() }
    pub fn work(&self) -> SetChainAuditWork { self.core.work() }
    pub fn control_work(&self) -> SetChainControlWork { self.control.work }
    pub fn memory(&self) -> ScheduledSetChainAuditMemory {
        ScheduledSetChainAuditMemory { audit: self.core.memory(), control: self.control.memory(), header_bytes: size_of::<Self>() }
    }
    pub fn append(&mut self, event: Event, transcript: &SetChainScheduledAppend) -> Result<Checkpoint> {
        self.append_budgeted(event, transcript, usize::MAX)
    }
    pub(super) fn append_budgeted(&mut self, event: Event, transcript: &SetChainScheduledAppend, ceiling: usize) -> Result<Checkpoint> {
        if self.core.failed { return Err(SetChainArchiveError::Failed); }
        let count = self.core.current()?.count.checked_add(1).ok_or(SetChainArchiveError::SizeOverflow)?; self.core.failed = true;
        let expected = self.schedule.disclosures(count); self.control.work.disclosure_checks += 1;
        if transcript.checkpoint.count != count || transcript.disclosures.len() != expected.iter().flatten().count() {
            return Err(SetChainArchiveError::InvalidTranscript);
        }
        let mut pending = [None; 2];
        for (j, (seed, interval)) in transcript.disclosures.iter().zip(expected.into_iter().flatten()).enumerate() {
            self.core.work.transcript_entries += 1;
            if seed.interval != interval { return Err(SetChainArchiveError::InvalidTranscript); }
            pending[j] = Some(*seed); self.control.work.disclosed += 1;
        }
        let leaf = self.core.ingest(event)?; self.control.enqueue(leaf)?;
        self.control.work.release_checks += 1; let starts = self.schedule.audit_releases(count);
        if self.pending.iter().flatten().count() != starts.iter().flatten().count() { return Err(SetChainArchiveError::Invariant); }
        for (seed, interval) in self.pending.into_iter().flatten().zip(starts.into_iter().flatten()) {
            if seed.interval != interval { return Err(SetChainArchiveError::Invariant); }
            self.control.start(self.context(), interval, PackedSetMode::Root, 1, &mut self.core.work.build.intervals)?;
            let height = interval.height as usize; self.control.levels[height].disclosed = Some(seed);
            self.control.preparing |= 1usize << height; self.control.finalizing |= 1usize << height;
        }
        let mut active = self.control.finalizing;
        while active != 0 {
            let height = active.trailing_zeros() as usize; active &= active - 1; self.control.work.finalize_visits += 1;
            let level = &mut self.control.levels[height]; let seed = level.disclosed.ok_or(SetChainArchiveError::Invariant)?;
            let job = level.job.as_mut().ok_or(SetChainArchiveError::Invariant)?; let interval = job.interval();
            if seed.interval != interval { return Err(SetChainArchiveError::Invariant); }
            let window = self.schedule.window(interval).ok_or(SetChainArchiveError::Invariant)?;
            if count < window.finalize_start || count > window.deadline { return Err(SetChainArchiveError::Invariant); }
            let mut remaining = window.audit_quota.min(ceiling);
            {
                let service = Service::new(job, &mut self.core.work.build.intervals);
                if self.control.preparing & (1usize << height) != 0 {
                    self.control.work.prepare_visits += 1;
                    let used = service.job.advance_prepare(remaining, |i, t| (i == interval && t == 0).then_some(seed.seed))?;
                    remaining = remaining.checked_sub(used).ok_or(SetChainArchiveError::Invariant)?;
                    if service.job.prepared() { self.control.preparing &= !(1usize << height); }
                    else if remaining != 0 { return Err(SetChainArchiveError::Invariant); }
                }
                if remaining > 0 && self.control.preparing & (1usize << height) == 0 { service.job.advance_finalize(remaining)?; }
            }
            if !job.complete() && count == window.deadline { return Err(SetChainArchiveError::FinalizationDeadline(interval)); }
            if job.complete() {
                let product = self.control.take_complete(height)?; let ready = self.core.accept(product)?;
                self.control.enqueue(ready)?; self.control.levels[height].disclosed = None;
            }
        }
        let checkpoint = self.core.publish(transcript.checkpoint)?; self.pending = pending; self.control.work.appends += 1; Ok(checkpoint)
    }
}
