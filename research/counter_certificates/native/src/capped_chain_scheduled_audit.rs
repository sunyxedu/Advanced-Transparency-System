use super::*;

/// Independent Event replay. Original closure classifications are bounded
/// per-height state; no old source or historical distinct-count array survives.
#[derive(Debug)]
pub struct ScheduledCappedChainAudit {
    schedule: SetChainSchedule, pub(super) core: CappedChainAudit, pub(super) control: Controller,
    pending: [Option<SetChainSeed>;2],
}
impl ScheduledCappedChainAudit {
    pub fn new(context: CappedChainContext, failure_bits: u16) -> Result<Self> {
        let schedule = SetChainSchedule::new(context.chain(),failure_bits).ok_or(CappedArchiveError::InvalidSchedule)?;
        Ok(Self {schedule,core:CappedChainAudit::new(context)?,control:Controller::default(),pending:[None;2]})
    }
    pub fn context(&self) -> CappedChainContext {self.core.context()}
    pub fn schedule(&self) -> SetChainSchedule {self.schedule}
    pub fn current(&self) -> Result<Checkpoint> {self.core.current()}
    pub fn work(&self) -> CappedAuditWork {self.core.work()}
    pub fn control_work(&self) -> CappedControlWork {self.control.work}
    pub fn memory(&self) -> ScheduledCappedAuditMemory {
        ScheduledCappedAuditMemory {audit:self.core.memory(),control:self.control.memory(),header_bytes:size_of::<Self>()}
    }
    pub fn append(&mut self, event: Event, transcript: &CappedScheduledAppend) -> Result<Checkpoint> {
        self.append_budgeted(event,transcript,usize::MAX)
    }
    pub(super) fn append_budgeted(&mut self, event: Event, transcript: &CappedScheduledAppend, ceiling: usize) -> Result<Checkpoint> {
        if self.core.failed {return Err(CappedArchiveError::Failed);}
        let count = self.core.current()?.count.checked_add(1).ok_or(CappedArchiveError::SizeOverflow)?; self.core.failed = true;
        if transcript.checkpoint.count!=count || transcript.disclosures.len()>2 {return Err(CappedArchiveError::InvalidTranscript);}
        let (frame,leaf) = self.core.ingest(event)?;
        if frame.count!=count {return Err(CappedArchiveError::Invariant);}
        self.control.enqueue(leaf)?; self.control.classify(count,frame.distinct)?;
        self.control.work.service.disclosure_checks += 1;
        let mut incoming = transcript.disclosures.iter(); let mut pending = [None;2]; let mut next = 0;
        for interval in self.schedule.disclosures(count).into_iter().flatten() {
            if !self.control.indexed(interval)? {continue;}
            let seed = *incoming.next().ok_or(CappedArchiveError::InvalidTranscript)?;
            if seed.interval!=interval {return Err(CappedArchiveError::InvalidTranscript);}
            self.core.work.transcript_entries += 1; self.control.work.service.disclosed += 1;
            pending[next] = Some(seed); next += 1;
        }
        if incoming.next().is_some() {return Err(CappedArchiveError::InvalidTranscript);}
        self.control.work.service.release_checks += 1;
        let mut prior = self.pending.into_iter().flatten();
        for interval in self.schedule.audit_releases(count).into_iter().flatten() {
            if let Some(front) = self.control.start(self.context(),interval,PackedSetMode::Root,1,&mut self.core.work.chronology)? {
                let ready = self.core.accept(front,None)?; self.control.enqueue(ready)?;
            } else {
                let seed = prior.next().ok_or(CappedArchiveError::Invariant)?;
                if seed.interval!=interval {return Err(CappedArchiveError::Invariant);}
                let height = interval.height as usize; self.control.levels[height].disclosed = Some(seed);
                self.control.preparing |= 1usize << height; self.control.finalizing |= 1usize << height;
            }
        }
        if prior.next().is_some() {return Err(CappedArchiveError::Invariant);}
        let mut active = self.control.finalizing;
        while active!=0 {
            let height = active.trailing_zeros() as usize; active &= active-1; self.control.work.service.finalize_visits += 1;
            let level = &mut self.control.levels[height]; let seed = level.disclosed.ok_or(CappedArchiveError::Invariant)?;
            let job = level.job.as_mut().ok_or(CappedArchiveError::Invariant)?; let interval = job.interval();
            if seed.interval!=interval {return Err(CappedArchiveError::Invariant);}
            let window = self.schedule.window(interval).ok_or(CappedArchiveError::Invariant)?;
            if count < window.finalize_start || count > window.deadline {return Err(CappedArchiveError::Invariant);}
            let mut remaining = window.audit_quota.min(ceiling);
            {
                let service = Service::new(job,&mut self.core.work.chronology.intervals);
                if self.control.preparing & (1usize << height)!=0 {
                    self.control.work.service.prepare_visits += 1;
                    let used = service.job.advance_prepare(remaining,|i,t|(i==interval && t==0).then_some(seed.seed))?;
                    remaining = remaining.checked_sub(used).ok_or(CappedArchiveError::Invariant)?;
                    if service.job.prepared() {self.control.preparing &= !(1usize << height);}
                    else if remaining!=0 {return Err(CappedArchiveError::Invariant);}
                }
                if remaining > 0 && self.control.preparing & (1usize << height)==0 {service.job.advance_finalize(remaining)?;}
            }
            if !job.complete() && count==window.deadline {return Err(CappedArchiveError::FinalizationDeadline(interval));}
            if job.complete() {
                let (front,table) = self.control.take_complete(height,&mut self.core.work.chronology)?;
                let ready = self.core.accept(front,table)?; self.control.enqueue(ready)?; self.control.levels[height].disclosed = None;
            }
        }
        let checkpoint = self.core.publish(frame,transcript.checkpoint)?;
        self.pending = pending; self.control.work.service.appends += 1; Ok(checkpoint)
    }
}
