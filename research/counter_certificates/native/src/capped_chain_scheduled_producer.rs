use super::*;

/// Conditional bounded kernel service. The existing global schedule controls
/// availability work, not the capped endpoint grammar. Hash/key widths,
/// allocator/free/callback latency and raw certification remain separate.
#[derive(Debug)]
pub struct ScheduledCappedChainArchive {
    schedule: SetChainSchedule, pub(super) core: CappedChainArchive, pub(super) control: Controller,
}
impl ScheduledCappedChainArchive {
    pub fn new(context: CappedChainContext, failure_bits: u16) -> Result<Self> {
        let schedule = SetChainSchedule::new(context.chain(),failure_bits).ok_or(CappedArchiveError::InvalidSchedule)?;
        Ok(Self { schedule,core:CappedChainArchive::new(context,1)?,control:Controller::default() })
    }
    pub fn context(&self) -> CappedChainContext { self.core.context() }
    pub fn schedule(&self) -> SetChainSchedule { self.schedule }
    /// Includes private ingested state after failure; authenticate current()
    /// only after that method succeeds.
    pub fn len(&self) -> usize { self.core.heads.len() }
    pub fn is_empty(&self) -> bool { self.len() == 0 }
    pub fn current(&self) -> Result<Checkpoint> { self.core.current() }
    pub fn checkpoint(&self, count: usize) -> Result<Checkpoint> { self.core.checkpoint(count) }
    pub fn checkpoint_with_work(&self, count: usize) -> Result<(Checkpoint,CappedArchiveQueryWork)> { self.core.checkpoint_with_work(count) }
    pub fn work(&self) -> CappedArchiveWork { self.core.work() }
    pub fn control_work(&self) -> CappedControlWork { self.control.work }
    pub fn memory(&self) -> ScheduledCappedMemory {
        ScheduledCappedMemory { archive:self.core.memory(),control:self.control.memory(),header_bytes:size_of::<Self>() }
    }
    pub fn latest(&self, count: usize, key: &Hash) -> Result<(CappedQueryProof,CappedArchiveQueryWork)> { self.core.latest(count,key) }
    pub fn history(&self, count: usize, key: &Hash) -> Result<(CappedQueryProof,Vec<Occurrence>,CappedArchiveQueryWork)> {
        self.core.history(count,key)
    }
    pub fn suffix_absence(&self, count: usize, key: &Hash, start: usize) -> Result<(CappedQueryProof,CappedArchiveQueryWork)> {
        self.core.suffix_absence(count,key,start)
    }
    pub fn source(&self, count: usize, position: usize) -> Result<(CappedSourceQuery,CappedArchiveQueryWork)> { self.core.source(count,position) }
    pub fn extension(&self, old: usize, new: usize) -> Result<(CappedExtensionProof,CappedArchiveQueryWork)> { self.core.extension(old,new) }
    /// A saved per-height disclosure outlives a future failed finalization even
    /// before its completed node exists. Original closure classifications are
    /// obtained from immutable source metadata, never the current D.
    pub fn transcript(&self, count: usize) -> Result<(CappedScheduledAppend,CappedArchiveQueryWork)> {
        let (checkpoint,mut work) = self.core.checkpoint_with_work(count)?;
        let mut expected = self.schedule.disclosures(count);
        for item in &mut expected {
            if let Some(i) = item {
                let end = i.end().ok_or(CappedArchiveError::Invariant)?;
                let frame = self.core.heads.frame(end)?; work.endpoint_source_reads += 2; work.endpoint_spans += 1;
                work.chronology.geometry_intervals += 1;
                if end - i.start > frame.distinct { *item = None; }
            }
        }
        let mut disclosures = reserve(expected.iter().flatten().count())?;
        work.chronology.allocations += usize::from(disclosures.capacity()>0);
        work.chronology.capacity_bytes += disclosures.capacity()*size_of::<SetChainSeed>();
        for interval in expected.into_iter().flatten() {
            work.chronology.node_reads += 1;
            let seed = if let Some(node) = self.core.nodes.get(interval) {
                let id = node.table.ok_or(CappedArchiveError::Invariant)?; work.table_reads += 1;
                let table = self.core.tables.get(id.get()-1).ok_or(CappedArchiveError::Invariant)?;
                if table.interval()!=interval {return Err(CappedArchiveError::Invariant);} table.set().root().seed
            } else {
                work.chronology.disclosure_reads += 1;
                let saved = self.control.levels.get(interval.height as usize).and_then(|l|l.disclosed).ok_or(CappedArchiveError::Invariant)?;
                if saved.interval!=interval {return Err(CappedArchiveError::Invariant);} saved.seed
            };
            disclosures.push(SetChainSeed {interval,seed});
        }
        Ok((CappedScheduledAppend {checkpoint,disclosures},work))
    }
    pub fn append(&mut self, event: Event, seed: impl FnMut(Interval,usize)->Option<Hash>) -> Result<CappedScheduledAppend> {
        self.append_budgeted(event,seed,usize::MAX,usize::MAX)
    }
    // Fault injection only reduces service; public callers cannot increase the
    // quotas, postpone publication or alter the canonical disclosure windows.
    pub(super) fn append_budgeted(&mut self, event: Event, mut seed: impl FnMut(Interval,usize)->Option<Hash>,
        prepare_ceiling: usize, finalize_ceiling: usize) -> Result<CappedScheduledAppend>
    {
        if self.core.failed {return Err(CappedArchiveError::Failed);} self.core.failed = true;
        let (frame,leaf) = self.core.ingest(event)?; let count = frame.count;
        self.control.enqueue(leaf)?; self.control.classify(count,frame.distinct)?;
        self.control.work.service.phase_checks += 1;
        for interval in self.schedule.audit_releases(count).into_iter().flatten() {
            if self.control.plain_phase(interval)? {continue;}
            let height = interval.height as usize; let level = &self.control.levels[height];
            if level.disclosed.is_none_or(|d|d.interval!=interval) || !level.job.as_ref().is_some_and(SetIntervalJob::prepared) {
                return Err(CappedArchiveError::Invariant);
            }
            self.control.finalizing |= 1usize << height;
        }
        self.control.work.service.release_checks += 1;
        for interval in self.schedule.prepare_releases(count).into_iter().flatten() {
            let window = self.schedule.window(interval).ok_or(CappedArchiveError::Invariant)?;
            if let Some(front) = self.control.start(self.context(),interval,PackedSetMode::Table,window.trial_limit,&mut self.core.work)? {
                let ready = self.core.accept(front,None)?; self.control.enqueue(ready)?;
            } else { self.control.preparing |= 1usize << interval.height; }
        }
        let mut remaining = self.schedule.prepare_step_limit(count).min(prepare_ceiling);
        while remaining > 0 && self.control.preparing != 0 {
            let height = self.control.preparing.trailing_zeros() as usize; self.control.work.service.prepare_visits += 1;
            let job = self.control.levels[height].job.as_mut().ok_or(CappedArchiveError::Invariant)?;
            let window = self.schedule.window(job.interval()).ok_or(CappedArchiveError::Invariant)?;
            if count < window.prepare_start || count > window.disclosure {return Err(CappedArchiveError::Invariant);}
            {
                let service = Service::new(job,&mut self.core.work.intervals);
                let used = service.job.advance_prepare(remaining,&mut seed)?;
                remaining = remaining.checked_sub(used).ok_or(CappedArchiveError::Invariant)?;
            }
            if job.prepared() {self.control.preparing &= !(1usize << height);}
            else if remaining!=0 {return Err(CappedArchiveError::Invariant);}
        }
        let mut active = self.control.finalizing;
        while active!=0 {
            let height = active.trailing_zeros() as usize; active &= active-1; self.control.work.service.finalize_visits += 1;
            let job = self.control.levels[height].job.as_mut().ok_or(CappedArchiveError::Invariant)?;
            let interval = job.interval(); let window = self.schedule.window(interval).ok_or(CappedArchiveError::Invariant)?;
            if count < window.finalize_start || count > window.deadline {return Err(CappedArchiveError::Invariant);}
            {let service = Service::new(job,&mut self.core.work.intervals); service.job.advance_finalize(window.finalize_quota.min(finalize_ceiling))?;}
            if !job.complete() && count==window.deadline {return Err(CappedArchiveError::FinalizationDeadline(interval));}
            if job.complete() {
                let (front,table) = self.control.take_complete(height,&mut self.core.work)?;
                let ready = self.core.accept(front,table)?; self.control.enqueue(ready)?; self.control.levels[height].disclosed = None;
            }
        }
        self.control.work.service.disclosure_checks += 1;
        let mut expected = self.schedule.disclosures(count);
        for item in &mut expected {if let Some(i)=item {if self.control.plain_phase(*i)? {*item=None;}}}
        let mut disclosures = reserve(expected.iter().flatten().count())?;
        self.core.work.transcript_allocations += usize::from(disclosures.capacity()>0);
        self.core.work.transcript_capacity += disclosures.capacity();
        for interval in expected.into_iter().flatten() {
            let level = &mut self.control.levels[interval.height as usize]; let job = level.job.as_ref().ok_or(CappedArchiveError::Invariant)?;
            if job.interval()!=interval {return Err(CappedArchiveError::Invariant);}
            if !job.prepared() {return Err(CappedArchiveError::PreparationDeadline(interval));}
            let value = SetChainSeed {interval,seed:job.accepted_seed().ok_or(CappedArchiveError::Invariant)?};
            level.disclosed = Some(value); disclosures.push(value); self.control.work.service.disclosed += 1;
        }
        let checkpoint = self.core.publish(frame)?; self.control.work.service.appends += 1;
        Ok(CappedScheduledAppend {checkpoint,disclosures})
    }
}
