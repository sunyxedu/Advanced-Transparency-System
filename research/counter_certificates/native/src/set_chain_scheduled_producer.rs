use super::*;

/// Bounded interval service with conditional delivery under the schedule's
/// randomness premise. Source/key widths, allocator/callback latency and raw
/// authentication are separate. No unconditional all-height append scan.
#[derive(Debug)]
pub struct ScheduledSetChainArchive { schedule: SetChainSchedule, pub(super) core: SetChainArchive, pub(super) control: Controller }
impl ScheduledSetChainArchive {
    pub fn new(schedule: SetChainSchedule) -> Self {
        Self { core: SetChainArchive::new(schedule.context(), 1).expect("positive internal cap"), schedule, control: Controller::default() }
    }
    pub fn context(&self) -> SetChainContext { self.schedule.context() }
    /// Ingested logical events, including private partial state after failure.
    /// Current/authentication use must instead require current() to succeed.
    pub fn len(&self) -> usize { self.core.source.len() }
    pub fn is_empty(&self) -> bool { self.len() == 0 }
    pub fn schedule(&self) -> SetChainSchedule { self.schedule }
    pub fn current(&self) -> Result<Checkpoint> { self.core.current() }
    pub fn checkpoint(&self, count: usize) -> Result<Checkpoint> { self.core.checkpoint(count) }
    pub fn work(&self) -> SetChainBuildWork { self.core.work() }
    pub fn control_work(&self) -> SetChainControlWork { self.control.work }
    pub fn memory(&self) -> ScheduledSetChainMemory {
        ScheduledSetChainMemory { archive: self.core.memory(), control: self.control.memory(), header_bytes: size_of::<Self>() }
    }
    pub fn latest(&self, count: usize, key: &Hash) -> Result<(SetGapProof, SetChainQueryWork)> { self.core.latest(count, key) }
    pub fn history(&self, count: usize, key: &Hash) -> Result<(SetGapProof, Vec<Occurrence>, SetChainQueryWork)> { self.core.history(count, key) }
    pub fn suffix_absence(&self, count: usize, key: &Hash, start: usize) -> Result<(SetGapProof, SetChainQueryWork)> {
        self.core.suffix_absence(count, key, start)
    }
    pub fn source(&self, count: usize, position: usize) -> Result<(SetOriginalSourceProof, SetChainQueryWork)> { self.core.source(count, position) }
    pub fn extension(&self, old: usize, new: usize) -> Result<(SetOriginalExtensionProof, SetChainQueryWork)> { self.core.extension(old, new) }
    /// A just-disclosed seed may precede its completed historical node. One
    /// independently saved disclosure per height preserves that original seed
    /// even if a future finalization or other callback fails.
    pub fn transcript(&self, count: usize) -> Result<(SetChainScheduledAppend, SetChainQueryWork)> {
        let checkpoint = self.checkpoint(count)?; let expected = self.schedule.disclosures(count);
        let mut disclosures = reserve(expected.iter().flatten().count())?;
        let mut work = SetChainQueryWork { allocations: usize::from(disclosures.capacity() > 0),
            capacity_bytes: disclosures.capacity() * size_of::<SetChainSeed>(), ..Default::default() };
        for interval in expected.into_iter().flatten() {
            work.geometry_intervals += 1; work.node_reads += 1;
            let seed = if let Some(node) = self.core.nodes.get(interval) { node.table.set().root().seed }
            else {
                work.disclosure_reads += 1;
                let saved = self.control.levels.get(interval.height as usize).and_then(|l| l.disclosed).ok_or(SetChainArchiveError::Invariant)?;
                if saved.interval != interval { return Err(SetChainArchiveError::Invariant); } saved.seed
            };
            disclosures.push(SetChainSeed { interval, seed });
        }
        Ok((SetChainScheduledAppend { checkpoint, disclosures }, work))
    }
    pub fn append(&mut self, event: Event, seed: impl FnMut(Interval, usize) -> Option<Hash>) -> Result<SetChainScheduledAppend> {
        self.append_budgeted(event, seed, usize::MAX, usize::MAX)
    }
    // Only reduces service for internal fault injection. Public callers cannot
    // increase the schedule allowance or change disclosure/readiness.
    pub(super) fn append_budgeted(&mut self, event: Event, mut seed: impl FnMut(Interval, usize) -> Option<Hash>,
        prepare_ceiling: usize, finalize_ceiling: usize) -> Result<SetChainScheduledAppend>
    {
        if self.core.failed { return Err(SetChainArchiveError::Failed); } self.core.failed = true;
        let leaf = self.core.ingest(event)?; let count = self.core.source.len(); self.control.enqueue(leaf)?;
        self.control.work.phase_checks += 1;
        for interval in self.schedule.audit_releases(count).into_iter().flatten() {
            let height = interval.height as usize;
            let level = self.control.levels.get(height).ok_or(SetChainArchiveError::Invariant)?;
            if level.disclosed.is_none_or(|d| d.interval != interval)
                || !level.job.as_ref().is_some_and(|j| j.interval() == interval && j.prepared()) {
                return Err(SetChainArchiveError::Invariant);
            }
            self.control.finalizing |= 1usize << height;
        }
        self.control.work.release_checks += 1;
        for interval in self.schedule.prepare_releases(count).into_iter().flatten() {
            let window = self.schedule.window(interval).ok_or(SetChainArchiveError::Invariant)?;
            self.control.start(self.context(), interval, PackedSetMode::Table, window.trial_limit, &mut self.core.work.intervals)?;
            self.control.preparing |= 1usize << interval.height;
        }
        let mut remaining = self.schedule.prepare_step_limit(count).min(prepare_ceiling);
        while remaining > 0 && self.control.preparing != 0 {
            let height = self.control.preparing.trailing_zeros() as usize; self.control.work.prepare_visits += 1;
            let job = self.control.levels[height].job.as_mut().ok_or(SetChainArchiveError::Invariant)?;
            let window = self.schedule.window(job.interval()).ok_or(SetChainArchiveError::Invariant)?;
            if count < window.prepare_start || count > window.disclosure { return Err(SetChainArchiveError::Invariant); }
            {
                let service = Service::new(job, &mut self.core.work.intervals);
                let used = service.job.advance_prepare(remaining, &mut seed)?;
                remaining = remaining.checked_sub(used).ok_or(SetChainArchiveError::Invariant)?;
            }
            if job.prepared() { self.control.preparing &= !(1usize << height); }
            else if remaining != 0 { return Err(SetChainArchiveError::Invariant); }
        }
        let mut active = self.control.finalizing;
        while active != 0 {
            let height = active.trailing_zeros() as usize; active &= active - 1; self.control.work.finalize_visits += 1;
            let job = self.control.levels[height].job.as_mut().ok_or(SetChainArchiveError::Invariant)?;
            let interval = job.interval(); let window = self.schedule.window(interval).ok_or(SetChainArchiveError::Invariant)?;
            if count < window.finalize_start || count > window.deadline { return Err(SetChainArchiveError::Invariant); }
            { let service = Service::new(job, &mut self.core.work.intervals);
                service.job.advance_finalize(window.finalize_quota.min(finalize_ceiling))?; }
            if !job.complete() && count == window.deadline { return Err(SetChainArchiveError::FinalizationDeadline(interval)); }
            if job.complete() {
                let product = self.control.take_complete(height)?; let ready = self.core.accept(product)?;
                self.control.enqueue(ready)?; self.control.levels[height].disclosed = None;
            }
        }
        self.control.work.disclosure_checks += 1; let expected = self.schedule.disclosures(count);
        let mut disclosures = reserve(expected.iter().flatten().count())?;
        self.core.work.transcript_allocations += usize::from(disclosures.capacity() > 0);
        self.core.work.transcript_capacity += disclosures.capacity();
        for interval in expected.into_iter().flatten() {
            let level = self.control.levels.get_mut(interval.height as usize).ok_or(SetChainArchiveError::Invariant)?;
            let job = level.job.as_ref().ok_or(SetChainArchiveError::Invariant)?;
            if job.interval() != interval { return Err(SetChainArchiveError::Invariant); }
            if !job.prepared() { return Err(SetChainArchiveError::PreparationDeadline(interval)); }
            let value = SetChainSeed { interval, seed: job.accepted_seed().ok_or(SetChainArchiveError::Invariant)? };
            level.disclosed = Some(value); disclosures.push(value); self.control.work.disclosed += 1;
        }
        let checkpoint = self.core.publish()?; self.control.work.appends += 1;
        Ok(SetChainScheduledAppend { checkpoint, disclosures })
    }
}
