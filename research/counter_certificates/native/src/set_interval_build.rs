//! Phase boundaries and constant-body steps for the complete interval kernel.
use super::*;

/// For T started graph trials ending in a forest, preparation is exactly
/// M+d+sum(G_j)+2T+1 <= (32T+7)d, M=d+d_left+d_right+2.
/// Table finalization is E+d+J+I+9 <= 230d; root-only is E+4 <= 10d.
/// Input roots/runs must correspond to the caller's own canonical source state.
/// No RNG, delivery theorem, scheduler, child-root authentication or latency
/// bound is supplied. Each successful step uses at most one index hash.
#[derive(Debug)]
pub struct SetIntervalJob {
    context: SetChainContext, interval: Interval, children: [Hash; 2], mode: PackedSetMode, trial_limit: usize,
    stage: SetIntervalStage, merge: Option<SetRunBuilder>, run: Option<SetRun>, keys: Vec<Hash>,
    packed: Option<PackedSetJob>, previous_packed: PackedSetWork, accepted_seed: Option<Hash>,
    set: Option<PackedSetRoot>, table: Option<PackedSetTable>,
    positions: Vec<usize>, permutation: Vec<usize>, chronological: Option<usize>, previous_position: Option<usize>,
    representative_job: Option<RepresentativeBuilder>, representatives: Option<RepresentativeIndex>,
    inverse_job: Option<ImplicitInverseBuilder>, inverse: Option<ImplicitInverseIndex>,
    digest: Option<SetChainBranchDigest>, root: Option<Hash>, result: Option<SetIntervalProduct>, work: SetIntervalWork,
}

#[cfg(test)]
#[path = "set_interval_tests.rs"]
mod tests;
impl SetIntervalJob {
    pub fn new(context: SetChainContext, left: (SetRun, Hash), right: (SetRun, Hash), mode: PackedSetMode,
        trial_limit: usize) -> Result<Self, SetIntervalError>
    {
        if trial_limit == 0 { return Err(SetIntervalError::InvalidTrials); }
        let interval = Interval { start: left.0.interval().start,
            height: left.0.interval().height.checked_add(1).ok_or(SetIntervalError::SizeOverflow)? };
        let children = [left.1, right.1]; let merge = SetRunBuilder::new(left.0, right.0)?;
        let work = SetIntervalWork { merge: merge.work(), peak_heap_bytes: merge.heap_bytes(), ..Default::default() };
        Ok(Self { context, interval, children, mode, trial_limit, stage: SetIntervalStage::Merge,
            merge: Some(merge), run: None, keys: Vec::new(), packed: None, previous_packed: PackedSetWork::default(),
            accepted_seed: None, set: None, table: None, positions: Vec::new(), permutation: Vec::new(),
            chronological: None, previous_position: None, representative_job: None, representatives: None,
            inverse_job: None, inverse: None, digest: None, root: None, result: None, work })
    }
    pub fn interval(&self) -> Interval { self.interval }
    pub fn stage(&self) -> SetIntervalStage { self.stage }
    pub fn prepared(&self) -> bool { self.stage == SetIntervalStage::Prepared }
    pub fn complete(&self) -> bool { self.stage == SetIntervalStage::Complete }
    pub fn accepted_seed(&self) -> Option<Hash> {
        if self.stage == SetIntervalStage::Failed { None } else { self.accepted_seed }
    }
    pub fn product(&self) -> Option<&SetIntervalProduct> { self.result.as_ref() }
    pub fn work(&self) -> SetIntervalWork { self.work }
    pub fn heap_bytes(&self) -> usize {
        self.merge.as_ref().map_or(0, SetRunBuilder::heap_bytes) + self.run.as_ref().map_or(0, |r| r.memory().heap_bytes)
            + self.keys.capacity() * size_of::<Hash>() + self.packed.as_ref().map_or(0, PackedSetJob::heap_bytes)
            + self.table.as_ref().map_or(0, |t| t.memory().heap_bytes)
            + (self.positions.capacity() + self.permutation.capacity()) * size_of::<usize>()
            + self.representative_job.as_ref().map_or(0, RepresentativeBuilder::heap_bytes)
            + self.representatives.as_ref().map_or(0, |r| r.memory().heap_bytes)
            + self.inverse_job.as_ref().map_or(0, ImplicitInverseBuilder::heap_bytes)
            + self.inverse.as_ref().map_or(0, |i| i.memory().heap_bytes)
            + self.result.as_ref().map_or(0, SetIntervalProduct::heap_bytes)
    }
    fn sample_heap(&mut self) {
        let mut peak = self.heap_bytes();
        // The enclosing siblings are fixed while each nested builder runs.
        // Include its sampled transient peak, not just its surviving output.
        if let Some(job) = &self.merge { peak = peak.max(self.heap_bytes() - job.heap_bytes() + job.work().peak_heap_bytes); }
        if let Some(job) = &self.packed { peak = peak.max(self.heap_bytes() - job.heap_bytes() + job.work().peak_heap_bytes); }
        if let Some(job) = &self.representative_job { peak = peak.max(self.heap_bytes() - job.heap_bytes() + job.work().peak_heap_bytes); }
        if let Some(job) = &self.inverse_job { peak = peak.max(self.heap_bytes() - job.heap_bytes() + job.work().peak_heap_bytes); }
        self.work.peak_heap_bytes = self.work.peak_heap_bytes.max(peak);
    }
    pub fn advance_prepare(&mut self, budget: usize, mut seed: impl FnMut(Interval, usize) -> Option<Hash>)
        -> Result<usize, SetIntervalError>
    {
        if self.stage == SetIntervalStage::Failed { return Err(SetIntervalError::Failed); }
        if !self.stage.preparing() && !self.prepared() { return Err(SetIntervalError::WrongPhase); }
        let mut used = 0;
        while used < budget && self.stage.preparing() {
            self.work.prepare_steps = self.work.prepare_steps.checked_add(1).ok_or_else(|| {
                self.stage = SetIntervalStage::Failed; SetIntervalError::SizeOverflow
            })?;
            let result = self.prepare_step(&mut seed); self.sample_heap();
            if let Err(error) = result { self.stage = SetIntervalStage::Failed; return Err(error); }
            used += 1;
        }
        Ok(used)
    }
    pub fn advance_finalize(&mut self, budget: usize) -> Result<usize, SetIntervalError> {
        if self.stage == SetIntervalStage::Failed { return Err(SetIntervalError::Failed); }
        if self.stage.preparing() { return Err(SetIntervalError::WrongPhase); }
        let mut used = 0;
        while used < budget && !self.complete() {
            self.work.finalize_steps = self.work.finalize_steps.checked_add(1).ok_or_else(|| {
                self.stage = SetIntervalStage::Failed; SetIntervalError::SizeOverflow
            })?;
            let result = self.finalize_step(); self.sample_heap();
            if let Err(error) = result { self.stage = SetIntervalStage::Failed; return Err(error); }
            used += 1;
        }
        Ok(used)
    }
    fn prepare_step(&mut self, seed: &mut impl FnMut(Interval, usize) -> Option<Hash>) -> Result<(), SetIntervalError> {
        use SetIntervalStage as S;
        self.stage = match self.stage {
            S::Merge => {
                let job = self.merge.as_mut().unwrap(); let result = job.advance(1); self.work.merge = job.work(); result?;
                if job.complete() { S::TakeRun } else { S::Merge }
            }
            S::TakeRun => { self.run = Some(self.merge.take().unwrap().finish()?); S::ReserveKeys }
            S::ReserveKeys => {
                self.keys = reserve(self.run.as_ref().unwrap().entries().len())?; self.work.own_allocations += 1; S::Keys
            }
            S::Keys => {
                let rows = self.run.as_ref().unwrap().entries(); self.keys.push(rows[self.keys.len()].key); self.work.keys_copied += 1;
                if self.keys.len() == rows.len() { S::StartTrial } else { S::Keys }
            }
            S::StartTrial => {
                if self.work.trials == self.trial_limit { return Err(SetIntervalError::TrialLimit); }
                self.work.seed_requests = self.work.seed_requests.checked_add(1).ok_or(SetIntervalError::SizeOverflow)?;
                // A callback unwind leaves the enclosing job permanently failed.
                self.stage = S::Failed;
                let value = seed(self.interval, self.work.trials).ok_or(SetIntervalError::UnavailableSeed)?;
                self.packed = Some(PackedSetJob::new(std::mem::take(&mut self.keys), value, self.mode)?);
                self.work.trials += 1; S::Graph
            }
            S::Graph => {
                let job = self.packed.as_mut().unwrap(); let result = job.advance_graph(1);
                self.work.packed = accumulate_packed(self.previous_packed, job.work())?; result?;
                if job.is_cyclic() { S::Retry }
                else if job.graph_ready() { self.accepted_seed = Some(job.seed()); S::Prepared }
                else { S::Graph }
            }
            S::Retry => {
                let job = self.packed.take().unwrap(); self.previous_packed = self.work.packed;
                self.keys = job.retry_keys()?; S::StartTrial
            }
            _ => return Err(SetIntervalError::WrongPhase),
        }; Ok(())
    }
    fn finalize_step(&mut self) -> Result<(), SetIntervalError> {
        use SetIntervalStage as S;
        self.stage = match self.stage {
            S::Prepared | S::Encoding => {
                let job = self.packed.as_mut().unwrap(); let result = job.advance_encoding(1);
                self.work.packed = accumulate_packed(self.previous_packed, job.work())?; result?;
                if job.complete() { S::TakeSet } else { S::Encoding }
            }
            S::TakeSet => {
                let product = self.packed.take().unwrap().finish()?; self.set = Some(product.root());
                match product { PackedSetProduct::Table(table) => { self.table = Some(table); S::ReserveHelpers },
                    PackedSetProduct::Root(_) => S::HashSet }
            }
            S::ReserveHelpers => {
                let run = self.run.as_ref().unwrap(); let d = run.entries().len();
                self.positions = reserve(d)?; self.work.own_allocations += 1;
                self.permutation = reserve(d)?; self.work.own_allocations += 1;
                self.chronological = Some(run.chronological_head()); S::EmitRepresentatives
            }
            S::EmitRepresentatives => {
                let run = self.run.as_ref().unwrap();
                let (entry, next) = run.chronological_entry(self.chronological.ok_or(SetIntervalError::Invariant)?)?;
                if self.previous_position.is_some_and(|p| p >= entry.first) { return Err(SetIntervalError::Invariant); }
                self.work.ordinal_hashes += 1;
                let ordinal = self.table.as_ref().unwrap().ordinal(&entry.key).ok_or(SetIntervalError::Invariant)?;
                self.positions.push(entry.first - self.interval.start); self.permutation.push(ordinal);
                self.work.representative_rows += 1; self.previous_position = Some(entry.first); self.chronological = next;
                if self.positions.len() == run.entries().len() {
                    if next.is_some() { return Err(SetIntervalError::Invariant); } S::StartRepresentatives
                } else { S::EmitRepresentatives }
            }
            S::StartRepresentatives => {
                self.representative_job = Some(RepresentativeBuilder::new(self.interval.end().unwrap() - self.interval.start,
                    std::mem::take(&mut self.positions))?); S::Representatives
            }
            S::Representatives => {
                let job = self.representative_job.as_mut().unwrap(); let result = job.advance(1);
                self.work.representatives = job.work(); result?;
                if job.complete() { S::TakeRepresentatives } else { S::Representatives }
            }
            S::TakeRepresentatives => {
                self.representatives = Some(self.representative_job.take().unwrap().finish()?); S::StartInverse
            }
            S::StartInverse => {
                self.inverse_job = Some(ImplicitInverseBuilder::new(self.permutation.len(), self.interval.height as usize)?); S::Inverse
            }
            S::Inverse => {
                let job = self.inverse_job.as_mut().unwrap();
                let permutation = &self.permutation; let result = job.advance(1, |i| permutation.get(i).copied());
                self.work.inverse = job.work(); result?;
                if job.complete() { S::TakeInverse } else { S::Inverse }
            }
            S::TakeInverse => {
                self.inverse = Some(self.inverse_job.take().unwrap().finish()?); self.permutation = Vec::new(); S::HashSet
            }
            S::HashSet => {
                self.digest = Some(SetChainBranchDigest::new(self.context, self.interval, self.set.unwrap()).ok_or(SetIntervalError::Invariant)?);
                self.work.set_commitments += 1; S::HashBranch
            }
            S::HashBranch => {
                self.root = Some(self.digest.take().unwrap().finish(self.children)); self.work.branch_hashes += 1; S::Finish
            }
            S::Finish => {
                let table = match self.table.take() {
                    Some(set) => Some(SetIntervalTable { interval: self.interval, set,
                        representatives: self.representatives.take().unwrap(), inverse: self.inverse.take().unwrap() }),
                    None => None,
                };
                self.result = Some(SetIntervalProduct { interval: self.interval, root: self.root.unwrap(), set: self.set.unwrap(),
                    run: self.run.take().unwrap(), table }); S::Complete
            }
            _ => return Err(SetIntervalError::WrongPhase),
        }; Ok(())
    }
    pub fn finish(self) -> Result<SetIntervalProduct, SetIntervalError> {
        match self.stage { SetIntervalStage::Complete => Ok(self.result.expect("completed interval")),
            SetIntervalStage::Failed => Err(SetIntervalError::Failed), _ => Err(SetIntervalError::Incomplete) }
    }
}
