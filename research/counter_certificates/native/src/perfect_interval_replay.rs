//! Whole-interval audit service from independently reconstructed child runs.
use super::*;
use crate::perfect_protocol::PerfectHeaderDigest;

pub(super) const AUDIT_FACTOR: usize = crate::perfect_schedule::AUDIT_INTERVAL_FACTOR;
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum PerfectReplayStage {
    ReserveMerge, Merge, SelectForm, ReserveCounts, FillCounts, Prepared,
    Graph, SlotEncoding, ReserveBirths, FillBirths, ReserveStack, BatchWalk, FinishBatch,
    SlotHeader, Header, Chronicle, Complete, Failed,
}
impl PerfectReplayStage {
    fn preparing(self) -> bool {
        matches!(self, Self::ReserveMerge | Self::Merge | Self::SelectForm | Self::ReserveCounts | Self::FillCounts)
    }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Form { Single, Pair, Small, Large }
#[derive(Clone, Copy, Debug)]
struct Frame { lo: usize, hi: usize, phase: u8, left: Hash }
impl Frame { fn new(lo: usize, hi: usize) -> Self { Self { lo, hi, phase: 0, left: [0; 32] } } }
#[derive(Debug)]
pub(super) struct PerfectReplayProduct { pub entries: Vec<SmallCatalogEntry>, pub root: Hash }

/// Child roots and contents must come from the auditor's own semantic replay.
/// Incremental order/geometry/count checks do not authenticate arbitrary child
/// commitments. Preparation pauses before seed binding; exactly one disclosed
/// Large seed is then checked, with no search or retry. Each service/binding
/// step performs constant native work and at most one index hash, excluding
/// allocator/free latency. No producer helper, event history or proof tree is
/// consumed or retained. Checkpoint publication is outside this interval job.
#[derive(Debug)]
pub(super) struct PerfectReplayJob {
    context: PerfectContext, interval: Interval, children: [Hash; 2],
    left: Vec<SmallCatalogEntry>, right: Vec<SmallCatalogEntry>, a: usize, b: usize,
    previous: [Option<Hash>; 2], totals: [usize; 2], entries: Vec<SmallCatalogEntry>,
    form: Form, births: usize, counts: Vec<(Hash, usize)>, cursor: usize,
    slot: Option<PerfectSlotJob>, slots: Option<PerfectSlotRoot>, indices: Vec<usize>,
    stack: Vec<Frame>, result: Option<Hash>, digest: Option<PerfectHeaderDigest>, header: Hash, root: Hash,
    stage: PerfectReplayStage, work: PerfectAuditWork,
}
impl PerfectReplayJob {
    pub fn new(context: PerfectContext, interval: Interval, left: Vec<SmallCatalogEntry>, right: Vec<SmallCatalogEntry>,
        children: [Hash; 2]) -> Result<Self, PerfectAuditError>
    {
        let (a, b) = interval.children().ok_or(PerfectAuditError::Invariant)?; let half = b.start - a.start;
        if left.is_empty() || right.is_empty() || left.len() > half || right.len() > half { return Err(PerfectAuditError::Invariant); }
        left.len().checked_add(right.len()).and_then(|n| n.checked_mul(size_of::<SmallCatalogEntry>()))
            .filter(|&n| n <= isize::MAX as usize).ok_or(PerfectAuditError::SizeOverflow)?;
        let mut job = Self { context, interval, children, left, right, a: 0, b: 0, previous: [None; 2], totals: [0; 2],
            entries: Vec::new(), form: Form::Single, births: 0, counts: Vec::new(), cursor: 0, slot: None, slots: None,
            indices: Vec::new(), stack: Vec::new(), result: None, digest: None, header: [0; 32], root: [0; 32],
            stage: PerfectReplayStage::ReserveMerge, work: PerfectAuditWork::default() };
        job.sample_heap(); Ok(job)
    }
    pub fn stage(&self) -> PerfectReplayStage { self.stage }
    pub fn interval(&self) -> Interval { self.interval }
    pub fn live_entries(&self) -> usize { self.left.len() + self.right.len() + self.entries.len() }
    pub fn entry_capacity(&self) -> usize { self.left.capacity() + self.right.capacity() + self.entries.capacity() }
    pub fn prepared(&self) -> bool { self.stage == PerfectReplayStage::Prepared }
    pub fn complete(&self) -> bool { self.stage == PerfectReplayStage::Complete }
    pub fn root(&self) -> Option<Hash> { self.complete().then_some(self.root) }
    pub fn work(&self) -> PerfectAuditWork { self.work }
    pub fn heap_bytes(&self) -> usize {
        (self.left.capacity() + self.right.capacity() + self.entries.capacity()) * size_of::<SmallCatalogEntry>()
            + self.counts.capacity() * size_of::<(Hash, usize)>() + self.indices.capacity() * size_of::<usize>()
            + self.stack.capacity() * size_of::<Frame>() + self.slot.as_ref().map_or(0, PerfectSlotJob::heap_bytes)
    }
    fn sample_heap(&mut self) { self.work.peak_interval_heap_bytes = self.work.peak_interval_heap_bytes.max(self.heap_bytes()); }
    fn consume(&mut self, right: bool) -> Result<SmallCatalogEntry, PerfectAuditError> {
        let side = usize::from(right);
        let (input, at) = if right { (&self.right, &mut self.b) } else { (&self.left, &mut self.a) };
        let entry = input[*at]; let (a, b) = self.interval.children().ok_or(PerfectAuditError::Invariant)?;
        let child = if right { b } else { a };
        if self.previous[side].is_some_and(|previous| previous >= entry.key)
            || !entry.group.birth().is_some_and(|birth| child.contains(birth)) { return Err(PerfectAuditError::Invariant); }
        self.totals[side] = self.totals[side].checked_add(entry.group.count).ok_or(PerfectAuditError::SizeOverflow)?;
        if self.totals[side] > b.start - a.start { return Err(PerfectAuditError::Invariant); }
        self.previous[side] = Some(entry.key); *at += 1; Ok(entry)
    }
    pub fn advance_prepare(&mut self, budget: usize) -> Result<usize, PerfectAuditError> {
        if self.stage() == PerfectReplayStage::Failed { return Err(PerfectAuditError::Failed); }
        if !self.stage.preparing() && !self.prepared() { return Err(PerfectAuditError::WrongPhase); }
        let mut used = 0;
        while used < budget && self.stage.preparing() {
            used += 1; self.work.interval_prepare_steps += 1;
            let result = self.prepare_step(); self.sample_heap();
            if let Err(error) = result { self.stage = PerfectReplayStage::Failed; return Err(error); }
        }
        Ok(used)
    }
    pub fn needs_seed(&self) -> Result<bool, PerfectAuditError> {
        if self.stage == PerfectReplayStage::Failed { return Err(PerfectAuditError::Failed); }
        if !self.prepared() { return Err(PerfectAuditError::WrongPhase); } Ok(self.form == Form::Large)
    }
    /// One charged finalization step. Even non-Large forms explicitly bind the
    /// absence of a seed. Calling in the wrong phase does not mutate the job.
    pub fn bind_seed(&mut self, seed: Option<Hash>) -> Result<(), PerfectAuditError> {
        self.needs_seed()?; self.work.interval_finalize_steps += 1;
        let result = self.bind(seed); self.sample_heap();
        if let Err(error) = result { self.stage = PerfectReplayStage::Failed; return Err(error); } Ok(())
    }
    pub fn advance_finalize(&mut self, budget: usize) -> Result<usize, PerfectAuditError> {
        if self.stage == PerfectReplayStage::Failed { return Err(PerfectAuditError::Failed); }
        if self.stage.preparing() || self.prepared() { return Err(PerfectAuditError::WrongPhase); }
        let mut used = 0;
        while used < budget && !self.complete() {
            used += 1; self.work.interval_finalize_steps += 1;
            let result = self.finalize_step(); self.sample_heap();
            if let Err(error) = result { self.stage = PerfectReplayStage::Failed; return Err(error); }
        }
        Ok(used)
    }
    fn prepare_step(&mut self) -> Result<(), PerfectAuditError> {
        use PerfectReplayStage as S;
        self.stage = match self.stage {
            S::ReserveMerge => {
                self.entries = reserved(self.left.len() + self.right.len())?;
                self.work.merge_allocations += 1; self.work.interval_allocations += 1; S::Merge
            }
            S::Merge => {
                let entry = if self.a == self.left.len() { self.consume(true)? }
                else if self.b == self.right.len() { self.consume(false)? }
                else {
                    self.work.merge_comparisons += 1;
                    match self.left[self.a].key.cmp(&self.right[self.b].key) {
                        std::cmp::Ordering::Less => self.consume(false)?,
                        std::cmp::Ordering::Greater => self.consume(true)?,
                        std::cmp::Ordering::Equal => {
                            let left = self.consume(false)?; let right = self.consume(true)?;
                            let group = join_groups(&self.context.chronology().binding(), &left.key, left.group, right.group)?;
                            if group.birth() != Some(self.interval) { return Err(PerfectAuditError::Invariant); }
                            self.births += 1; self.work.group_joins += 1;
                            SmallCatalogEntry { key: left.key, group, last_record: right.last_record }
                        }
                    }
                };
                self.entries.push(entry); self.work.merged_keys += 1;
                if self.a == self.left.len() && self.b == self.right.len() {
                    let half = 1usize << (self.interval.height - 1);
                    if self.totals != [half, half] { return Err(PerfectAuditError::Invariant); }
                    self.left = Vec::new(); self.right = Vec::new(); S::SelectForm
                } else { S::Merge }
            }
            S::SelectForm => {
                let d = self.entries.len(); if d == 0 { return Err(PerfectAuditError::Invariant); }
                self.form = if d == 1 { Form::Single } else if self.interval.height == 1 { Form::Pair }
                    else if d <= usize::from(self.context.small().max_keys()) { Form::Small } else { Form::Large };
                if self.form == Form::Large { S::ReserveCounts } else { S::Prepared }
            }
            S::ReserveCounts => { self.counts = reserved(self.entries.len())?; self.work.interval_allocations += 1; self.cursor = 0; S::FillCounts }
            S::FillCounts => {
                let entry = self.entries[self.cursor]; self.counts.push((entry.key, entry.group.count)); self.cursor += 1;
                if self.cursor == self.entries.len() { S::Prepared } else { S::FillCounts }
            }
            _ => return Err(PerfectAuditError::Invariant),
        }; Ok(())
    }
    fn bind(&mut self, seed: Option<Hash>) -> Result<(), PerfectAuditError> {
        use PerfectReplayStage as S;
        if self.form != Form::Large && seed.is_some() { return Err(PerfectAuditError::ExtraSeed); }
        self.stage = match self.form {
            Form::Single => { self.root = self.entries[0].group.hash; self.work.single_nodes += 1; S::Complete }
            Form::Pair => S::Chronicle, Form::Small => S::Header,
            Form::Large => {
                let seed = seed.ok_or(PerfectAuditError::MissingSeed)?; self.work.seed_reads += 1;
                let slot = PerfectSlotJob::new(std::mem::take(&mut self.counts), seed, PerfectSlotMode::Root)?;
                self.work.slot_progress(PerfectSlotJobWork::default(), slot.work()); self.slot = Some(slot); S::Graph
            }
        }; Ok(())
    }
    fn slot_step(&mut self, graph: bool) -> Result<(), PerfectAuditError> {
        let other_heap = self.heap_bytes() - self.slot.as_ref().ok_or(PerfectAuditError::Invariant)?.heap_bytes();
        let slot = self.slot.as_mut().unwrap(); let before = slot.work();
        let result = if graph { slot.advance_graph(1) } else { slot.advance_encoding(1) }; let after = slot.work();
        self.work.slot_progress(before, after);
        // The merged run is fixed for the whole nested slot lifetime. Its
        // capacity may therefore be added to that job's true internal peak.
        self.work.peak_interval_heap_bytes = self.work.peak_interval_heap_bytes.max(other_heap + after.peak_heap_bytes);
        if result? != 1 { return Err(PerfectAuditError::Invariant); } Ok(())
    }
    fn finalize_step(&mut self) -> Result<(), PerfectAuditError> {
        use PerfectReplayStage as S;
        self.stage = match self.stage {
            S::Graph => {
                self.slot_step(true)?;
                if self.slot.as_ref().unwrap().is_cyclic() { return Err(PerfectAuditError::CyclicSeed); }
                if self.slot.as_ref().unwrap().graph_ready() { S::SlotEncoding } else { S::Graph }
            }
            S::SlotEncoding => {
                self.slot_step(false)?;
                if self.slot.as_ref().unwrap().complete() {
                    let PerfectSlotProduct::Root(slots) = self.slot.take().unwrap().finish()? else { return Err(PerfectAuditError::Invariant); };
                    self.slots = Some(slots); S::ReserveBirths
                } else { S::SlotEncoding }
            }
            S::ReserveBirths => {
                self.indices = reserved(self.births)?; self.work.interval_allocations += usize::from(self.births > 0); self.cursor = 0; S::FillBirths
            }
            S::FillBirths => {
                if self.entries[self.cursor].group.birth() == Some(self.interval) { self.indices.push(self.cursor); self.work.large_birth_entries += 1; }
                self.work.birth_scan_entries += 1; self.cursor += 1;
                if self.cursor == self.entries.len() {
                    if self.indices.len() != self.births { return Err(PerfectAuditError::Invariant); } S::ReserveStack
                } else { S::FillBirths }
            }
            S::ReserveStack => {
                if self.births == 0 { self.result = Some([0; 32]); S::FinishBatch }
                else {
                    let depth = usize::BITS - (self.births - 1).leading_zeros(); self.stack = reserved(depth as usize + 1)?;
                    self.work.interval_allocations += 1; self.push_frame(Frame::new(0, self.births))?; S::BatchWalk
                }
            }
            S::BatchWalk => {
                let index = self.stack.len() - 1; let frame = self.stack[index];
                if frame.hi - frame.lo == 1 {
                    let entry = self.entries[self.indices[frame.lo]];
                    if entry.group.birth() != Some(self.interval) { return Err(PerfectAuditError::Invariant); }
                    self.result = Some(perfect_batch_leaf(self.context, self.interval, entry)); self.work.batch_hashes += 1; self.stack.pop();
                } else {
                    let mid = frame.lo + (frame.hi - frame.lo) / 2;
                    match frame.phase {
                        0 => { self.stack[index].phase = 1; self.push_frame(Frame::new(frame.lo, mid))?; }
                        1 => {
                            self.stack[index].left = self.result.take().ok_or(PerfectAuditError::Invariant)?;
                            self.stack[index].phase = 2; self.push_frame(Frame::new(mid, frame.hi))?;
                        }
                        2 => {
                            let right = self.result.take().ok_or(PerfectAuditError::Invariant)?;
                            self.result = Some(perfect_batch_branch(self.context, self.interval, [frame.left, right]));
                            self.work.batch_hashes += 1; self.stack.pop();
                        }
                        _ => return Err(PerfectAuditError::Invariant),
                    }
                }
                if self.stack.is_empty() { S::FinishBatch } else { S::BatchWalk }
            }
            S::FinishBatch => {
                if self.result.is_none() { return Err(PerfectAuditError::Invariant); }
                self.stack = Vec::new(); self.indices = Vec::new(); S::SlotHeader
            }
            S::SlotHeader => {
                let header = PerfectHeader { slots: self.slots.ok_or(PerfectAuditError::Invariant)?, births: self.births,
                    batch: self.result.ok_or(PerfectAuditError::Invariant)? };
                self.digest = Some(header.begin_hash(self.context, self.interval).ok_or(PerfectAuditError::Invariant)?);
                self.work.header_hashes += 1; S::Header
            }
            S::Header => {
                self.header = if self.form == Form::Small {
                    small_catalog_digest(self.context.small(), self.interval, &self.entries).ok_or(PerfectAuditError::Invariant)?
                } else { self.digest.take().ok_or(PerfectAuditError::Invariant)?.finish() };
                self.work.header_hashes += 1; S::Chronicle
            }
            S::Chronicle => {
                self.root = shared_branch(self.context.chronology(), self.interval, SharedLabel::Indexed(self.header), self.children)
                    .ok_or(PerfectAuditError::Invariant)?; self.work.chronology_hashes += 1;
                match self.form { Form::Pair => self.work.pair_nodes += 1, Form::Small => self.work.small_nodes += 1,
                    Form::Large => self.work.large_nodes += 1, _ => return Err(PerfectAuditError::Invariant) }
                S::Complete
            }
            _ => return Err(PerfectAuditError::Invariant),
        }; Ok(())
    }
    fn push_frame(&mut self, frame: Frame) -> Result<(), PerfectAuditError> {
        if self.stack.len() == self.stack.capacity() { return Err(PerfectAuditError::Invariant); }
        self.stack.push(frame); self.work.peak_batch_depth = self.work.peak_batch_depth.max(self.stack.len()); Ok(())
    }
    pub fn finish(self) -> Result<PerfectReplayProduct, PerfectAuditError> {
        if self.stage == PerfectReplayStage::Failed { return Err(PerfectAuditError::Failed); }
        let root = self.root().ok_or(PerfectAuditError::Incomplete)?;
        if self.work.interval_prepare_steps as u128 + self.work.interval_finalize_steps as u128 > (AUDIT_FACTOR as u128) << self.interval.height {
            return Err(PerfectAuditError::Invariant);
        }
        Ok(PerfectReplayProduct { entries: self.entries, root })
    }
}

#[cfg(test)]
#[path = "perfect_interval_replay_tests.rs"]
mod tests;
