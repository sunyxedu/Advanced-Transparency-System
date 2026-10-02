//! Complete producer interval service, with a seed-disclosure pause before encoding.
use super::*;
use std::mem::size_of;
use ats_grouped_catalog_research::SelectBuilder;
use crate::perfect_protocol::PerfectHeaderDigest;

pub(super) const FINALIZE_FACTOR: usize = crate::perfect_schedule::PRODUCER_FINALIZE_FACTOR;
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum PerfectIntervalStage {
    ReserveMerge, Merge, SelectForm, ReserveCounts, FillCounts, StartTrial, Graph, Prepared,
    SlotEncoding, ReserveSmall, FillSmall, ReserveMarks, ZeroMarks, MarkFirst,
    ReservePositions, LoadWord, EmitPosition, StartSelect, Select, FinishSelect,
    StartInverse, Inverse, FinishInverse, ReserveBirths, FillBirths,
    ReserveBatchHashes, ReserveBatchStack, BatchWalk, FinishBatch, SlotHeader, Header, Chronicle, Complete, Failed,
}
impl PerfectIntervalStage {
    fn preparing(self) -> bool {
        matches!(self, Self::ReserveMerge | Self::Merge | Self::SelectForm | Self::ReserveCounts
            | Self::FillCounts | Self::StartTrial | Self::Graph)
    }
}
#[derive(Debug)]
pub(super) enum PerfectNodeProduct {
    Terminal { kind: usize, root: Hash },
    Small { root: Hash, header: Hash, entries: Vec<SmallEntry> },
    Large(LargeNode),
}
#[derive(Debug)]
pub(super) struct PerfectIntervalProduct { pub entries: Vec<RunEntry>, pub node: PerfectNodeProduct }
#[derive(Clone, Copy, Debug)]
struct Frame { lo: usize, hi: usize, phase: u8, left: Hash }
impl Frame { fn new(lo: usize, hi: usize) -> Self { Self { lo, hi, phase: 0, left: [0; 32] } } }
fn reserved<T>(count: usize) -> Result<Vec<T>, PerfectArchiveError> {
    capacity::<T>(count)?; let mut values = Vec::new();
    values.try_reserve_exact(count).map_err(|_| PerfectArchiveError::Allocation)?; Ok(values)
}
fn key(directory: &Directory, entry: RunEntry) -> Result<Hash, PerfectArchiveError> {
    directory.at(entry.posting).map(|(key, _)| key).ok_or(PerfectArchiveError::Invariant)
}

/// Child contents/roots must already be semantically valid. Sorted order, group
/// geometry, stable posting IDs and child totals are checked during merge, not
/// reauthenticated here. Source entries and posting IDs must remain immutable.
/// Each service step performs constant native work and <=1 index hash. Explicit
/// reservations exclude allocator/free latency; final node-pool insertion is
/// external. The caller supplies every seed and cap, with no randomness claim.
#[derive(Debug)]
pub(super) struct PerfectIntervalJob {
    context: PerfectContext, interval: Interval, children: [Hash; 2], max_trials: usize,
    left: Vec<RunEntry>, right: Vec<RunEntry>, a: usize, b: usize, previous: [Option<Hash>; 2], totals: [usize; 2],
    entries: Vec<RunEntry>, kind: usize, births: usize, counts: Vec<(Hash, usize)>, cursor: usize,
    candidate: Hash, accepted: Option<Hash>, slot: Option<PerfectSlotJob>, table: Option<PerfectSlotTable>,
    marks: Vec<u64>, positions: Vec<usize>, word_cursor: usize, word: u64,
    select: Option<SelectBuilder>, representatives: Option<SelectIndex>,
    inverse_job: Option<ImplicitInverseBuilder>, inverse: Option<ImplicitInverseIndex>,
    batch: Batch, stack: Vec<Frame>, result: Option<Hash>, full: Vec<SmallCatalogEntry>, small: Vec<SmallEntry>,
    digest: Option<PerfectHeaderDigest>, header: Hash, root: Hash, stage: PerfectIntervalStage, work: PerfectWork,
}
impl PerfectIntervalJob {
    pub fn new(context: PerfectContext, interval: Interval, left: Vec<RunEntry>, right: Vec<RunEntry>,
        children: [Hash; 2], max_trials: usize) -> Result<Self, PerfectArchiveError>
    {
        if max_trials == 0 { return Err(PerfectArchiveError::ZeroTrialLimit); }
        let (a, b) = interval.children().ok_or(PerfectArchiveError::InvalidInterval)?; let half = b.start - a.start;
        if left.is_empty() || right.is_empty() || left.len() > half || right.len() > half { return Err(PerfectArchiveError::Invariant); }
        capacity::<RunEntry>(left.len().checked_add(right.len()).ok_or(PerfectArchiveError::SizeOverflow)?)?;
        let mut job = Self { context, interval, children, max_trials, left, right, a: 0, b: 0, previous: [None; 2], totals: [0; 2],
            entries: Vec::new(), kind: SINGLE, births: 0, counts: Vec::new(), cursor: 0, candidate: [0; 32], accepted: None,
            slot: None, table: None, marks: Vec::new(), positions: Vec::new(), word_cursor: 0, word: 0, select: None, representatives: None,
            inverse_job: None, inverse: None, batch: Batch { entries: Vec::new(), hashes: Vec::new() }, stack: Vec::new(),
            result: None, full: Vec::new(), small: Vec::new(), digest: None, header: [0; 32], root: [0; 32],
            stage: PerfectIntervalStage::ReserveMerge, work: PerfectWork::default() };
        job.sample_heap(); Ok(job)
    }
    pub fn stage(&self) -> PerfectIntervalStage { self.stage }
    pub fn interval(&self) -> Interval { self.interval }
    pub fn prepared(&self) -> bool { self.stage == PerfectIntervalStage::Prepared }
    pub fn complete(&self) -> bool { self.stage == PerfectIntervalStage::Complete }
    pub fn root(&self) -> Option<Hash> { self.complete().then_some(self.root) }
    pub fn accepted_seed(&self) -> Option<Hash> { if self.stage == PerfectIntervalStage::Failed { None } else { self.accepted } }
    pub fn work(&self) -> PerfectWork { self.work }
    pub fn heap_bytes(&self) -> usize {
        (self.left.capacity() + self.right.capacity() + self.entries.capacity()) * size_of::<RunEntry>()
            + self.counts.capacity() * size_of::<(Hash, usize)>() + self.marks.capacity() * size_of::<u64>()
            + self.positions.capacity() * size_of::<usize>() + self.batch.heap_bytes() + self.stack.capacity() * size_of::<Frame>()
            + self.full.capacity() * size_of::<SmallCatalogEntry>() + self.small.capacity() * size_of::<SmallEntry>()
            + self.slot.as_ref().map_or(0, PerfectSlotJob::heap_bytes) + self.table.as_ref().map_or(0, |t| t.memory().heap_bytes)
            + self.select.as_ref().map_or(0, SelectBuilder::allocated_heap_bytes)
            + self.representatives.as_ref().map_or(0, SelectIndex::allocated_heap_bytes)
            + self.inverse_job.as_ref().map_or(0, ImplicitInverseBuilder::heap_bytes)
            + self.inverse.as_ref().map_or(0, |i| i.memory().heap_bytes)
    }
    fn sample_heap(&mut self) { self.work.peak_interval_heap_bytes = self.work.peak_interval_heap_bytes.max(self.heap_bytes()); }
    fn consume(&mut self, right: bool, exact_key: Hash) -> Result<RunEntry, PerfectArchiveError> {
        let side = usize::from(right);
        let (input, at) = if right { (&self.right, &mut self.b) } else { (&self.left, &mut self.a) };
        let entry = input[*at]; let (a, b) = self.interval.children().ok_or(PerfectArchiveError::InvalidInterval)?;
        let child = if right { b } else { a };
        if self.previous[side].is_some_and(|previous| previous >= exact_key)
            || !entry.group.birth().is_some_and(|birth| child.contains(birth)) { return Err(PerfectArchiveError::Invariant); }
        self.totals[side] = self.totals[side].checked_add(entry.group.count).ok_or(PerfectArchiveError::SizeOverflow)?;
        if self.totals[side] > b.start - a.start { return Err(PerfectArchiveError::Invariant); }
        self.previous[side] = Some(exact_key); *at += 1; Ok(entry)
    }
    pub fn advance_prepare(&mut self, directory: &Directory, budget: usize, sample: &mut impl FnMut(Interval, usize) -> Option<Hash>)
        -> Result<usize, PerfectArchiveError>
    {
        if self.stage() == PerfectIntervalStage::Failed { return Err(PerfectArchiveError::Failed); }
        if !self.stage.preparing() && !self.prepared() { return Err(PerfectArchiveError::WrongPhase); }
        let mut used = 0;
        while used < budget && self.stage.preparing() {
            used += 1; self.work.interval_prepare_steps += 1;
            let result = self.prepare_step(directory, sample); self.sample_heap();
            if let Err(error) = result { self.stage = PerfectIntervalStage::Failed; return Err(error); }
        }
        Ok(used)
    }
    pub fn advance_finalize(&mut self, events: &Segments<Event>, directory: &Directory, budget: usize) -> Result<usize, PerfectArchiveError> {
        if self.stage == PerfectIntervalStage::Failed { return Err(PerfectArchiveError::Failed); }
        if self.stage.preparing() { return Err(PerfectArchiveError::WrongPhase); }
        let mut used = 0;
        while used < budget && !self.complete() {
            used += 1; self.work.interval_finalize_steps += 1;
            let result = self.finalize_step(events, directory); self.sample_heap();
            if let Err(error) = result { self.stage = PerfectIntervalStage::Failed; return Err(error); }
        }
        Ok(used)
    }
    fn slot_step(&mut self, graph: bool) -> Result<(), PerfectArchiveError> {
        let other_heap = self.heap_bytes() - self.slot.as_ref().ok_or(PerfectArchiveError::Invariant)?.heap_bytes();
        let slot = self.slot.as_mut().unwrap(); let before = slot.work();
        let result = if graph { slot.advance_graph(1) } else { slot.advance_encoding(1) }; let after = slot.work();
        self.work.slot_progress(before, after);
        // The nested select builder can allocate its final directory before
        // dropping positions in the same slot step. Sibling capacities are
        // fixed during this slot job, so its measured peak composes exactly.
        self.work.peak_interval_heap_bytes = self.work.peak_interval_heap_bytes.max(other_heap + after.peak_heap_bytes);
        if result? != 1 { return Err(PerfectArchiveError::Invariant); } Ok(())
    }
    fn prepare_step(&mut self, directory: &Directory, sample: &mut impl FnMut(Interval, usize) -> Option<Hash>) -> Result<(), PerfectArchiveError> {
        use PerfectIntervalStage as S;
        self.stage = match self.stage {
            S::ReserveMerge => { self.entries = reserved(self.left.len() + self.right.len())?; self.work.interval_allocations += 1; S::Merge }
            S::Merge => {
                let x = if self.a < self.left.len() { self.work.run_key_reads += 1; Some(key(directory, self.left[self.a])?) } else { None };
                let y = if self.b < self.right.len() { self.work.run_key_reads += 1; Some(key(directory, self.right[self.b])?) } else { None };
                let entry = match (x, y) {
                    (Some(x), Some(y)) => match x.cmp(&y) {
                        std::cmp::Ordering::Less => self.consume(false, x)?,
                        std::cmp::Ordering::Greater => self.consume(true, y)?,
                        std::cmp::Ordering::Equal => {
                            let left = self.consume(false, x)?; let right = self.consume(true, y)?;
                            if left.posting != right.posting { return Err(PerfectArchiveError::Invariant); }
                            let group = join_groups(&self.context.chronology().binding(), &x, left.group, right.group)?;
                            if group.birth() != Some(self.interval) { return Err(PerfectArchiveError::Invariant); }
                            self.births += 1; self.work.group_joins += 1; RunEntry { group, posting: left.posting }
                        }
                    },
                    (Some(x), None) => self.consume(false, x)?, (None, Some(y)) => self.consume(true, y)?,
                    _ => return Err(PerfectArchiveError::Invariant),
                };
                self.entries.push(entry); self.work.merged_keys += 1;
                if self.a == self.left.len() && self.b == self.right.len() {
                    let half = 1usize << (self.interval.height - 1);
                    if self.totals != [half, half] { return Err(PerfectArchiveError::Invariant); }
                    self.left = Vec::new(); self.right = Vec::new(); S::SelectForm
                } else { S::Merge }
            }
            S::SelectForm => {
                let d = self.entries.len(); if d == 0 { return Err(PerfectArchiveError::Invariant); }
                self.kind = if d == 1 { SINGLE } else if self.interval.height == 1 { PAIR }
                    else if d <= usize::from(self.context.small().max_keys()) { SMALL } else { LARGE };
                if self.kind == LARGE { S::ReserveCounts } else { S::Prepared }
            }
            S::ReserveCounts => { self.counts = reserved(self.entries.len())?; self.work.interval_allocations += 1; self.cursor = 0; S::FillCounts }
            S::FillCounts => {
                let entry = self.entries[self.cursor]; let key = key(directory, entry)?; self.work.run_key_reads += 1;
                self.counts.push((key, entry.group.count)); self.cursor += 1;
                if self.cursor == self.entries.len() { S::StartTrial } else { S::FillCounts }
            }
            S::StartTrial => {
                let attempt = self.work.trial_attempts; if attempt == self.max_trials { return Err(PerfectArchiveError::TrialLimit); }
                self.work.seed_requests += 1; self.stage = S::Failed; // Callback unwind must not permit resumption.
                self.candidate = sample(self.interval, attempt).ok_or(PerfectArchiveError::SeedUnavailable)?;
                let slot = PerfectSlotJob::new(std::mem::take(&mut self.counts), self.candidate, PerfectSlotMode::Table)?;
                self.work.trial_attempts += 1; self.work.slot_progress(PerfectSlotJobWork::default(), slot.work()); self.slot = Some(slot); S::Graph
            }
            S::Graph => {
                self.slot_step(true)?;
                if self.slot.as_ref().unwrap().is_cyclic() {
                    self.work.cyclic_trials += 1; self.counts = self.slot.take().unwrap().into_retry_input()?; S::StartTrial
                } else if self.slot.as_ref().unwrap().graph_ready() { self.accepted = Some(self.candidate); S::Prepared }
                else { S::Graph }
            }
            _ => return Err(PerfectArchiveError::Invariant),
        }; Ok(())
    }
    fn finalize_step(&mut self, events: &Segments<Event>, _directory: &Directory) -> Result<(), PerfectArchiveError> {
        use PerfectIntervalStage as S;
        self.stage = match self.stage {
            S::Prepared => match self.kind {
                SINGLE => { self.root = self.entries[0].group.hash; self.work.single_nodes += 1; S::Complete }
                PAIR => S::Chronicle, SMALL => S::ReserveSmall, LARGE => S::SlotEncoding,
                _ => return Err(PerfectArchiveError::Invariant),
            },
            S::ReserveSmall => {
                self.full = reserved(self.entries.len())?; self.work.interval_allocations += 1;
                self.small = reserved(self.entries.len())?; self.work.interval_allocations += 1; self.cursor = 0; S::FillSmall
            }
            S::FillSmall => {
                let entry = self.entries[self.cursor]; let (value, reads) = source_entry(events, entry.group)?;
                self.work.source_event_reads += reads; self.full.push(value);
                self.small.push(SmallEntry { posting: entry.posting, hash: entry.group.hash }); self.cursor += 1;
                if self.cursor == self.entries.len() { S::Header } else { S::FillSmall }
            }
            S::SlotEncoding => {
                self.slot_step(false)?;
                if self.slot.as_ref().unwrap().complete() {
                    let PerfectSlotProduct::Table(table) = self.slot.take().unwrap().finish()? else { return Err(PerfectArchiveError::Invariant); };
                    self.table = Some(table); S::ReserveMarks
                } else { S::SlotEncoding }
            }
            S::ReserveMarks => {
                self.marks = reserved((1usize << self.interval.height).div_ceil(64))?; self.work.interval_allocations += 1; S::ZeroMarks
            }
            S::ZeroMarks => {
                self.marks.push(0); self.work.representative_words += 1;
                if self.marks.len() == (1usize << self.interval.height).div_ceil(64) { self.cursor = 0; S::MarkFirst } else { S::ZeroMarks }
            }
            S::MarkFirst => {
                let first = self.entries[self.cursor].group.first.checked_sub(self.interval.start)
                    .filter(|&i| i < 1usize << self.interval.height).ok_or(PerfectArchiveError::Invariant)?;
                let bit = 1 << (first % 64); if self.marks[first / 64] & bit != 0 { return Err(PerfectArchiveError::Invariant); }
                self.marks[first / 64] |= bit; self.work.representative_marks += 1; self.cursor += 1;
                if self.cursor == self.entries.len() { S::ReservePositions } else { S::MarkFirst }
            }
            S::ReservePositions => {
                self.positions = reserved(self.entries.len())?; self.work.interval_allocations += 1; self.word_cursor = 0; S::LoadWord
            }
            S::LoadWord => {
                self.word = self.marks[self.word_cursor]; self.word_cursor += 1; self.work.representative_word_reads += 1;
                if self.word != 0 { S::EmitPosition } else if self.word_cursor == self.marks.len() { S::StartSelect } else { S::LoadWord }
            }
            S::EmitPosition => {
                self.positions.push((self.word_cursor - 1) * 64 + self.word.trailing_zeros() as usize); self.word &= self.word - 1;
                if self.word != 0 { S::EmitPosition } else if self.word_cursor == self.marks.len() { S::StartSelect } else { S::LoadWord }
            }
            S::StartSelect => {
                if self.positions.len() != self.entries.len() { return Err(PerfectArchiveError::Invariant); }
                self.marks = Vec::new();
                self.select = Some(SelectBuilder::new(1usize << self.interval.height, std::mem::take(&mut self.positions))
                    .map_err(|e| PerfectArchiveError::Slot(PerfectSlotError::Select(e)))?); S::Select
            }
            S::Select => {
                let select = self.select.as_mut().ok_or(PerfectArchiveError::Invariant)?; let before = select.work();
                let result = select.advance(1); let after = select.work();
                self.work.representative_select_steps += after.steps - before.steps; self.work.interval_allocations += after.allocations - before.allocations;
                if result.map_err(|e| PerfectArchiveError::Slot(PerfectSlotError::Select(e)))? != 1 { return Err(PerfectArchiveError::Invariant); }
                if select.is_complete() { S::FinishSelect } else { S::Select }
            }
            S::FinishSelect => {
                self.representatives = Some(self.select.take().ok_or(PerfectArchiveError::Invariant)?.finish()
                    .map_err(|e| PerfectArchiveError::Slot(PerfectSlotError::Select(e)))?); S::StartInverse
            }
            S::StartInverse => {
                self.inverse_job = Some(ImplicitInverseBuilder::new(self.entries.len(), self.interval.height as usize)?); S::Inverse
            }
            S::Inverse => {
                let other_heap = self.heap_bytes() - self.inverse_job.as_ref().ok_or(PerfectArchiveError::Invariant)?.heap_bytes();
                let inverse = self.inverse_job.as_mut().unwrap(); let before = inverse.work();
                let representatives = self.representatives.as_ref().ok_or(PerfectArchiveError::Invariant)?;
                let table = self.table.as_ref().ok_or(PerfectArchiveError::Invariant)?;
                let result = inverse.advance(1, |i| {
                    let position = self.interval.start.checked_add(representatives.select(i)?)?;
                    let event = events.get(position)?; self.work.source_event_reads += 1; self.work.inverse_forward_calls += 1;
                    table.ordinal(&event.key)
                });
                let after = inverse.work(); self.work.inverse_steps += after.steps - before.steps;
                self.work.inverse_allocations += after.allocations - before.allocations; self.work.interval_allocations += after.allocations - before.allocations;
                self.work.peak_inverse_heap_bytes = self.work.peak_inverse_heap_bytes.max(after.peak_heap_bytes);
                self.work.peak_interval_heap_bytes = self.work.peak_interval_heap_bytes.max(other_heap + after.peak_heap_bytes);
                if result? != 1 { return Err(PerfectArchiveError::Invariant); }
                if inverse.complete() { S::FinishInverse } else { S::Inverse }
            }
            S::FinishInverse => {
                let inverse = self.inverse_job.take().ok_or(PerfectArchiveError::Invariant)?;
                if inverse.work().build.forward_evaluations != self.entries.len() { return Err(PerfectArchiveError::Invariant); }
                self.inverse = Some(inverse.finish()?); S::ReserveBirths
            }
            S::ReserveBirths => {
                self.batch.entries = reserved(self.births)?; self.work.interval_allocations += usize::from(self.births > 0); self.cursor = 0; S::FillBirths
            }
            S::FillBirths => {
                let entry = self.entries[self.cursor];
                if entry.group.birth() == Some(self.interval) { self.batch.entries.push(entry.group); self.work.large_birth_entries += 1; }
                self.cursor += 1;
                if self.cursor == self.entries.len() {
                    if self.batch.entries.len() != self.births { return Err(PerfectArchiveError::Invariant); } S::ReserveBatchHashes
                } else { S::FillBirths }
            }
            S::ReserveBatchHashes => {
                let count = self.births.saturating_sub(1); self.batch.hashes = reserved(count)?;
                self.work.interval_allocations += usize::from(count > 0); S::ReserveBatchStack
            }
            S::ReserveBatchStack => {
                if self.births == 0 { self.result = Some([0; 32]); S::FinishBatch }
                else {
                    let depth = usize::BITS - (self.births - 1).leading_zeros();
                    self.stack = reserved(depth as usize + 1)?; self.work.interval_allocations += 1;
                    self.stack.push(Frame::new(0, self.births)); S::BatchWalk
                }
            }
            S::BatchWalk => {
                let index = self.stack.len() - 1; let frame = self.stack[index];
                if frame.hi - frame.lo == 1 {
                    let (entry, reads) = source_entry(events, self.batch.entries[frame.lo])?;
                    if entry.group.birth() != Some(self.interval) { return Err(PerfectArchiveError::Invariant); }
                    self.work.source_event_reads += reads; self.work.batch_hashes += 1;
                    self.result = Some(perfect_batch_leaf(self.context, self.interval, entry)); self.stack.pop();
                } else {
                    let mid = frame.lo + (frame.hi - frame.lo) / 2;
                    match frame.phase {
                        0 => { self.stack[index].phase = 1; self.push_frame(Frame::new(frame.lo, mid))?; }
                        1 => {
                            self.stack[index].left = self.result.take().ok_or(PerfectArchiveError::Invariant)?;
                            self.stack[index].phase = 2; self.push_frame(Frame::new(mid, frame.hi))?;
                        }
                        2 => {
                            let right = self.result.take().ok_or(PerfectArchiveError::Invariant)?;
                            let root = perfect_batch_branch(self.context, self.interval, [frame.left, right]);
                            self.work.batch_hashes += 1; self.batch.hashes.push(root); self.result = Some(root); self.stack.pop();
                        }
                        _ => return Err(PerfectArchiveError::Invariant),
                    }
                }
                if self.stack.is_empty() { S::FinishBatch } else { S::BatchWalk }
            }
            S::FinishBatch => {
                if self.batch.hashes.len() != self.births.saturating_sub(1) || self.result.is_none() { return Err(PerfectArchiveError::Invariant); }
                self.stack = Vec::new(); S::SlotHeader
            }
            S::SlotHeader => {
                let header = PerfectHeader { slots: self.table.as_ref().ok_or(PerfectArchiveError::Invariant)?.root(), births: self.births,
                    batch: self.result.ok_or(PerfectArchiveError::Invariant)? };
                self.digest = Some(header.begin_hash(self.context, self.interval).ok_or(PerfectArchiveError::Invariant)?);
                self.work.header_hashes += 1; S::Header
            }
            S::Header => {
                self.header = if self.kind == SMALL {
                    let hash = small_catalog_digest(self.context.small(), self.interval, &self.full).ok_or(PerfectArchiveError::Invariant)?;
                    self.full = Vec::new(); hash
                } else { self.digest.take().ok_or(PerfectArchiveError::Invariant)?.finish() };
                self.work.header_hashes += 1; S::Chronicle
            }
            S::Chronicle => {
                self.root = shared_branch(self.context.chronology(), self.interval, SharedLabel::Indexed(self.header), self.children)
                    .ok_or(PerfectArchiveError::Invariant)?;
                self.work.chronology_hashes += 1;
                match self.kind { PAIR => self.work.pair_nodes += 1, SMALL => self.work.small_nodes += 1,
                    LARGE => self.work.large_nodes += 1, _ => return Err(PerfectArchiveError::Invariant) }
                S::Complete
            }
            _ => return Err(PerfectArchiveError::Invariant),
        }; Ok(())
    }
    fn push_frame(&mut self, frame: Frame) -> Result<(), PerfectArchiveError> {
        if self.stack.len() == self.stack.capacity() { return Err(PerfectArchiveError::Invariant); }
        self.stack.push(frame); Ok(())
    }
    pub fn finish(self) -> Result<PerfectIntervalProduct, PerfectArchiveError> {
        if self.stage == PerfectIntervalStage::Failed { return Err(PerfectArchiveError::Failed); }
        let root = self.root().ok_or(PerfectArchiveError::Incomplete)?;
        if (self.kind == LARGE) != self.accepted_seed().is_some() { return Err(PerfectArchiveError::Invariant); }
        let m = 1u128 << self.interval.height;
        if self.work.interval_prepare_steps as u128 > (32 * self.work.trial_attempts as u128 + 4) * m
            || self.work.interval_finalize_steps as u128 > FINALIZE_FACTOR as u128 * m { return Err(PerfectArchiveError::Invariant); }
        let node = match self.kind {
            SINGLE | PAIR => PerfectNodeProduct::Terminal { kind: self.kind, root },
            SMALL => PerfectNodeProduct::Small { root, header: self.header, entries: self.small },
            LARGE => PerfectNodeProduct::Large(LargeNode { root, header: self.header,
                table: self.table.ok_or(PerfectArchiveError::Invariant)?, batch: self.batch,
                representatives: self.representatives.ok_or(PerfectArchiveError::Invariant)?, inverse: self.inverse.ok_or(PerfectArchiveError::Invariant)? }),
            _ => return Err(PerfectArchiveError::Invariant),
        }; Ok(PerfectIntervalProduct { entries: self.entries, node })
    }
}

#[cfg(test)]
#[path = "perfect_interval_build_tests.rs"]
mod tests;
