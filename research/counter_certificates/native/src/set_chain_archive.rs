//! Eager digest-event archive. Delayed checkpoints retain their original roots;
//! only the live binary frontier keeps complete distinct-key runs.
//! This is not the scheduled/raw/certified log or a bounded-latency append API.
use std::mem::size_of;
use crate::*;
use crate::directory::Directory;
use crate::node_slots::NodeSlots;
use crate::segments::{Positions, Segments};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SetChainArchiveError {
    InvalidTrials, OutsideHistory, OutsideSource, InvalidTranscript, RootMismatch,
    Present, SizeOverflow, Allocation, Invariant, Failed,
    PreparationDeadline(Interval), FinalizationDeadline(Interval),
    Interval(SetIntervalError), Run(SetRunError), Fold(SetFoldError),
}
impl From<SetIntervalError> for SetChainArchiveError { fn from(e: SetIntervalError) -> Self { Self::Interval(e) } }
impl From<SetRunError> for SetChainArchiveError { fn from(e: SetRunError) -> Self { Self::Run(e) } }
impl From<SetFoldError> for SetChainArchiveError { fn from(e: SetFoldError) -> Self { Self::Fold(e) } }
impl From<Error> for SetChainArchiveError { fn from(_: Error) -> Self { Self::SizeOverflow } }
type Result<T> = std::result::Result<T, SetChainArchiveError>;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SetChainSeed { pub interval: Interval, pub seed: Hash }
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SetChainAppend { pub checkpoint: Checkpoint, pub seeds: Vec<SetChainSeed> }

/// Sum of the interval kernel's measured service, including failed trials and
/// partial work before a seed callback unwinds. Peak is one job's transferred
/// heap, not whole-process peak or the retained archive plus that workspace.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct SetChainIntervalWork {
    pub jobs: usize, pub completed: usize, pub prepare_steps: usize, pub finalize_steps: usize,
    pub trials: usize, pub seed_requests: usize, pub distinct_rows: usize, pub allocations: usize,
    pub hashes: usize, pub hashed_bytes: u128, pub sha256_compressions: u128, pub peak_heap_bytes: usize,
}
impl SetChainIntervalWork {
    pub(crate) fn include(&mut self, w: SetIntervalWork, complete: bool) {
        self.jobs += 1; self.completed += usize::from(complete);
        self.prepare_steps += w.prepare_steps; self.finalize_steps += w.finalize_steps;
        self.trials += w.trials; self.seed_requests += w.seed_requests; self.distinct_rows += w.keys_copied;
        self.allocations += w.own_allocations + w.merge.allocations + w.packed.allocations
            + w.representatives.low_allocations + w.representatives.select.allocations + w.inverse.allocations;
        self.hashes += w.hashes(); self.hashed_bytes += w.hashed_bytes(); self.sha256_compressions += w.sha256_compressions();
        self.peak_heap_bytes = self.peak_heap_bytes.max(w.peak_heap_bytes);
    }
    pub(crate) fn snapshot(job: &SetIntervalJob) -> Self {
        let mut result = Self::default(); result.include(job.work(), job.complete()); result
    }
    pub(crate) fn include_delta(&mut self, before: Self, after: Self) {
        macro_rules! add { ($($f:ident),*) => { $(self.$f += after.$f - before.$f;)* }; }
        add!(jobs, completed, prepare_steps, finalize_steps, trials, seed_requests, distinct_rows,
            allocations, hashes, hashed_bytes, sha256_compressions);
        self.peak_heap_bytes = self.peak_heap_bytes.max(after.peak_heap_bytes);
    }
}
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct SetChainBuildWork {
    pub events: usize, pub head_branches: usize, pub head_key_comparisons: usize, pub source_reads: usize,
    pub empty_head_hashes: usize, pub chain_hashes: usize, pub leaf_hashes: usize,
    pub publication_root_reads: usize, pub leaf_run_allocations: usize,
    pub frontier_growths: usize, pub frontier_items_at_growth: usize,
    pub transcript_allocations: usize, pub transcript_capacity: usize,
    pub source_storage: SegmentWork, pub node_storage: SegmentWork,
    pub directory_storage: SegmentWork, pub directory_traversal: DirectoryWork, pub posting_tail_allocations: usize,
    pub intervals: SetChainIntervalWork, pub publication: SetFoldWork,
}
impl SetChainBuildWork {
    pub fn hashes(self) -> usize { self.empty_head_hashes + self.chain_hashes + self.leaf_hashes
        + self.intervals.hashes + self.publication.hashes() }
    pub fn hashed_bytes(self) -> u128 {
        self.empty_head_hashes as u128 * (b"ats-set-chain/empty/v1\0".len() + 64) as u128
            + self.chain_hashes as u128 * (b"ats-set-chain/step/v1\0".len() + 144) as u128
            + self.leaf_hashes as u128 * (b"ats-set-chain/leaf/v1\0".len() + 144) as u128
            + self.intervals.hashed_bytes + self.publication.hashed_bytes()
    }
    pub fn sha256_compressions(self) -> u128 {
        self.empty_head_hashes as u128 * (b"ats-set-chain/empty/v1\0".len() as u128 + 64 + 9).div_ceil(64)
            + self.chain_hashes as u128 * (b"ats-set-chain/step/v1\0".len() as u128 + 144 + 9).div_ceil(64)
            + self.leaf_hashes as u128 * (b"ats-set-chain/leaf/v1\0".len() as u128 + 144 + 9).div_ceil(64)
            + self.intervals.sha256_compressions + self.publication.sha256_compressions()
    }
}
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct SetChainQueryWork {
    pub directory_branches: usize, pub key_comparisons: usize, pub posting_comparisons: usize,
    pub source_reads: usize, pub node_reads: usize, pub leaf_hashes: usize, pub endpoint_hashes: usize,
    pub representative_selects: usize, pub inverse_forward_calls: usize, pub inverse_mark_reads: usize,
    pub inverse_shortcut_reads: usize, pub anchor_inspections: usize, pub prefix_record_reads: usize,
    pub opening_blocks: usize, pub opening_siblings: usize, pub path_steps: usize, pub exclusions: usize,
    pub geometry_intervals: usize, pub parent_checks: usize, pub output_records: usize, pub disclosure_reads: usize,
    pub allocations: usize, pub capacity_bytes: usize,
}
impl SetChainQueryWork {
    pub fn hashes(self) -> usize { self.leaf_hashes + self.endpoint_hashes }
    pub fn hashed_bytes(self) -> u128 {
        self.leaf_hashes as u128 * (b"ats-set-chain/leaf/v1\0".len() + 144) as u128
            + self.endpoint_hashes as u128 * (crate::packed_set::KEY_DOMAIN.len() + 64) as u128
    }
    pub fn sha256_compressions(self) -> u128 {
        self.leaf_hashes as u128 * (b"ats-set-chain/leaf/v1\0".len() as u128 + 144 + 9).div_ceil(64)
            + self.endpoint_hashes as u128 * (crate::packed_set::KEY_DOMAIN.len() as u128 + 64 + 9).div_ceil(64)
    }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SetChainArchiveMemory {
    pub source_events: usize, pub distinct: usize, pub postings: usize, pub nodes: usize,
    pub live_runs: usize, pub live_rows: usize, pub live_row_capacity: usize,
    pub source_heap_bytes: usize, pub directory_heap_bytes: usize, pub node_heap_bytes: usize,
    pub helper_heap_bytes: usize, pub frontier_heap_bytes: usize, pub publication: SetFoldMemory, pub header_bytes: usize,
}
impl SetChainArchiveMemory { pub fn heap_bytes(self) -> usize {
    self.source_heap_bytes + self.directory_heap_bytes + self.node_heap_bytes + self.helper_heap_bytes
        + self.frontier_heap_bytes + self.publication.heap_bytes()
} }

// Position is the source slot, and leaf roots are recomputed and charged.
#[derive(Clone, Copy, Debug)]
struct SourceEntry { event: Event, count: usize, chain: Hash }
impl SourceEntry {
    fn leaf(self, position: usize) -> SetChainLeaf { SetChainLeaf { position, event: self.event, count: self.count, chain: self.chain } }
}
#[derive(Debug)]
struct StoredNode { root: Hash, table: SetIntervalTable }
type Frontier = Vec<(SetRun, Hash)>;

fn reserve<T>(length: usize) -> Result<Vec<T>> {
    length.checked_mul(size_of::<T>()).filter(|&b| b <= isize::MAX as usize).ok_or(SetChainArchiveError::SizeOverflow)?;
    let mut v = Vec::new(); v.try_reserve_exact(length).map_err(|_| SetChainArchiveError::Allocation)?; Ok(v)
}
fn push_frontier(frontier: &mut Frontier, value: (SetRun, Hash), work: &mut SetChainBuildWork) -> Result<()> {
    if frontier.len() == frontier.capacity() {
        let cap = frontier.len().checked_mul(2).ok_or(SetChainArchiveError::SizeOverflow)?.max(1);
        cap.checked_mul(size_of::<(SetRun, Hash)>()).filter(|&b| b <= isize::MAX as usize).ok_or(SetChainArchiveError::SizeOverflow)?;
        frontier.try_reserve_exact(cap - frontier.len()).map_err(|_| SetChainArchiveError::Allocation)?;
        work.frontier_growths += 1; work.frontier_items_at_growth += frontier.len();
    }
    frontier.push(value); Ok(())
}
fn front_carries(frontier: &Frontier) -> bool {
    let n = frontier.len(); n >= 2 && frontier[n - 1].0.interval().height == frontier[n - 2].0.interval().height
}
struct JobLedger<'a> { job: Option<SetIntervalJob>, ledger: &'a mut SetChainIntervalWork }
impl Drop for JobLedger<'_> { fn drop(&mut self) {
    if let Some(job) = &self.job { self.ledger.include(job.work(), job.complete()); }
} }
pub(crate) fn build_interval(context: SetChainContext, left: (SetRun, Hash), right: (SetRun, Hash), mode: PackedSetMode,
    cap: usize, seeds: impl FnMut(Interval, usize) -> Option<Hash>, ledger: &mut SetChainIntervalWork) -> Result<SetIntervalProduct>
{
    let job = SetIntervalJob::new(context, left, right, mode, cap)?;
    let mut guard = JobLedger { job: Some(job), ledger };
    let job = guard.job.as_mut().unwrap();
    job.advance_prepare(usize::MAX, seeds)?; job.advance_finalize(usize::MAX)?;
    guard.ledger.include(job.work(), job.complete());
    Ok(guard.job.take().unwrap().finish()?)
}

#[derive(Debug)]
pub struct SetChainArchive {
    context: SetChainContext, trial_limit: usize, source: Segments<SourceEntry>, directory: Directory,
    nodes: NodeSlots<StoredNode>, frontier: Frontier, publisher: SetFoldPublisher, work: SetChainBuildWork, failed: bool,
}
impl SetChainArchive {
    pub fn new(context: SetChainContext, trial_limit: usize) -> Result<Self> {
        if trial_limit == 0 { return Err(SetChainArchiveError::InvalidTrials); }
        Ok(Self { context, trial_limit, source: Segments::default(), directory: Directory::default(),
            nodes: NodeSlots::default(), frontier: Vec::new(), publisher: SetFoldPublisher::new(context, SetFoldMode::Historical),
            work: SetChainBuildWork::default(), failed: false })
    }
    pub fn context(&self) -> SetChainContext { self.context }
    pub fn current(&self) -> Result<Checkpoint> {
        if self.failed { Err(SetChainArchiveError::Failed) } else { Ok(self.publisher.current()?) }
    }
    pub fn checkpoint(&self, count: usize) -> Result<Checkpoint> { Ok(self.publisher.checkpoint(count)?) }
    pub fn work(&self) -> SetChainBuildWork {
        SetChainBuildWork { directory_storage: self.directory.work(), directory_traversal: self.directory.traversal_work(),
            posting_tail_allocations: self.directory.tail_allocations(), publication: self.publisher.work(), ..self.work }
    }
    /// Reporting scans retained helpers; append/query do not call this method.
    pub fn memory(&self) -> SetChainArchiveMemory {
        SetChainArchiveMemory { source_events: self.source.len(), distinct: self.directory.distinct(),
            postings: self.directory.retained_positions(), nodes: self.nodes.iter().count(), live_runs: self.frontier.len(),
            live_rows: self.frontier.iter().map(|(r, _)| r.entries().len()).sum(),
            live_row_capacity: self.frontier.iter().map(|(r, _)| r.memory().entry_capacity).sum(),
            source_heap_bytes: self.source.heap_bytes(), directory_heap_bytes: self.directory.heap_bytes(),
            node_heap_bytes: self.nodes.heap_bytes(), helper_heap_bytes: self.nodes.iter().map(|n| n.table.memory().heap_bytes).sum(),
            frontier_heap_bytes: self.frontier.capacity() * size_of::<(SetRun, Hash)>()
                + self.frontier.iter().map(|(r, _)| r.memory().heap_bytes).sum::<usize>(),
            publication: self.publisher.memory(), header_bytes: size_of::<Self>() }
    }
    fn ingest(&mut self, event: Event) -> Result<(SetRun, Hash)> {
        let position = self.source.len(); let count = position.checked_add(1).ok_or(SetChainArchiveError::SizeOverflow)?;
        let (positions, branches) = self.directory.get(&event.key);
        self.work.head_branches += branches; self.work.head_key_comparisons += usize::from(self.directory.distinct() > 0);
        let previous = if let Some(&p) = positions.last() {
            self.work.source_reads += 1; Some(self.source[p].leaf(p).summary())
        } else { None };
        let leaf = SetChainLeaf::next(self.context, position, event, previous).ok_or(SetChainArchiveError::Invariant)?;
        self.work.empty_head_hashes += usize::from(previous.is_none()); self.work.chain_hashes += 1;
        self.work.source_storage += self.source.push(SourceEntry { event, count: leaf.count, chain: leaf.chain })?;
        self.directory.append(event.key, position)?;
        self.work.node_storage += self.nodes.reserve_next(count).map_err(|_| SetChainArchiveError::Invariant)?;
        let root = leaf.hash(self.context).ok_or(SetChainArchiveError::Invariant)?; self.work.leaf_hashes += 1;
        let run = SetRun::leaf(position, event.key)?; self.work.leaf_run_allocations += 1;
        Ok((run, root))
    }
    fn accept(&mut self, product: SetIntervalProduct) -> Result<(SetRun, Hash)> {
        self.nodes.publish(product.interval, StoredNode { root: product.root,
            table: product.table.ok_or(SetChainArchiveError::Invariant)? }).map_err(|_| SetChainArchiveError::Invariant)?;
        Ok((product.run, product.root))
    }
    fn publish(&mut self) -> Result<Checkpoint> {
        let count = self.source.len();
        let checkpoint = self.publisher.advance(count, |i| {
            self.work.publication_root_reads += 1;
            if i.height == 0 {
                self.work.source_reads += 1; let leaf = self.source.get(i.start)?.leaf(i.start);
                self.work.leaf_hashes += 1; leaf.hash(self.context)
            } else { self.nodes.get(i).map(|n| n.root) }
        })?;
        self.work.events += 1; self.failed = false; Ok(checkpoint)
    }
    pub fn append(&mut self, event: Event, mut seed: impl FnMut(Interval, usize) -> Option<Hash>) -> Result<SetChainAppend> {
        if self.failed { return Err(SetChainArchiveError::Failed); }
        self.failed = true;
        let (run, root) = self.ingest(event)?; let count = self.source.len();
        let mut disclosures = reserve(count.trailing_zeros() as usize)?;
        self.work.transcript_allocations += usize::from(disclosures.capacity() > 0);
        self.work.transcript_capacity += disclosures.capacity();
        push_frontier(&mut self.frontier, (run, root), &mut self.work)?;
        while front_carries(&self.frontier) {
            let right = self.frontier.pop().unwrap(); let left = self.frontier.pop().unwrap();
            let p = build_interval(self.context, left, right, PackedSetMode::Table, self.trial_limit, &mut seed, &mut self.work.intervals)?;
            disclosures.push(SetChainSeed { interval: p.interval, seed: p.set.seed });
            let ready = self.accept(p)?; push_frontier(&mut self.frontier, ready, &mut self.work)?;
        }
        Ok(SetChainAppend { checkpoint: self.publish()?, seeds: disclosures })
    }
}

#[path = "set_chain_archive_query.rs"]
mod query;
#[path = "set_chain_audit.rs"]
mod audit;
pub use audit::{SetChainAudit, SetChainAuditMemory, SetChainAuditWork};
#[path = "set_chain_scheduled.rs"]
mod scheduled;
pub use scheduled::{ScheduledSetChainArchive, ScheduledSetChainAudit, SetChainScheduledAppend,
    SetChainControlWork, SetChainControlMemory, ScheduledSetChainMemory, ScheduledSetChainAuditMemory};
#[cfg(test)]
#[path = "set_chain_archive_tests.rs"]
mod tests;
