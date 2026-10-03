//! Eager composition of canonical head epochs with a single mixed chronology.
//! A nonleaf closed at e retains an exact set iff its mass <= D_e. Historical
//! publication still uses the original delayed cover. This is not a bounded
//! append scheduler or a raw-source/certified log.
use std::mem::size_of;
use std::num::NonZeroUsize;
use crate::*;
use crate::node_slots::NodeSlots;
use crate::segments::Segments;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CappedArchiveError {
    InvalidTrials, OutsideHistory, OutsideSource, InvalidTranscript, RootMismatch,
    Present, SizeOverflow, Allocation, Invariant, Failed, InvalidSchedule,
    PreparationDeadline(Interval), FinalizationDeadline(Interval),
    Epoch(HeadEpochError), Kernel(SetChainArchiveError), Fold(SetFoldError), Run(SetRunError),
}
impl From<HeadEpochError> for CappedArchiveError { fn from(e: HeadEpochError) -> Self { Self::Epoch(e) } }
impl From<SetChainArchiveError> for CappedArchiveError { fn from(e: SetChainArchiveError) -> Self { Self::Kernel(e) } }
impl From<SetIntervalError> for CappedArchiveError { fn from(e: SetIntervalError) -> Self { Self::Kernel(SetChainArchiveError::Interval(e)) } }
impl From<SetFoldError> for CappedArchiveError { fn from(e: SetFoldError) -> Self { Self::Fold(e) } }
impl From<SetRunError> for CappedArchiveError { fn from(e: SetRunError) -> Self { Self::Run(e) } }
impl From<Error> for CappedArchiveError { fn from(_: Error) -> Self { Self::SizeOverflow } }
type Result<T> = std::result::Result<T, CappedArchiveError>;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CappedArchiveAppend { pub checkpoint: Checkpoint, pub seeds: Vec<SetChainSeed> }

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct CappedChronologyWork {
    pub events: usize, pub full_nodes: usize, pub plain_nodes: usize,
    pub plain_consumed_runs: usize, pub plain_consumed_rows: usize,
    pub leaf_hashes: usize, pub endpoint_hashes: usize, pub leaf_run_allocations: usize,
    pub publication_root_reads: usize, pub publication_source_reads: usize,
    pub frontier_growths: usize, pub frontier_items_at_growth: usize,
    pub transcript_allocations: usize, pub transcript_capacity: usize,
    pub node_storage: SegmentWork, pub table_storage: SegmentWork,
    pub intervals: SetChainIntervalWork, pub publication: SetFoldWork,
}
impl CappedChronologyWork {
    pub fn hashes(self) -> usize { self.leaf_hashes + self.plain_nodes + self.endpoint_hashes
        + self.intervals.hashes + self.publication.hashes() }
    pub fn hashed_bytes(self) -> u128 {
        self.leaf_hashes as u128 * (b"ats-set-chain/leaf/v1\0".len() + 144) as u128
            + self.plain_nodes as u128 * (crate::capped_chain::PLAIN_DOMAIN.len() + 112) as u128
            + self.endpoint_hashes as u128 * (b"ats-capped-chain/endpoint/v1\0".len() + 144) as u128
            + self.intervals.hashed_bytes + self.publication.hashed_bytes()
    }
    pub fn sha256_compressions(self) -> u128 {
        self.leaf_hashes as u128 * (b"ats-set-chain/leaf/v1\0".len() as u128 + 144 + 9).div_ceil(64)
            + self.plain_nodes as u128 * (crate::capped_chain::PLAIN_DOMAIN.len() as u128 + 112 + 9).div_ceil(64)
            + self.endpoint_hashes as u128 * (b"ats-capped-chain/endpoint/v1\0".len() as u128 + 144 + 9).div_ceil(64)
            + self.intervals.sha256_compressions + self.publication.sha256_compressions()
    }
}
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct CappedArchiveWork { pub heads: HeadEpochProducerWork, pub chronology: CappedChronologyWork }
impl CappedArchiveWork {
    pub fn hashes(self) -> usize { self.heads.hashes() + self.chronology.hashes() }
    pub fn hashed_bytes(self) -> u128 { self.heads.hashed_bytes() + self.chronology.hashed_bytes() }
    pub fn sha256_compressions(self) -> u128 { self.heads.sha256_compressions() + self.chronology.sha256_compressions() }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CappedArchiveMemory {
    pub heads: HeadEpochProducerMemory, pub nodes: usize, pub full_nodes: usize, pub plain_nodes: usize,
    pub node_slot_bytes: usize, pub node_heap_bytes: usize, pub table_heap_bytes: usize, pub helper_heap_bytes: usize,
    pub frontier_entries: usize, pub live_runs: usize, pub live_rows: usize, pub live_row_capacity: usize,
    pub frontier_heap_bytes: usize, pub publication: SetFoldMemory, pub header_bytes: usize,
}
impl CappedArchiveMemory { pub fn heap_bytes(self) -> usize {
    self.heads.heap_bytes() + self.node_heap_bytes + self.table_heap_bytes + self.helper_heap_bytes
        + self.frontier_heap_bytes + self.publication.heap_bytes()
} }

// Plain nodes use this same small header and never allocate a table header.
// The outer NodeSlots presence tag and all pool capacity are charged as well.
#[derive(Clone, Copy, Debug)]
struct StoredNode { root: Hash, table: Option<NonZeroUsize> }
#[derive(Debug)]
struct Front { interval: Interval, root: Hash, run: Option<SetRun> }
type Frontier = Vec<Front>;

fn reserve<T>(length: usize) -> Result<Vec<T>> {
    length.checked_mul(size_of::<T>()).filter(|&b| b <= isize::MAX as usize).ok_or(CappedArchiveError::SizeOverflow)?;
    let mut v = Vec::new(); v.try_reserve_exact(length).map_err(|_| CappedArchiveError::Allocation)?; Ok(v)
}
fn push_frontier(frontier: &mut Frontier, value: Front, work: &mut CappedChronologyWork) -> Result<()> {
    if frontier.len() == frontier.capacity() {
        let cap = frontier.len().checked_mul(2).ok_or(CappedArchiveError::SizeOverflow)?.max(1);
        cap.checked_mul(size_of::<Front>()).filter(|&b| b <= isize::MAX as usize).ok_or(CappedArchiveError::SizeOverflow)?;
        frontier.try_reserve_exact(cap - frontier.len()).map_err(|_| CappedArchiveError::Allocation)?;
        work.frontier_growths += 1; work.frontier_items_at_growth += frontier.len();
    }
    frontier.push(value); Ok(())
}
fn front_carries(frontier: &Frontier) -> bool {
    let n = frontier.len(); n >= 2 && frontier[n - 1].interval.height == frontier[n - 2].interval.height
}
fn frontier_heap(frontier: &Frontier) -> usize {
    frontier.capacity() * size_of::<Front>() + frontier.iter().filter_map(|f| f.run.as_ref()).map(|r| r.memory().heap_bytes).sum::<usize>()
}
fn leaf_front(context: CappedChainContext, leaf: SetChainLeaf, work: &mut CappedChronologyWork) -> Result<Front> {
    let root = leaf.hash(context.chain()).ok_or(CappedArchiveError::Invariant)?; work.leaf_hashes += 1;
    let run = SetRun::leaf(leaf.position, leaf.event.key)?; work.leaf_run_allocations += 1;
    Ok(Front { interval: run.interval(), root, run: Some(run) })
}
fn plain_front(context: CappedChainContext, interval: Interval, left: Front, right: Front,
    work: &mut CappedChronologyWork) -> Result<Front>
{
    if crate::chronology::parent(left.interval, right.interval) != Some(interval) { return Err(CappedArchiveError::Invariant); }
    for run in [&left.run, &right.run].into_iter().flatten() {
        work.plain_consumed_runs += 1; work.plain_consumed_rows += run.entries().len();
    }
    let root = capped_chain_branch(context, interval, CappedBranch::Plain, [left.root, right.root])
        .ok_or(CappedArchiveError::Invariant)?;
    work.plain_nodes += 1;
    // Plain parents consume rather than retain their children's live key rows.
    Ok(Front { interval, root, run: None })
}
fn full_front(product: SetIntervalProduct, work: &mut CappedChronologyWork) -> (Front, Option<SetIntervalTable>) {
    work.full_nodes += 1;
    (Front { interval: product.interval, root: product.root, run: Some(product.run) }, product.table)
}
fn combine(context: CappedChainContext, left: Front, right: Front, distinct: usize,
    mode: PackedSetMode, trial_limit: usize, seeds: impl FnMut(Interval, usize) -> Option<Hash>,
    work: &mut CappedChronologyWork) -> Result<(Front, Option<SetIntervalTable>, Option<SetChainSeed>)>
{
    let interval = crate::chronology::parent(left.interval, right.interval).ok_or(CappedArchiveError::Invariant)?;
    let mass = interval.end().ok_or(CappedArchiveError::Invariant)? - interval.start;
    if mass > distinct {
        Ok((plain_front(context, interval, left, right, work)?, None, None))
    } else {
        let a = left.run.ok_or(CappedArchiveError::Invariant)?;
        let b = right.run.ok_or(CappedArchiveError::Invariant)?;
        let product = crate::set_chain_archive::build_interval(context.chain(), (a, left.root), (b, right.root),
            mode, trial_limit, seeds, &mut work.intervals)?;
        if product.interval != interval { return Err(CappedArchiveError::Invariant); }
        let seed = SetChainSeed { interval, seed: product.set.seed };
        let (front, table) = full_front(product, work); Ok((front, table, Some(seed)))
    }
}

#[derive(Debug)]
pub struct CappedChainArchive {
    context: CappedChainContext, trial_limit: usize, heads: HeadEpochProducer,
    nodes: NodeSlots<StoredNode>, tables: Segments<SetIntervalTable>, frontier: Frontier,
    publisher: SetFoldPublisher, current: Checkpoint, work: CappedChronologyWork, failed: bool,
}
impl CappedChainArchive {
    pub fn new(context: CappedChainContext, trial_limit: usize) -> Result<Self> {
        if trial_limit == 0 { return Err(CappedArchiveError::InvalidTrials); }
        let heads = HeadEpochProducer::new(context.chain())?;
        let publisher = SetFoldPublisher::new(context.chain(), SetFoldMode::Historical);
        let current = heads.current()?.endpoint(publisher.current()?).and_then(|e| e.checkpoint(context))
            .ok_or(CappedArchiveError::Invariant)?;
        Ok(Self { context, trial_limit, heads, nodes: NodeSlots::default(), tables: Segments::default(),
            frontier: Vec::new(), publisher, current, work: CappedChronologyWork { endpoint_hashes: 1, ..Default::default() }, failed: false })
    }
    pub fn context(&self) -> CappedChainContext { self.context }
    pub fn current(&self) -> Result<Checkpoint> { if self.failed { Err(CappedArchiveError::Failed) } else { Ok(self.current) } }
    pub fn work(&self) -> CappedArchiveWork {
        CappedArchiveWork { heads: self.heads.work(), chronology: CappedChronologyWork { publication: self.publisher.work(), ..self.work } }
    }
    /// Container walks occur only in this reporting method, never append/query.
    pub fn memory(&self) -> CappedArchiveMemory {
        let nodes = self.nodes.iter().count(); let full_nodes = self.tables.len();
        CappedArchiveMemory { heads: self.heads.memory(), nodes, full_nodes, plain_nodes: nodes - full_nodes,
            node_slot_bytes: size_of::<Option<StoredNode>>(), node_heap_bytes: self.nodes.heap_bytes(), table_heap_bytes: self.tables.heap_bytes(),
            helper_heap_bytes: self.tables.iter().map(|t| t.memory().heap_bytes).sum(), frontier_entries: self.frontier.len(),
            live_runs: self.frontier.iter().filter(|f| f.run.is_some()).count(),
            live_rows: self.frontier.iter().filter_map(|f| f.run.as_ref()).map(|r| r.entries().len()).sum(),
            live_row_capacity: self.frontier.iter().filter_map(|f| f.run.as_ref()).map(|r| r.memory().entry_capacity).sum(),
            frontier_heap_bytes: frontier_heap(&self.frontier), publication: self.publisher.memory(), header_bytes: size_of::<Self>() }
    }
    fn accept(&mut self, front: Front, table: Option<SetIntervalTable>) -> Result<Front> {
        let id = if let Some(table) = table {
            if front.run.is_none() || table.interval() != front.interval { return Err(CappedArchiveError::Invariant); }
            let id = NonZeroUsize::new(self.tables.len().checked_add(1).ok_or(CappedArchiveError::SizeOverflow)?)
                .ok_or(CappedArchiveError::Invariant)?;
            self.work.table_storage += self.tables.push(table)?; Some(id)
        } else { if front.run.is_some() { return Err(CappedArchiveError::Invariant); } None };
        self.nodes.publish(front.interval, StoredNode { root: front.root, table: id }).map_err(|_| CappedArchiveError::Invariant)?;
        Ok(front)
    }
    fn ingest(&mut self, event: Event) -> Result<(HeadEpochFrame, Front)> {
        let update = self.heads.append(event)?;
        self.work.node_storage += self.nodes.reserve_next(update.frame.count).map_err(|_| CappedArchiveError::Invariant)?;
        Ok((update.frame, leaf_front(self.context, update.leaf, &mut self.work)?))
    }
    fn publish(&mut self, frame: HeadEpochFrame) -> Result<Checkpoint> {
        let chronology = self.publisher.advance(frame.count, |i| {
            self.work.publication_root_reads += 1;
            if i.height == 0 {
                self.work.publication_source_reads += 1; let leaf = self.heads.leaf(i.start)?;
                self.work.leaf_hashes += 1; leaf.hash(self.context.chain())
            } else { self.nodes.get(i).map(|n| n.root) }
        })?;
        self.current = frame.endpoint(chronology).and_then(|e| e.checkpoint(self.context)).ok_or(CappedArchiveError::Invariant)?;
        self.work.endpoint_hashes += 1; self.work.events += 1; self.failed = false; Ok(self.current)
    }
    pub fn append(&mut self, event: Event, mut seed: impl FnMut(Interval, usize) -> Option<Hash>) -> Result<CappedArchiveAppend> {
        if self.failed { return Err(CappedArchiveError::Failed); }
        self.failed = true;
        let (frame, leaf) = self.ingest(event)?; let count = frame.count;
        let full = count.trailing_zeros().min(frame.distinct.ilog2()) as usize;
        let mut seeds = reserve(full)?;
        self.work.transcript_allocations += usize::from(seeds.capacity() > 0); self.work.transcript_capacity += seeds.capacity();
        push_frontier(&mut self.frontier, leaf, &mut self.work)?;
        while front_carries(&self.frontier) {
            let right = self.frontier.pop().unwrap(); let left = self.frontier.pop().unwrap();
            let (front, table, disclosure) = combine(self.context, left, right, frame.distinct,
                PackedSetMode::Table, self.trial_limit, &mut seed, &mut self.work)?;
            if let Some(s) = disclosure { seeds.push(s); }
            let front = self.accept(front, table)?; push_frontier(&mut self.frontier, front, &mut self.work)?;
        }
        if seeds.len() != full { return Err(CappedArchiveError::Invariant); }
        Ok(CappedArchiveAppend { checkpoint: self.publish(frame)?, seeds })
    }
}

#[path = "capped_chain_archive_query.rs"]
mod query;
pub use query::CappedArchiveQueryWork;
#[path = "capped_chain_audit.rs"]
mod audit;
pub use audit::{CappedChainAudit, CappedAuditWork, CappedAuditMemory};
#[path = "capped_chain_scheduled.rs"]
mod scheduled;
pub use scheduled::{ScheduledCappedChainArchive, ScheduledCappedChainAudit, CappedScheduledAppend,
    CappedControlWork, CappedControlMemory, ScheduledCappedMemory, ScheduledCappedAuditMemory};
