//! Eager complete digest-event archive for the perfect-slot relation. All old
//! checkpoints remain readable; queries require full semantic replay externally.
//! Explicit seed callbacks/caps do not supply an RNG or worst-case append bound.
use std::num::NonZeroUsize;
use ats_grouped_catalog_research::SelectIndex;
use crate::{ArchiveError, BatchProof, Checkpoint, Event, Group, GroupError, Hash,
    ImplicitInverseBuilder, ImplicitInverseIndex, Interval, InverseIndexError, Occurrence, PerfectSlotError,
    PerfectSlotJob, PerfectSlotJobWork, PerfectSlotMode, PerfectSlotProduct, PerfectSlotTable,
    SegmentWork, SharedLabel, SmallCatalogEntry, join_groups,
    shared_branch, singleton_group, small_catalog_digest};
use crate::perfect_protocol::{PerfectContext, PerfectHeader, PerfectLargeOpening,
    perfect_batch_branch, perfect_batch_leaf};
use crate::directory::Directory;
use crate::node_slots::NodeSlots;
use crate::protocol::{checkpoint_from_fold, empty_fold, fold_peak};
use crate::segments::Segments;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PerfectArchiveError {
    Failed, OutsideHistory, InvalidInterval, NotAbsent, SizeOverflow, Allocation, Invariant,
    ZeroTrialLimit, SeedUnavailable, TrialLimit, WrongPhase, Incomplete,
    PreparationDeadline(Interval),
    Core(ArchiveError), Slot(PerfectSlotError), Inverse(InverseIndexError),
}
impl From<ArchiveError> for PerfectArchiveError { fn from(e: ArchiveError) -> Self { Self::Core(e) } }
impl From<crate::Error> for PerfectArchiveError { fn from(e: crate::Error) -> Self { Self::Core(ArchiveError::Counter(e)) } }
impl From<GroupError> for PerfectArchiveError { fn from(e: GroupError) -> Self { Self::Core(ArchiveError::Group(e)) } }
impl From<PerfectSlotError> for PerfectArchiveError { fn from(e: PerfectSlotError) -> Self { Self::Slot(e) } }
impl From<InverseIndexError> for PerfectArchiveError { fn from(e: InverseIndexError) -> Self { Self::Inverse(e) } }

const SINGLE: usize = 0;
const PAIR: usize = 1;
const SMALL: usize = 2;
const LARGE: usize = 3;
#[derive(Clone, Copy, Debug)]
#[repr(transparent)]
struct NodeRef(NonZeroUsize);
impl NodeRef {
    fn new(index: usize, kind: usize) -> Result<Self, PerfectArchiveError> {
        if kind > LARGE { return Err(PerfectArchiveError::Invariant); }
        let value = index.checked_mul(4).and_then(|index| index.checked_add(kind)).and_then(|value| value.checked_add(1))
            .and_then(NonZeroUsize::new).ok_or(PerfectArchiveError::SizeOverflow)?;
        Ok(Self(value))
    }
    fn index(self) -> usize { (self.0.get() - 1) >> 2 }
    fn kind(self) -> usize { (self.0.get() - 1) & 3 }
}
#[derive(Clone, Copy, Debug)]
struct SmallEntry { posting: usize, hash: Hash }
#[derive(Clone, Copy, Debug)]
struct SmallNode { root: Hash, header: Hash, start: usize, count: usize }
#[derive(Debug)]
struct LargeNode {
    root: Hash, header: Hash, table: PerfectSlotTable, batch: Batch,
    representatives: SelectIndex, inverse: ImplicitInverseIndex,
}
#[derive(Clone, Copy, Debug)]
struct RunEntry { group: Group, posting: usize }
#[derive(Debug)]
struct Run { interval: Interval, entries: Vec<RunEntry>, root: Hash, before: Hash }

fn capacity<T>(count: usize) -> Result<(), PerfectArchiveError> {
    count.checked_mul(std::mem::size_of::<T>()).filter(|&bytes| bytes <= isize::MAX as usize)
        .ok_or(PerfectArchiveError::SizeOverflow).map(|_| ())
}
fn source_entry(events: &Segments<Event>, group: Group) -> Result<(SmallCatalogEntry, usize), PerfectArchiveError> {
    let first = *events.get(group.first).ok_or(PerfectArchiveError::Invariant)?;
    let last = if group.first == group.last { first } else { *events.get(group.last).ok_or(PerfectArchiveError::Invariant)? };
    if first.key != last.key { return Err(PerfectArchiveError::Invariant); }
    Ok((SmallCatalogEntry { key: first.key, group, last_record: last.record }, 1 + usize::from(group.first != group.last)))
}
#[derive(Debug)]
struct Batch { entries: Vec<Group>, hashes: Vec<Hash> }
impl Batch {
    fn heap_bytes(&self) -> usize { self.entries.capacity() * std::mem::size_of::<Group>() + self.hashes.capacity() * std::mem::size_of::<Hash>() }
    fn entry(&self, events: &Segments<Event>, index: usize, work: &mut PerfectQueryWork) -> Result<SmallCatalogEntry, PerfectArchiveError> {
        let (entry, reads) = source_entry(events, *self.entries.get(index).ok_or(PerfectArchiveError::Invariant)?)?;
        work.source_event_reads += reads; Ok(entry)
    }
    fn root(&self, context: PerfectContext, interval: Interval, events: &Segments<Event>, work: &mut PerfectQueryWork) -> Result<Hash, PerfectArchiveError> {
        match self.entries.len() {
            0 => Ok([0; 32]),
            1 => { let entry = self.entry(events, 0, work)?; work.outer_recomputed_hashes += 1; Ok(perfect_batch_leaf(context, interval, entry)) }
            _ => self.hashes.last().copied().ok_or(PerfectArchiveError::Invariant),
        }
    }
    fn range_root(&self, context: PerfectContext, interval: Interval, events: &Segments<Event>, lo: usize, hi: usize, node: Option<usize>, work: &mut PerfectQueryWork) -> Result<Hash, PerfectArchiveError> {
        if hi - lo == 1 {
            let entry = self.entry(events, lo, work)?; work.outer_recomputed_hashes += 1;
            Ok(perfect_batch_leaf(context, interval, entry))
        } else { self.hashes.get(node.ok_or(PerfectArchiveError::Invariant)?).copied().ok_or(PerfectArchiveError::Invariant) }
    }
    fn find(&self, events: &Segments<Event>, key: &Hash, work: &mut PerfectQueryWork) -> Result<usize, PerfectArchiveError> {
        work.maximum_batch_search = work.maximum_batch_search.max(self.entries.len());
        let (mut lo, mut hi) = (0, self.entries.len());
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            let stored = events.get(self.entries[mid].first).ok_or(PerfectArchiveError::Invariant)?.key;
            work.source_event_reads += 1; work.batch_comparisons += 1;
            match stored.cmp(key) { std::cmp::Ordering::Less => lo = mid + 1,
                std::cmp::Ordering::Greater => hi = mid, std::cmp::Ordering::Equal => return Ok(mid) }
        }
        Err(PerfectArchiveError::Invariant)
    }
    fn prove(&self, context: PerfectContext, interval: Interval, events: &Segments<Event>, index: usize, work: &mut PerfectQueryWork) -> Result<BatchProof, PerfectArchiveError> {
        if index >= self.entries.len() { return Err(PerfectArchiveError::Invariant); }
        let (mut lo, mut hi, mut node) = (0, self.entries.len(), self.hashes.len().checked_sub(1));
        let mut siblings = Vec::new();
        while hi - lo > 1 {
            let mid = lo + (hi - lo) / 2; let parent = node.ok_or(PerfectArchiveError::Invariant)?;
            let left = if mid - lo > 1 { Some(parent.checked_sub(hi - mid).ok_or(PerfectArchiveError::Invariant)?) } else { None };
            let right = if hi - mid > 1 { Some(parent.checked_sub(1).ok_or(PerfectArchiveError::Invariant)?) } else { None };
            if index < mid {
                siblings.push(self.range_root(context, interval, events, mid, hi, right, work)?); hi = mid; node = left;
            } else {
                siblings.push(self.range_root(context, interval, events, lo, mid, left, work)?); lo = mid; node = right;
            }
        }
        siblings.reverse(); Ok(BatchProof { index, siblings })
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct PerfectWork {
    pub source_hashes: usize, pub merged_keys: usize, pub group_joins: usize, pub run_key_reads: usize,
    pub source_event_reads: usize, pub single_nodes: usize, pub pair_nodes: usize, pub small_nodes: usize,
    pub large_nodes: usize, pub seed_requests: usize, pub trial_attempts: usize, pub cyclic_trials: usize,
    pub graph_vertices: usize, pub graph_key_hashes: usize, pub queue_pops: usize, pub peeled_edges: usize,
    pub orientation_assignments: usize, pub slot_hashes: usize, pub slot_hashed_bytes: u128,
    pub slot_sha256_compressions: u128, pub pivot_select_steps: usize,
    pub slot_graph_steps: usize, pub slot_encoding_steps: usize, pub slot_allocations: usize,
    /// Peak owned heap of one slot job, including its prepared key/count input.
    /// Excludes enclosing interval runs and other archive state.
    pub peak_slot_heap_bytes: usize,
    pub representative_words: usize, pub representative_marks: usize, pub representative_word_reads: usize,
    pub representative_select_steps: usize, pub inverse_forward_calls: usize,
    pub inverse_steps: usize, pub inverse_allocations: usize,
    /// Inverse-builder scratch/final buffers only; table and source helpers
    /// retained by the enclosing interval are separate allocations.
    pub peak_inverse_heap_bytes: usize,
    pub large_birth_entries: usize, pub batch_hashes: usize, pub header_hashes: usize,
    pub chronology_hashes: usize, pub publication_hashes: usize, pub storage: SegmentWork,
    pub frontier_items_at_growth: usize,
    pub interval_prepare_steps: usize, pub interval_finalize_steps: usize, pub interval_allocations: usize,
    /// Includes owned child/merged runs and all simultaneously live interval
    /// buffers; external source/directory, node pools, inline headers and RSS
    /// are separate. This is not the sum of individual component peaks.
    pub peak_interval_heap_bytes: usize,
}
impl PerfectWork {
    /// Construction calls, including completed failed graph trials. Excludes
    /// caller context/seed derivation, queries, raw processing and signatures.
    /// A primitive error before it returns its ledger is not a complete ledger.
    pub fn index_hashes(self) -> usize {
        self.source_hashes + self.group_joins + self.slot_hashes + self.inverse_forward_calls
            + self.batch_hashes + self.header_hashes + self.chronology_hashes + self.publication_hashes
    }
    fn slot_progress(&mut self, before: PerfectSlotJobWork, after: PerfectSlotJobWork) {
        self.slot_graph_steps += after.graph_steps - before.graph_steps; self.slot_encoding_steps += after.encoding_steps - before.encoding_steps;
        self.slot_allocations += after.allocations - before.allocations; self.interval_allocations += after.allocations - before.allocations;
        self.peak_slot_heap_bytes = self.peak_slot_heap_bytes.max(after.peak_heap_bytes);
        self.graph_vertices += after.build.graph_vertices - before.build.graph_vertices;
        self.graph_key_hashes += after.build.key_hashes - before.build.key_hashes; self.queue_pops += after.build.queue_pops - before.build.queue_pops;
        self.peeled_edges += after.build.peeled_edges - before.build.peeled_edges;
        self.orientation_assignments += after.build.orientation_assignments - before.build.orientation_assignments;
        self.slot_hashes += after.hashes() - before.hashes(); self.slot_hashed_bytes += after.hashed_bytes() - before.hashed_bytes();
        self.slot_sha256_compressions += after.sha256_compressions() - before.sha256_compressions();
        self.pivot_select_steps += after.build.pivots.steps - before.build.pivots.steps;
    }
}
impl std::ops::AddAssign for PerfectWork {
    fn add_assign(&mut self, other: Self) {
        macro_rules! sum { ($($field:ident),*) => { $(self.$field += other.$field;)* }; }
        sum!(source_hashes, merged_keys, group_joins, run_key_reads, source_event_reads, single_nodes, pair_nodes, small_nodes,
            large_nodes, seed_requests, trial_attempts, cyclic_trials, graph_vertices, graph_key_hashes, queue_pops, peeled_edges,
            orientation_assignments, slot_hashes, slot_hashed_bytes, slot_sha256_compressions, pivot_select_steps,
            slot_graph_steps, slot_encoding_steps, slot_allocations, representative_words, representative_marks, representative_word_reads,
            representative_select_steps, inverse_forward_calls, inverse_steps, inverse_allocations, large_birth_entries, batch_hashes,
            header_hashes, chronology_hashes, publication_hashes, frontier_items_at_growth,
            interval_prepare_steps, interval_finalize_steps, interval_allocations);
        self.storage += other.storage;
        self.peak_slot_heap_bytes = self.peak_slot_heap_bytes.max(other.peak_slot_heap_bytes);
        self.peak_inverse_heap_bytes = self.peak_inverse_heap_bytes.max(other.peak_inverse_heap_bytes);
        self.peak_interval_heap_bytes = self.peak_interval_heap_bytes.max(other.peak_interval_heap_bytes);
    }
}
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct PerfectQueryWork {
    pub directory_bits: usize, pub visited: usize, pub counter_openings: usize,
    pub key_hashes: usize, pub collisions: usize, pub inverse_forward_calls: usize,
    pub inverse_mark_reads: usize, pub inverse_shortcut_reads: usize,
    pub groups: usize, pub small_catalogs: usize, pub output: usize, pub source_event_reads: usize,
    /// Archive-level only; counter openings additionally reconstruct omitted
    /// leaf siblings. Key-evaluator hashes are counted separately above.
    pub outer_recomputed_hashes: usize,
    pub position_comparisons: usize, pub maximum_position_search: usize,
    pub batch_comparisons: usize, pub maximum_batch_search: usize,
}
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct PerfectMemory {
    pub events: usize, pub checkpoints: usize, pub directory: usize, pub slots: usize,
    pub terminal_roots: usize, pub small_nodes: usize, pub small_entries: usize, pub large_nodes: usize,
    pub table_buffers: usize, pub representative_buffers: usize, pub inverse_buffers: usize,
    pub batch_buffers: usize, pub frontier: usize,
    pub intervals: usize, pub small_entry_count: usize, pub large_birth_entries: usize,
    pub frontier_entries: usize, pub position_entries: usize, pub posting_tail_allocations: usize,
    pub published_events: usize, pub retained_events: usize, pub large_interval_events: usize,
    pub slot_payload_bits: usize, pub representative_payload_bits: usize,
    pub inverse_mark_bits: usize, pub inverse_pointer_bits: usize, pub inverse_rank_entries: usize,
}
impl PerfectMemory {
    /// Exact retained native capacities; excludes temporary builder peak,
    /// allocator metadata, the inline archive header, raw data and certificates.
    pub fn heap_bytes(self) -> usize {
        self.events + self.checkpoints + self.directory + self.slots + self.terminal_roots + self.small_nodes
            + self.small_entries + self.large_nodes + self.table_buffers + self.representative_buffers
            + self.inverse_buffers + self.batch_buffers + self.frontier
    }
}

#[derive(Debug)]
pub struct PerfectArchive {
    context: PerfectContext, max_trials: usize, events: Segments<Event>, nodes: NodeSlots<NodeRef>,
    terminals: Segments<Hash>, small: Segments<SmallNode>, small_entries: Segments<SmallEntry>,
    large: Segments<LargeNode>, directory: Directory, frontier: Vec<Option<Run>>,
    checkpoints: Segments<Hash>, folded: Hash, empty: Checkpoint, work: PerfectWork, failed: bool,
    schedule: Option<crate::ScheduledContext>,
}
impl PerfectArchive {
    pub fn new(context: PerfectContext, max_trials: usize) -> Result<Self, PerfectArchiveError> {
        if max_trials == 0 { return Err(PerfectArchiveError::ZeroTrialLimit); }
        let binding = context.chronology().binding(); let folded = empty_fold(&binding);
        Ok(Self::from_publication(context, max_trials, folded, checkpoint_from_fold(&binding, 0, folded)))
    }
    fn from_publication(context: PerfectContext, max_trials: usize, folded: Hash, empty: Checkpoint) -> Self {
        Self { context, max_trials, events: Segments::default(), nodes: NodeSlots::default(), terminals: Segments::default(),
            small: Segments::default(), small_entries: Segments::default(), large: Segments::default(),
            directory: Directory::default(), frontier: Vec::new(), checkpoints: Segments::default(), folded,
            empty, work: PerfectWork { publication_hashes: 2, ..Default::default() }, failed: false, schedule: None }
    }
    pub fn context(&self) -> PerfectContext { self.context }
    fn cover(&self, count: usize) -> Vec<Interval> { self.schedule.map_or_else(|| crate::cover(count), |s| s.cover(count)) }
    /// Published length; a failed partial append can retain an extra source event.
    pub fn len(&self) -> usize { self.checkpoints.len() }
    pub fn is_empty(&self) -> bool { self.len() == 0 }
    pub fn is_failed(&self) -> bool { self.failed }
    pub fn work(&self) -> PerfectWork { self.work }
    pub fn directory_work(&self) -> SegmentWork { self.directory.work() }
    pub fn checkpoint(&self, count: usize) -> Result<Checkpoint, PerfectArchiveError> {
        if count == 0 { return Ok(self.empty); }
        Ok(Checkpoint { count, root: *self.checkpoints.get(count - 1).ok_or(PerfectArchiveError::OutsideHistory)? })
    }
    pub fn memory(&self) -> PerfectMemory {
        let mut memory = PerfectMemory { events: self.events.heap_bytes(), checkpoints: self.checkpoints.heap_bytes(),
            directory: self.directory.heap_bytes(), slots: self.nodes.heap_bytes(), terminal_roots: self.terminals.heap_bytes(),
            small_nodes: self.small.heap_bytes(), small_entries: self.small_entries.heap_bytes(), large_nodes: self.large.heap_bytes(),
            frontier: self.frontier.capacity() * std::mem::size_of::<Option<Run>>()
                + self.frontier.iter().flatten().map(|run| run.entries.capacity() * std::mem::size_of::<RunEntry>()).sum::<usize>(),
            intervals: self.terminals.len() + self.small.len() + self.large.len(), small_entry_count: self.small_entries.len(),
            frontier_entries: self.frontier.iter().flatten().map(|run| run.entries.len()).sum(),
            position_entries: self.directory.retained_positions(), posting_tail_allocations: self.directory.tail_allocations(),
            published_events: self.len(), retained_events: self.events.len(), ..Default::default() };
        for node in self.large.iter() {
            let table = node.table.memory(); let inverse = node.inverse.memory();
            memory.table_buffers += table.heap_bytes;
            memory.representative_buffers += node.representatives.allocated_heap_bytes();
            memory.inverse_buffers += inverse.heap_bytes; memory.batch_buffers += node.batch.heap_bytes();
            memory.large_birth_entries += node.batch.entries.len();
            memory.large_interval_events += node.table.root().source_count().unwrap();
            memory.slot_payload_bits += table.orientation_bits + table.counter_bits + table.helper_orientation_bits + table.pivot_payload_bits;
            memory.representative_payload_bits += node.representatives.payload_bits();
            memory.inverse_mark_bits += inverse.mark_bits; memory.inverse_pointer_bits += inverse.pointer_bits;
            memory.inverse_rank_entries += inverse.rank_entries;
        }
        memory
    }
    fn node(&self, interval: Interval) -> Result<NodeRef, PerfectArchiveError> {
        if interval.height == 0 || interval.end().is_none_or(|end| end > self.len()) { return Err(PerfectArchiveError::InvalidInterval); }
        self.nodes.get(interval).copied().ok_or(PerfectArchiveError::InvalidInterval)
    }
    fn ingest(&mut self, event: Event) -> Result<(Interval, RunEntry), PerfectArchiveError> {
        if self.failed { return Err(PerfectArchiveError::Failed); }
        self.failed = true;
        if self.events.len() != self.len() { return Err(PerfectArchiveError::Invariant); }
        let position = self.len(); let count = position.checked_add(1).ok_or(PerfectArchiveError::SizeOverflow)?;
        let group = singleton_group(&self.context.chronology().binding(), &event.key, Occurrence { position, record: event.record })?;
        self.work.source_hashes += 1; self.work.storage += self.events.push(event)?;
        self.work.storage += self.nodes.reserve_next(count)?;
        let posting = self.directory.append(event.key, position)?;
        Ok((Interval { start: position, height: 0 }, RunEntry { group, posting }))
    }
    /// The callback receives a fully fixed interval and zero-based trial index.
    /// None or cap exhaustion stops publication and all subsequent appends;
    /// already published prefixes remain readable. No resume/rollback is supplied.
    pub fn append(&mut self, event: Event, mut seed: impl FnMut(Interval, usize) -> Option<Hash>) -> Result<(), PerfectArchiveError> {
        let (interval, entry) = self.ingest(event)?; let count = self.events.len();
        let mut run = Run { interval, entries: vec![entry], root: entry.group.hash, before: self.folded };
        loop {
            let height = run.interval.height as usize;
            if height == self.frontier.len() {
                if self.frontier.len() == self.frontier.capacity() { self.work.frontier_items_at_growth += self.frontier.len(); }
                self.frontier.push(None);
            }
            if let Some(left) = self.frontier[height].take() { run = self.combine(left, run, &mut seed)?; }
            else {
                let binding = self.context.chronology().binding();
                let folded = fold_peak(&binding, run.interval, run.before, run.root);
                let cp = checkpoint_from_fold(&binding, count, folded); self.work.publication_hashes += 2;
                self.work.storage += self.checkpoints.push(cp.root)?;
                self.folded = folded; self.frontier[height] = Some(run); self.failed = false; return Ok(());
            }
        }
    }
}

#[path = "perfect_build.rs"]
mod build;
#[path = "perfect_interval_build.rs"]
mod interval_build;
use interval_build::{PerfectIntervalJob, PerfectIntervalProduct, PerfectNodeProduct};
#[path = "perfect_query.rs"]
mod query;
#[path = "perfect_scheduled.rs"]
mod scheduled;
pub use scheduled::{ScheduledPerfectArchive, ScheduledPerfectMemory};
#[cfg(test)]
#[path = "perfect_archive_tests.rs"]
mod tests;
