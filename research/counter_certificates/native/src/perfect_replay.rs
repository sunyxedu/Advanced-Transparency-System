//! Forward-only own-state semantic reconstruction for the eager Perfect profile.
//! Source authentication, raw projection, signatures and bounded publication
//! are not supplied here. No producer slot/count array or query helper is trusted.
use std::mem::size_of;
use crate::{Checkpoint, Event, GroupError, Hash, Interval, Occurrence, PerfectContext, PerfectHeader,
    PerfectSlotError, PerfectSlotJob, PerfectSlotJobWork, PerfectSlotMode, PerfectSlotProduct, PerfectSlotRoot, SharedLabel, SmallCatalogEntry,
    join_groups, shared_branch, singleton_group, small_catalog_digest};
use crate::perfect_protocol::{perfect_batch_branch, perfect_batch_leaf};
use crate::protocol::{checkpoint_from_fold, empty_fold, fold_peak};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PerfectAuditError {
    Failed, SizeOverflow, Allocation, Invariant, MissingSeed, ExtraSeed, CyclicSeed, CheckpointMismatch, WrongPhase, Incomplete, DisclosureMismatch,
    Group(GroupError), Slot(PerfectSlotError), Core(crate::ArchiveError),
}
impl From<GroupError> for PerfectAuditError { fn from(e: GroupError) -> Self { Self::Group(e) } }
impl From<PerfectSlotError> for PerfectAuditError { fn from(e: PerfectSlotError) -> Self { Self::Slot(e) } }
impl From<crate::ArchiveError> for PerfectAuditError { fn from(e: crate::ArchiveError) -> Self { Self::Core(e) } }

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct PerfectAuditWork {
    pub source_hashes: usize, pub merged_keys: usize, pub merge_comparisons: usize, pub group_joins: usize,
    pub single_nodes: usize, pub pair_nodes: usize, pub small_nodes: usize, pub large_nodes: usize,
    pub seed_reads: usize, pub graph_vertices: usize, pub graph_key_hashes: usize,
    pub queue_pops: usize, pub peeled_edges: usize, pub orientation_assignments: usize,
    pub slot_hashes: usize, pub slot_hashed_bytes: u128, pub slot_sha256_compressions: u128,
    pub slot_graph_steps: usize, pub slot_encoding_steps: usize, pub slot_allocations: usize,
    pub counter_steps: usize, pub counter_markers: usize, pub large_birth_entries: usize,
    pub birth_scan_entries: usize, pub batch_hashes: usize, pub peak_batch_depth: usize,
    pub header_hashes: usize, pub chronology_hashes: usize, pub publication_hashes: usize,
    pub source_run_allocations: usize, pub merge_allocations: usize, pub frontier_items_at_growth: usize,
    pub interval_prepare_steps: usize, pub interval_finalize_steps: usize, pub interval_allocations: usize,
    /// Peak heap of ONE interval build, including its child/result run buffers.
    /// Excludes other frontier runs, array/header, call stack, allocator and RSS.
    pub peak_interval_heap_bytes: usize,
}
impl PerfectAuditWork {
    pub fn index_hashes(self) -> usize {
        self.source_hashes + self.group_joins + self.slot_hashes + self.batch_hashes
            + self.header_hashes + self.chronology_hashes + self.publication_hashes
    }
    fn slot_progress(&mut self, before: PerfectSlotJobWork, after: PerfectSlotJobWork) {
        self.graph_vertices += after.build.graph_vertices - before.build.graph_vertices;
        self.graph_key_hashes += after.build.key_hashes - before.build.key_hashes;
        self.queue_pops += after.build.queue_pops - before.build.queue_pops;
        self.peeled_edges += after.build.peeled_edges - before.build.peeled_edges;
        self.orientation_assignments += after.build.orientation_assignments - before.build.orientation_assignments;
        self.slot_hashes += after.hashes() - before.hashes(); self.slot_hashed_bytes += after.hashed_bytes() - before.hashed_bytes();
        self.slot_sha256_compressions += after.sha256_compressions() - before.sha256_compressions();
        self.slot_graph_steps += after.graph_steps - before.graph_steps; self.slot_encoding_steps += after.encoding_steps - before.encoding_steps;
        self.slot_allocations += after.allocations - before.allocations; self.interval_allocations += after.allocations - before.allocations;
        self.counter_steps += after.counter_steps - before.counter_steps;
        self.counter_markers += after.build.orientation.marker_writes + after.build.counters.marker_writes
            - before.build.orientation.marker_writes - before.build.counters.marker_writes;
    }
}
impl std::ops::AddAssign for PerfectAuditWork {
    fn add_assign(&mut self, other: Self) {
        macro_rules! sum { ($($field:ident),*) => { $(self.$field += other.$field;)* }; }
        sum!(source_hashes, merged_keys, merge_comparisons, group_joins, single_nodes, pair_nodes, small_nodes, large_nodes,
            seed_reads, graph_vertices, graph_key_hashes, queue_pops, peeled_edges, orientation_assignments,
            slot_hashes, slot_hashed_bytes, slot_sha256_compressions, slot_graph_steps, slot_encoding_steps, slot_allocations,
            counter_steps, counter_markers, large_birth_entries, birth_scan_entries, batch_hashes,
            header_hashes, chronology_hashes, publication_hashes, source_run_allocations, merge_allocations, frontier_items_at_growth,
            interval_prepare_steps, interval_finalize_steps, interval_allocations);
        self.peak_batch_depth = self.peak_batch_depth.max(other.peak_batch_depth);
        self.peak_interval_heap_bytes = self.peak_interval_heap_bytes.max(other.peak_interval_heap_bytes);
    }
}
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct PerfectAuditMemory {
    pub frontier: usize, pub entries: usize, pub heights: usize,
    pub live_runs: usize, pub live_entries: usize, pub entry_capacity: usize,
}
impl PerfectAuditMemory { pub fn heap_bytes(self) -> usize { self.frontier + self.entries } }
#[derive(Debug)]
struct Run { interval: Interval, entries: Vec<SmallCatalogEntry>, root: Hash, before: Hash }

/// Only current source-derived runs and the last accepted checkpoint are kept.
/// No past-checkpoint lookup or query generation is offered. Failed mutation
/// disables checkpoint use and all future appends; there is no durable recovery.
#[derive(Debug)]
pub struct StreamingPerfectAudit {
    context: PerfectContext, count: usize, frontier: Vec<Option<Run>>,
    folded: Hash, checkpoint: Checkpoint, work: PerfectAuditWork, failed: bool,
}
fn reserved<T>(count: usize) -> Result<Vec<T>, PerfectAuditError> {
    count.checked_mul(size_of::<T>()).filter(|&n| n <= isize::MAX as usize).ok_or(PerfectAuditError::SizeOverflow)?;
    let mut value = Vec::new(); value.try_reserve_exact(count).map_err(|_| PerfectAuditError::Allocation)?; Ok(value)
}
impl StreamingPerfectAudit {
    pub fn new(context: PerfectContext) -> Self {
        let binding = context.chronology().binding(); let folded = empty_fold(&binding);
        Self { context, count: 0, frontier: Vec::new(), folded, checkpoint: checkpoint_from_fold(&binding, 0, folded),
            work: PerfectAuditWork { publication_hashes: 2, ..Default::default() }, failed: false }
    }
    pub fn context(&self) -> PerfectContext { self.context }
    pub fn len(&self) -> usize { self.count }
    pub fn is_empty(&self) -> bool { self.count == 0 }
    pub fn is_failed(&self) -> bool { self.failed }
    pub fn checkpoint(&self) -> Result<Checkpoint, PerfectAuditError> {
        if self.failed { Err(PerfectAuditError::Failed) } else { Ok(self.checkpoint) }
    }
    pub fn work(&self) -> PerfectAuditWork { self.work }
    pub fn memory(&self) -> PerfectAuditMemory {
        let mut memory = PerfectAuditMemory { frontier: self.frontier.capacity() * size_of::<Option<Run>>(),
            heights: self.frontier.len(), ..Default::default() };
        for run in self.frontier.iter().flatten() {
            memory.live_runs += 1; memory.live_entries += run.entries.len(); memory.entry_capacity += run.entries.capacity();
        }
        memory.entries = memory.entry_capacity * size_of::<SmallCatalogEntry>(); memory
    }
    /// Reconstruct the next endpoint from this Event and exactly one successful
    /// seed per newly closed Large interval, in increasing height. Failed search
    /// trials are neither input nor re-executed. No supplied root is trusted.
    pub fn append(&mut self, event: Event, accepted_seeds: &[Hash], expected: Checkpoint) -> Result<(), PerfectAuditError> {
        if self.failed { return Err(PerfectAuditError::Failed); } self.failed = true;
        let count = self.count.checked_add(1).ok_or(PerfectAuditError::SizeOverflow)?;
        if expected.count != count { return Err(PerfectAuditError::CheckpointMismatch); }
        if accepted_seeds.len() > count.trailing_zeros() as usize { return Err(PerfectAuditError::ExtraSeed); }
        let group = singleton_group(&self.context.chronology().binding(), &event.key,
            Occurrence { position: self.count, record: event.record })?; self.work.source_hashes += 1;
        let mut entries = reserved(1)?; entries.push(SmallCatalogEntry { key: event.key, group, last_record: event.record });
        self.work.source_run_allocations += 1;
        let mut run = Run { interval: Interval { start: self.count, height: 0 }, entries, root: group.hash, before: self.folded };
        let mut cursor = 0;
        loop {
            let height = run.interval.height as usize;
            if height == self.frontier.len() {
                if self.frontier.len() == self.frontier.capacity() { self.work.frontier_items_at_growth += self.frontier.len(); }
                self.frontier.push(None);
            }
            if let Some(left) = self.frontier[height].take() { run = self.combine(left, run, accepted_seeds, &mut cursor)?; }
            else {
                if cursor != accepted_seeds.len() { return Err(PerfectAuditError::ExtraSeed); }
                let binding = self.context.chronology().binding(); let folded = fold_peak(&binding, run.interval, run.before, run.root);
                let checkpoint = checkpoint_from_fold(&binding, count, folded); self.work.publication_hashes += 2;
                if checkpoint != expected { return Err(PerfectAuditError::CheckpointMismatch); }
                self.folded = folded; self.checkpoint = checkpoint; self.count = count;
                self.frontier[height] = Some(run); self.failed = false; return Ok(());
            }
        }
    }
    fn combine(&mut self, left: Run, right: Run, seeds: &[Hash], cursor: &mut usize) -> Result<Run, PerfectAuditError> {
        let interval = crate::chronology::parent(left.interval, right.interval).ok_or(PerfectAuditError::Invariant)?;
        let children = [left.root, right.root]; let before = left.before;
        let mut job = PerfectReplayJob::new(self.context, interval, left.entries, right.entries, children)?;
        {
            let guard = WorkGuard { job: &mut job, work: &mut self.work };
            guard.job.advance_prepare(usize::MAX)?;
            let seed = if guard.job.needs_seed()? {
                let seed = seeds.get(*cursor).copied(); *cursor += usize::from(seed.is_some()); seed
            } else { None };
            guard.job.bind_seed(seed)?; guard.job.advance_finalize(usize::MAX)?;
        }
        let product = job.finish()?;
        Ok(Run { interval, entries: product.entries, root: product.root, before })
    }
}

#[path = "perfect_interval_replay.rs"]
mod interval_job;
use interval_job::PerfectReplayJob;
// Preserve partial interval work on success, rejection and stack unwinding.
struct WorkGuard<'a> { job: &'a mut PerfectReplayJob, work: &'a mut PerfectAuditWork }
impl Drop for WorkGuard<'_> { fn drop(&mut self) { *self.work += self.job.work(); } }

#[path = "perfect_scheduled_replay.rs"]
mod scheduled;
pub use scheduled::{ScheduledPerfectAudit, ScheduledPerfectAuditMemory};

#[cfg(test)]
#[path = "perfect_replay_tests.rs"]
mod tests;
