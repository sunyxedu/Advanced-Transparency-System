//! Forward-only own-state semantic reconstruction for the eager Perfect profile.
//! Source authentication, raw projection, signatures and bounded publication
//! are not supplied here. No producer slot/count array or query helper is trusted.
use std::mem::size_of;
use crate::{Checkpoint, Event, GroupError, Hash, Interval, Occurrence, PerfectContext, PerfectHeader,
    PerfectSlotError, PerfectSlotJob, PerfectSlotJobWork, PerfectSlotMode, PerfectSlotProduct, SharedLabel, SmallCatalogEntry,
    join_groups, shared_branch, singleton_group, small_catalog_digest};
use crate::perfect_protocol::{perfect_batch_branch, perfect_batch_leaf};
use crate::protocol::{checkpoint_from_fold, empty_fold, fold_peak};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PerfectAuditError {
    Failed, SizeOverflow, Allocation, Invariant, MissingSeed, ExtraSeed, CyclicSeed, CheckpointMismatch,
    Group(GroupError), Slot(PerfectSlotError),
}
impl From<GroupError> for PerfectAuditError { fn from(e: GroupError) -> Self { Self::Group(e) } }
impl From<PerfectSlotError> for PerfectAuditError { fn from(e: PerfectSlotError) -> Self { Self::Slot(e) } }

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
    /// Peak heap of ONE interval build, including its child/result run buffers.
    /// Excludes other frontier runs, array/header, call stack, allocator and RSS.
    pub peak_interval_heap_bytes: usize,
}
impl PerfectAuditWork {
    pub fn index_hashes(self) -> usize {
        self.source_hashes + self.group_joins + self.slot_hashes + self.batch_hashes
            + self.header_hashes + self.chronology_hashes + self.publication_hashes
    }
    fn slots(&mut self, w: PerfectSlotJobWork) {
        self.graph_vertices += w.build.graph_vertices; self.graph_key_hashes += w.build.key_hashes;
        self.queue_pops += w.build.queue_pops; self.peeled_edges += w.build.peeled_edges;
        self.orientation_assignments += w.build.orientation_assignments;
        self.slot_hashes += w.hashes(); self.slot_hashed_bytes += w.hashed_bytes(); self.slot_sha256_compressions += w.sha256_compressions();
        self.slot_graph_steps += w.graph_steps; self.slot_encoding_steps += w.encoding_steps; self.slot_allocations += w.allocations;
        self.counter_steps += w.counter_steps;
        self.counter_markers += w.build.orientation.marker_writes + w.build.counters.marker_writes;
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
    fn merge(&mut self, interval: Interval, left: Vec<SmallCatalogEntry>, right: Vec<SmallCatalogEntry>)
        -> Result<Vec<SmallCatalogEntry>, PerfectAuditError>
    {
        let mut entries = reserved(left.len().checked_add(right.len()).ok_or(PerfectAuditError::SizeOverflow)?)?;
        self.work.merge_allocations += 1;
        self.work.peak_interval_heap_bytes = self.work.peak_interval_heap_bytes.max(
            (left.capacity() + right.capacity() + entries.capacity()) * size_of::<SmallCatalogEntry>());
        let (mut a, mut b) = (0, 0);
        while a < left.len() || b < right.len() {
            let entry = if a == left.len() { let entry = right[b]; b += 1; entry }
            else if b == right.len() { let entry = left[a]; a += 1; entry }
            else {
                self.work.merge_comparisons += 1;
                match left[a].key.cmp(&right[b].key) {
                    std::cmp::Ordering::Less => { let entry = left[a]; a += 1; entry }
                    std::cmp::Ordering::Greater => { let entry = right[b]; b += 1; entry }
                    std::cmp::Ordering::Equal => {
                        let key = left[a].key;
                        let group = join_groups(&self.context.chronology().binding(), &key, left[a].group, right[b].group)?;
                        if group.birth() != Some(interval) { return Err(PerfectAuditError::Invariant); }
                        self.work.group_joins += 1;
                        let entry = SmallCatalogEntry { key, group, last_record: right[b].last_record }; a += 1; b += 1; entry
                    }
                }
            };
            entries.push(entry); self.work.merged_keys += 1;
        }
        Ok(entries)
    }
    fn combine(&mut self, left: Run, right: Run, seeds: &[Hash], cursor: &mut usize) -> Result<Run, PerfectAuditError> {
        let interval = crate::chronology::parent(left.interval, right.interval).ok_or(PerfectAuditError::Invariant)?;
        let children = [left.root, right.root]; let before = left.before;
        let entries = self.merge(interval, left.entries, right.entries)?;
        let d = entries.len(); if d == 0 { return Err(PerfectAuditError::Invariant); }
        let root = if d == 1 { self.work.single_nodes += 1; entries[0].group.hash }
        else {
            let header = if interval.height == 1 { self.work.pair_nodes += 1; [0; 32] }
            else if d <= usize::from(self.context.small().max_keys()) {
                let header = small_catalog_digest(self.context.small(), interval, &entries).ok_or(PerfectAuditError::Invariant)?;
                self.work.small_nodes += 1; self.work.header_hashes += 1; header
            } else {
                let seed = *seeds.get(*cursor).ok_or(PerfectAuditError::MissingSeed)?; *cursor += 1; self.work.seed_reads += 1;
                let mut counts = reserved(d)?;
                for entry in &entries { counts.push((entry.key, entry.group.count)); }
                let mut job = PerfectSlotJob::new(counts, seed, PerfectSlotMode::Root)?;
                job.advance_graph(usize::MAX)?;
                if !job.is_cyclic() { job.advance_encoding(usize::MAX)?; }
                let work = job.work();
                self.work.slots(work);
                self.work.peak_interval_heap_bytes = self.work.peak_interval_heap_bytes.max(
                    entries.capacity() * size_of::<SmallCatalogEntry>() + work.peak_heap_bytes);
                if job.is_cyclic() { return Err(PerfectAuditError::CyclicSeed); }
                let PerfectSlotProduct::Root(slots) = job.finish()? else { return Err(PerfectAuditError::Invariant); };
                let born = entries.iter().filter(|entry| entry.group.birth() == Some(interval)).count();
                let mut indices = reserved(born)?;
                for (i, entry) in entries.iter().enumerate() { if entry.group.birth() == Some(interval) { indices.push(i); } }
                self.work.birth_scan_entries += 2 * d; self.work.large_birth_entries += born;
                self.work.peak_interval_heap_bytes = self.work.peak_interval_heap_bytes.max(
                    entries.capacity() * size_of::<SmallCatalogEntry>() + indices.capacity() * size_of::<usize>());
                let batch = if born == 0 { [0; 32] } else { self.batch(interval, &entries, &indices, 1) };
                let header = PerfectHeader { slots, births: born, batch }.hash(self.context, interval).ok_or(PerfectAuditError::Invariant)?;
                self.work.header_hashes += 2; self.work.large_nodes += 1; header
            };
            let root = shared_branch(self.context.chronology(), interval, SharedLabel::Indexed(header), children)
                .ok_or(PerfectAuditError::Invariant)?; self.work.chronology_hashes += 1; root
        };
        Ok(Run { interval, entries, root, before })
    }
    fn batch(&mut self, interval: Interval, entries: &[SmallCatalogEntry], indices: &[usize], depth: usize) -> Hash {
        self.work.peak_batch_depth = self.work.peak_batch_depth.max(depth); self.work.batch_hashes += 1;
        if indices.len() == 1 { return perfect_batch_leaf(self.context, interval, entries[indices[0]]); }
        let mid = indices.len() / 2;
        let a = self.batch(interval, entries, &indices[..mid], depth + 1);
        let b = self.batch(interval, entries, &indices[mid..], depth + 1);
        perfect_batch_branch(self.context, interval, [a, b])
    }
}

#[cfg(test)]
#[path = "perfect_replay_tests.rs"]
mod tests;
