//! Independent current-only raw replay for the set-chain profile.
use super::*;
use super::streaming_audit::SourceFrontier;
use crate::{ScheduledSetChainAudit, ScheduledSetChainAuditMemory, SetChainAuditWork};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RawStreamingSetChainMemory { pub index: ScheduledSetChainAuditMemory, pub source_frontier: usize,
    pub source_levels: usize, pub source_peaks: usize }
impl RawStreamingSetChainMemory { pub fn heap_bytes(self) -> usize { self.index.heap_bytes() + self.source_frontier } }
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct RawStreamingSetChainWork {
    /// Mapping and first raw-byte hash pass only; backend fields are zero.
    pub projection: RawAppendWork,
    /// Index/control/directory fields only; mapping/raw-storage fields are zero.
    pub index: RawAppendWork,
    pub head_reads: usize, pub head_updates: usize, pub source_run_allocations: usize,
    pub recent_root_reads: usize, pub recent_roots_written: usize, pub disclosures: usize,
    pub source: SourceFrontierWork,
}
pub struct RawStreamingSetChainAudit<M> {
    context: RawLogContext, bound: Hash, marker: Hash, mapper: M, index: ScheduledSetChainAudit,
    source: SourceFrontier, current: RawLogCheckpoint, setup: RawSetupWork, failed: bool,
}
impl<M: ProjectionMapper> RawStreamingSetChainAudit<M> {
    pub fn new(context: RawLogContext, mapper: M) -> Result<Self, ProjectionError> {
        if context.mapper_id != mapper.id() { return Err(ProjectionError::MapperMismatch); }
        let bound = context.projection_binding(); let schedule = index::set_chain_context(context, bound).ok_or(ProjectionError::IndexProfileMismatch)?;
        let marker = marker_key(); let index = ScheduledSetChainAudit::new(schedule); let source = SourceFrontier::new();
        let current = RawLogCheckpoint { context, source_count: 0, source_root: source.checkpoint().root, index: index.current()? };
        let setup = RawSetupWork { projection_and_marker_hashes: 2, index_profile_hashes: 1,
            index_initial_hashes: index.work().build.hashes(), source_empty_hashes: 1 };
        Ok(Self { context, bound, marker, mapper, index, source, current, setup, failed: false })
    }
    pub fn setup_work(&self) -> RawSetupWork { self.setup }
    pub fn index_construction_hashes(&self) -> usize { self.index.work().build.hashes() }
    pub fn set_chain_construction_work(&self) -> (SetChainAuditWork, SetChainControlWork) { (self.index.work(), self.index.control_work()) }
    pub fn memory(&self) -> RawStreamingSetChainMemory {
        let (source_frontier, source_levels, source_peaks) = self.source.memory();
        RawStreamingSetChainMemory { index: self.index.memory(), source_frontier, source_levels, source_peaks }
    }
    pub fn checkpoint(&self) -> Result<RawLogCheckpoint, ProjectionError> {
        if self.failed { Err(ProjectionError::Failed) } else { Ok(self.current) }
    }
    pub fn advance(&mut self, input: &[u8], transcript: &[SetChainScheduledAppend], claimed: RawLogCheckpoint)
        -> Result<(RawLogCheckpoint, RawStreamingSetChainWork), ProjectionError>
    {
        if self.failed { return Err(ProjectionError::Failed); } self.failed = true;
        let count = self.current.source_count.checked_add(1).ok_or(ProjectionError::SizeOverflow)?;
        if !valid_shape(self.context, claimed) || claimed.source_count != count { return Err(ProjectionError::CheckpointMismatch); }
        let prepared = Prepared::new(self.context, &self.mapper, self.marker, input)?;
        let target = self.current.index.count.checked_add(prepared.work.events).ok_or(ProjectionError::SizeOverflow)?;
        if claimed.index.count != target || transcript.len() != prepared.work.events { return Err(ProjectionError::TranscriptMismatch); }
        let mut work = RawStreamingSetChainWork { projection: prepared.work, ..Default::default() };
        for ((event, _), entry) in prepared.events(&self.bound, count - 1).zip(transcript) {
            let before = self.index.work(); let cb = self.index.control_work();
            self.index.append(event, entry)?;
            let after = self.index.work(); let ca = self.index.control_work();
            index::set_chain_delta(before.build, after.build, cb, ca, &mut work.index);
            work.index.set_chain_service_bound = work.index.set_chain_service_bound.checked_add(self.index.schedule().audit_step_limit(entry.checkpoint.count))
                .ok_or(ProjectionError::SizeOverflow)?;
            work.index.index_descriptors_at_growth += after.head_storage.descriptor_items_at_growth - before.head_storage.descriptor_items_at_growth
                + after.root_items_at_growth - before.root_items_at_growth;
            work.head_reads += after.head_reads - before.head_reads; work.head_updates += after.head_updates - before.head_updates;
            work.source_run_allocations += after.build.leaf_run_allocations - before.build.leaf_run_allocations;
            work.recent_root_reads += after.build.publication_root_reads - before.build.publication_root_reads;
            work.recent_roots_written += after.root_writes - before.root_writes;
            work.disclosures += entry.disclosures.len();
        }
        work.source = self.source.append(input)?; let source = self.source.checkpoint();
        let computed = RawLogCheckpoint { context: self.context, source_count: source.count, source_root: source.root, index: self.index.current()? };
        if computed != claimed { return Err(ProjectionError::CheckpointMismatch); }
        self.current = computed; self.failed = false; Ok((computed, work))
    }
}
