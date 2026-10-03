//! Own-byte replay: current heads, incremental snapshots, and capped set jobs.
//! No producer directory, stored snapshots, postings or raw history is imported.
use super::*;
use super::streaming_audit::SourceFrontier;
use crate::{ScheduledCappedChainAudit, ScheduledCappedAuditMemory, CappedAuditWork};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RawStreamingCappedMemory { pub index: ScheduledCappedAuditMemory, pub source_frontier: usize,
    pub source_levels: usize, pub source_peaks: usize }
impl RawStreamingCappedMemory { pub fn heap_bytes(self) -> usize { self.index.heap_bytes() + self.source_frontier } }
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct RawStreamingCappedWork {
    /// Mapping and first raw-byte hash pass only; backend fields are zero.
    pub projection: RawAppendWork,
    /// Backend work only, including capture, snapshots, control and publication.
    pub index: RawAppendWork,
    pub recent_roots_written: usize, pub disclosures: usize, pub source: SourceFrontierWork,
}
pub struct RawStreamingCappedAudit<M> {
    context: RawLogContext, bound: Hash, marker: Hash, mapper: M, index: ScheduledCappedChainAudit,
    source: SourceFrontier, current: RawLogCheckpoint, setup: RawSetupWork, failed: bool,
}
impl<M: ProjectionMapper> RawStreamingCappedAudit<M> {
    pub fn new(context: RawLogContext, mapper: M) -> Result<Self, ProjectionError> {
        if context.mapper_id != mapper.id() { return Err(ProjectionError::MapperMismatch); }
        let bound = context.projection_binding();
        let (profile, s) = index::capped_context(context, bound).ok_or(ProjectionError::IndexProfileMismatch)?;
        let marker = marker_key(); let index = ScheduledCappedChainAudit::new(profile, s)?; let source = SourceFrontier::new();
        let current = RawLogCheckpoint { context, source_count: 0, source_root: source.checkpoint().root, index: index.current()? };
        let setup = RawSetupWork { projection_and_marker_hashes: 2, index_profile_hashes: 2,
            index_initial_hashes: index.work().hashes(), source_empty_hashes: 1 };
        Ok(Self { context, bound, marker, mapper, index, source, current, setup, failed: false })
    }
    pub fn setup_work(&self) -> RawSetupWork { self.setup }
    pub fn index_construction_hashes(&self) -> usize { self.index.work().hashes() }
    pub fn capped_construction_work(&self) -> (CappedAuditWork, CappedControlWork) { (self.index.work(), self.index.control_work()) }
    pub fn memory(&self) -> RawStreamingCappedMemory {
        let (source_frontier, source_levels, source_peaks) = self.source.memory();
        RawStreamingCappedMemory { index: self.index.memory(), source_frontier, source_levels, source_peaks }
    }
    pub fn checkpoint(&self) -> Result<RawLogCheckpoint, ProjectionError> {
        if self.failed { Err(ProjectionError::Failed) } else { Ok(self.current) }
    }
    pub fn advance(&mut self, input: &[u8], transcript: &[CappedScheduledAppend], claimed: RawLogCheckpoint)
        -> Result<(RawLogCheckpoint, RawStreamingCappedWork), ProjectionError>
    {
        if self.failed { return Err(ProjectionError::Failed); } self.failed = true;
        let count = self.current.source_count.checked_add(1).ok_or(ProjectionError::SizeOverflow)?;
        if !valid_shape(self.context, claimed) || claimed.source_count != count { return Err(ProjectionError::CheckpointMismatch); }
        let prepared = Prepared::new(self.context, &self.mapper, self.marker, input)?;
        let target = self.current.index.count.checked_add(prepared.work.events).ok_or(ProjectionError::SizeOverflow)?;
        if claimed.index.count != target || transcript.len() != prepared.work.events { return Err(ProjectionError::TranscriptMismatch); }
        let mut work = RawStreamingCappedWork { projection: prepared.work, ..Default::default() };
        for ((event, _), entry) in prepared.events(&self.bound, count - 1).zip(transcript) {
            let before = self.index.work(); let cb = self.index.control_work();
            self.index.append(event, entry)?;
            let after = self.index.work(); let ca = self.index.control_work();
            capped_work::include(capped_work::audit(before, cb), capped_work::audit(after, ca), &mut work.index);
            let limit = 196 * u128::from(after.heads.capture.inserts.ilog2());
            work.index.capped.service_bound = work.index.capped.service_bound.checked_add(limit).ok_or(ProjectionError::SizeOverflow)?;
            work.recent_roots_written += after.root_writes - before.root_writes;
            work.disclosures += entry.disclosures.len();
        }
        // The source frontier hashes the bytes again, independently of mapping.
        work.source = self.source.append(input)?; let source = self.source.checkpoint();
        let computed = RawLogCheckpoint { context: self.context, source_count: source.count, source_root: source.root, index: self.index.current()? };
        if computed != claimed { return Err(ProjectionError::CheckpointMismatch); }
        self.current = computed; self.failed = false; Ok((computed, work))
    }
}
