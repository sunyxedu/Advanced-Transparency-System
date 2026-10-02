//! Explicit current-only replay alternative for the Persistent raw backend.
use super::*;
use crate::{ReplayError, StreamingPersistentArchive, StreamingBaselineAppendWork, StreamingBaselineMemory};

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct SourceFrontierWork { pub leaf_hash_bytes: usize, pub parent_hashes: usize,
    pub root_fold_hashes: usize, pub levels_visited: usize, pub items_at_growth: usize }
pub(super) struct SourceFrontier { current: SourceCheckpoint, peaks: Vec<Option<Hash>> }
impl SourceFrontier {
    pub(super) fn new() -> Self { Self { current: SourceCheckpoint { count: 0, root: Sha256::digest([]).into() }, peaks: Vec::new() } }
    pub(super) fn checkpoint(&self) -> SourceCheckpoint { self.current }
    pub(super) fn memory(&self) -> (usize, usize, usize) {
        (self.peaks.capacity() * std::mem::size_of::<Option<Hash>>(), self.peaks.len(), self.peaks.iter().flatten().count())
    }
    fn branch(left: Hash, right: Hash) -> Hash {
        let mut h = Sha256::new(); h.update([1]); h.update(left); h.update(right); h.finalize().into()
    }
    pub(super) fn append(&mut self, input: &[u8]) -> Result<SourceFrontierWork, ProjectionError> {
        let count = self.current.count.checked_add(1).ok_or(ProjectionError::SizeOverflow)?;
        let mut work = SourceFrontierWork { leaf_hash_bytes: input.len().checked_add(1).ok_or(ProjectionError::SizeOverflow)?, ..Default::default() };
        let mut root = source_leaf_digest(input); let mut height = 0usize;
        while let Some(left) = self.peaks.get_mut(height).and_then(Option::take) {
            root = Self::branch(left, root); height += 1; work.parent_hashes += 1;
        }
        if self.peaks.len() == height {
            if self.peaks.len() == self.peaks.capacity() { work.items_at_growth = self.peaks.len(); }
            self.peaks.push(None);
        }
        if self.peaks.get(height).is_none_or(Option::is_some) { return Err(ArchiveError::Invariant.into()); }
        self.peaks[height] = Some(root);
        let mut folded = None;
        for peak in &self.peaks {
            work.levels_visited += 1;
            if let Some(left) = peak {
                folded = Some(match folded { None => *left, Some(right) => {
                    work.root_fold_hashes += 1; Self::branch(*left, right)
                } });
            }
        }
        self.current = SourceCheckpoint { count, root: folded.ok_or(ArchiveError::Invariant)? }; Ok(work)
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct RawStreamingAuditMemory { pub index: StreamingBaselineMemory, pub source_frontier: usize,
    pub source_levels: usize, pub source_peaks: usize }
impl RawStreamingAuditMemory { pub fn heap_bytes(self) -> usize { self.index.heap_bytes() + self.source_frontier } }
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct RawStreamingAuditWork {
    /// Prepared raw mapping and its first raw-byte hash pass only. Storage and
    /// backend-specific fields remain zero; index and second pass follow below.
    pub projection: RawAppendWork,
    pub index: StreamingBaselineAppendWork, pub source: SourceFrontierWork,
}

/// Requires every raw record and every event transition, but keeps no history.
/// Its checkpoint bytes are identical to the complete Persistent producer.
/// Construction code is shared; independent source oracles are still necessary.
pub struct RawStreamingPersistentAudit<M> {
    context: RawLogContext, bound: Hash, marker: Hash, mapper: M,
    index: StreamingPersistentArchive, source: SourceFrontier, current: RawLogCheckpoint,
    setup: RawSetupWork, failed: bool,
}
impl<M: ProjectionMapper> RawStreamingPersistentAudit<M> {
    pub fn new(context: RawLogContext, mapper: M) -> Result<Self, ProjectionError> {
        if context.profile != RawIndexProfile::Persistent { return Err(ArchiveError::InvalidInterval.into()); }
        if context.mapper_id != mapper.id() { return Err(ProjectionError::MapperMismatch); }
        let bound = context.projection_binding(); let marker = marker_key();
        let index = StreamingPersistentArchive::new(bound); let source = SourceFrontier::new();
        let current = RawLogCheckpoint { context, source_count: 0, source_root: source.current.root, index: index.checkpoint()? };
        let setup = RawSetupWork { projection_and_marker_hashes: 2, index_profile_hashes: 0,
            index_initial_hashes: index.index_hashes(), source_empty_hashes: 1 };
        Ok(Self { context, bound, marker, mapper, index, source, current, setup, failed: false })
    }
    pub fn setup_work(&self) -> RawSetupWork { self.setup }
    pub fn index_construction_hashes(&self) -> usize { self.index.index_hashes() }
    pub fn memory(&self) -> RawStreamingAuditMemory {
        RawStreamingAuditMemory { index: self.index.memory(), source_frontier: self.source.peaks.capacity() * std::mem::size_of::<Option<Hash>>(),
            source_levels: self.source.peaks.len(), source_peaks: self.source.peaks.iter().flatten().count() }
    }
    pub fn checkpoint(&self) -> Result<RawLogCheckpoint, ProjectionError> {
        if self.failed { Err(ProjectionError::Failed) } else { Ok(self.current) }
    }
    pub fn advance(&mut self, input: &[u8], transcript: &[RawEventTranscript], claimed: RawLogCheckpoint) -> Result<(RawLogCheckpoint, RawStreamingAuditWork), ProjectionError> {
        if self.failed { return Err(ProjectionError::Failed); } self.failed = true;
        let count = self.current.source_count.checked_add(1).ok_or(ProjectionError::SizeOverflow)?;
        if !valid_shape(self.context, claimed) || claimed.source_count != count { return Err(ProjectionError::CheckpointMismatch); }
        let prepared = Prepared::new(self.context, &self.mapper, self.marker, input)?;
        let target = self.current.index.count.checked_add(prepared.work.events).ok_or(ProjectionError::SizeOverflow)?;
        if claimed.index.count != target || transcript.len() != prepared.work.events { return Err(ProjectionError::TranscriptMismatch); }
        let mut work = RawStreamingAuditWork { projection: prepared.work, ..Default::default() };
        for ((event, _), entry) in prepared.events(&self.bound, count - 1).zip(transcript) {
            let tick = self.index.checkpoint()?.count.checked_add(1).ok_or(ProjectionError::SizeOverflow)?;
            if entry.checkpoint.count != tick { return Err(ReplayError::CountMismatch.into()); }
            if !entry.seeds.is_empty() { return Err(ReplayError::SeedTranscriptMismatch.into()); }
            work.index.include(self.index.append(event)?);
            if self.index.checkpoint()? != entry.checkpoint { return Err(ReplayError::IndexRootMismatch.into()); }
        }
        work.source = self.source.append(input)?;
        let computed = RawLogCheckpoint { context: self.context, source_count: self.source.current.count,
            source_root: self.source.current.root, index: self.index.checkpoint()? };
        if computed != claimed { return Err(ProjectionError::CheckpointMismatch); }
        self.current = computed; self.failed = false; Ok((computed, work))
    }
}

#[cfg(test)]
#[path = "raw_streaming_audit_tests.rs"]
mod tests;
