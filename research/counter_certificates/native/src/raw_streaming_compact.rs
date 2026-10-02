//! Raw semantic replay with current-only Compact runs and source frontier.
use super::*;
use super::streaming_audit::SourceFrontier;
use crate::{ReplayError, ScheduledCompactContext, StreamingCompactArchive, StreamingCompactMemory};

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct RawStreamingCompactMemory { pub index: StreamingCompactMemory, pub source_frontier: usize,
    pub source_levels: usize, pub source_peaks: usize }
impl RawStreamingCompactMemory { pub fn heap_bytes(self) -> usize { self.index.heap_bytes() + self.source_frontier } }
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct RawStreamingCompactWork {
    /// Raw mapping and its first raw-byte hash pass; backend/storage fields zero.
    pub projection: RawAppendWork,
    pub index_hashes: usize, pub compact_service_steps: usize, pub compact_service_bound: u128,
    pub compact_height_visits: usize, pub level_items_at_growth: usize,
    pub source_run_allocations: usize, pub recent_root_reads: usize, pub recent_roots_written: usize,
    pub seed_reads: usize, pub source: SourceFrontierWork,
}

/// Checks every mapped event and original source boundary in its own state.
/// No old checkpoints, events, postings or query witnesses are retained.
/// Authentication requires the ordinary current-only replay signing policy.
pub struct RawStreamingCompactAudit<M> {
    context: RawLogContext, bound: Hash, marker: Hash, mapper: M, index: StreamingCompactArchive,
    source: SourceFrontier, current: RawLogCheckpoint, setup: RawSetupWork, failed: bool,
}
impl<M: ProjectionMapper> RawStreamingCompactAudit<M> {
    pub fn new(context: RawLogContext, mapper: M) -> Result<Self, ProjectionError> {
        let RawIndexProfile::Compact { density, max_keys, base_height } = context.profile else { return Err(ArchiveError::InvalidInterval.into()); };
        if context.mapper_id != mapper.id() { return Err(ProjectionError::MapperMismatch); }
        let bound = context.projection_binding(); let marker = marker_key();
        let index = StreamingCompactArchive::new(ScheduledCompactContext::new(bound, density, max_keys, base_height)?);
        let source = SourceFrontier::new();
        let current = RawLogCheckpoint { context, source_count: 0, source_root: source.checkpoint().root, index: index.checkpoint()? };
        let setup = RawSetupWork { projection_and_marker_hashes: 2, index_profile_hashes: 4,
            index_initial_hashes: index.index_hashes(), source_empty_hashes: 1 };
        Ok(Self { context, bound, marker, mapper, index, source, current, setup, failed: false })
    }
    pub fn setup_work(&self) -> RawSetupWork { self.setup }
    pub fn index_construction_hashes(&self) -> usize { self.index.index_hashes() }
    pub fn memory(&self) -> RawStreamingCompactMemory {
        let (source_frontier, source_levels, source_peaks) = self.source.memory();
        RawStreamingCompactMemory { index: self.index.memory(), source_frontier, source_levels, source_peaks }
    }
    pub fn checkpoint(&self) -> Result<RawLogCheckpoint, ProjectionError> {
        if self.failed { Err(ProjectionError::Failed) } else { Ok(self.current) }
    }
    pub fn advance(&mut self, input: &[u8], transcript: &[RawEventTranscript], claimed: RawLogCheckpoint) -> Result<(RawLogCheckpoint, RawStreamingCompactWork), ProjectionError> {
        if self.failed { return Err(ProjectionError::Failed); } self.failed = true;
        let count = self.current.source_count.checked_add(1).ok_or(ProjectionError::SizeOverflow)?;
        if !valid_shape(self.context, claimed) || claimed.source_count != count { return Err(ProjectionError::CheckpointMismatch); }
        let prepared = Prepared::new(self.context, &self.mapper, self.marker, input)?;
        let target = self.current.index.count.checked_add(prepared.work.events).ok_or(ProjectionError::SizeOverflow)?;
        if claimed.index.count != target || transcript.len() != prepared.work.events { return Err(ProjectionError::TranscriptMismatch); }
        let mut work = RawStreamingCompactWork { projection: prepared.work, ..Default::default() };
        for ((event, _), entry) in prepared.events(&self.bound, count - 1).zip(transcript) {
            let tick = self.index.checkpoint()?.count.checked_add(1).ok_or(ProjectionError::SizeOverflow)?;
            if entry.checkpoint.count != tick { return Err(ReplayError::CountMismatch.into()); }
            let mut seeds = entry.seeds.iter(); let mut exact = true;
            let index = self.index.append(event, |_| match seeds.next() {
                Some(&value) => { work.seed_reads += 1; value },
                None => { exact = false; BucketSeed::decode([0; 80]) },
            })?;
            if !exact || seeds.next().is_some() { return Err(ReplayError::SeedTranscriptMismatch.into()); }
            if self.index.checkpoint()? != entry.checkpoint { return Err(ReplayError::IndexRootMismatch.into()); }
            work.index_hashes += index.hashes(); work.compact_service_steps += index.scheduler.job_steps;
            work.compact_service_bound = work.compact_service_bound.checked_add(index.scheduler.job_step_limit).ok_or(ProjectionError::SizeOverflow)?;
            work.compact_height_visits += index.scheduler.height_visits; work.level_items_at_growth += index.scheduler.level_items_at_growth;
            work.source_run_allocations += index.source_run_allocations; work.recent_root_reads += index.recent_root_reads;
            work.recent_roots_written += index.recent_roots_written;
        }
        work.source = self.source.append(input)?; let source = self.source.checkpoint();
        let computed = RawLogCheckpoint { context: self.context, source_count: source.count,
            source_root: source.root, index: self.index.checkpoint()? };
        if computed != claimed { return Err(ProjectionError::CheckpointMismatch); }
        self.current = computed; self.failed = false; Ok((computed, work))
    }
}

#[cfg(test)]
#[path = "raw_streaming_compact_tests.rs"]
mod tests;
