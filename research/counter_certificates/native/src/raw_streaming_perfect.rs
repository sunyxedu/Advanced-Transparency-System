//! Own-state raw Perfect replay, using accepted disclosures after search.
use super::*;
use super::streaming_audit::SourceFrontier;
use crate::{ScheduledPerfectAudit, ScheduledPerfectAuditMemory};

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct RawStreamingPerfectMemory { pub index: ScheduledPerfectAuditMemory, pub source_frontier: usize,
    pub source_levels: usize, pub source_peaks: usize }
impl RawStreamingPerfectMemory { pub fn heap_bytes(self) -> usize { self.index.heap_bytes() + self.source_frontier } }
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct RawStreamingPerfectWork {
    /// Mapping and its first raw-byte hash pass; backend/storage fields zero.
    pub projection: RawAppendWork,
    pub index_hashes: usize, pub perfect_service_steps: usize, pub perfect_service_bound: u128,
    pub perfect_height_visits: usize, pub level_items_at_growth: usize,
    pub source_run_allocations: usize, pub recent_root_reads: usize, pub recent_roots_written: usize,
    pub disclosures: usize, pub seed_reads: usize, pub source: SourceFrontierWork,
}

/// Independently maps exact raw records and reconstructs every Event checkpoint.
/// Keeps current inline source summaries and a source frontier, never producer
/// tables, inverse helpers, old Events/checkpoints, raw payloads or failed trials.
pub struct RawStreamingPerfectAudit<M> {
    context: RawLogContext, bound: Hash, marker: Hash, mapper: M, index: ScheduledPerfectAudit,
    source: SourceFrontier, current: RawLogCheckpoint, setup: RawSetupWork, failed: bool,
}
impl<M: ProjectionMapper> RawStreamingPerfectAudit<M> {
    pub fn new(context: RawLogContext, mapper: M) -> Result<Self, ProjectionError> {
        if context.mapper_id != mapper.id() { return Err(ProjectionError::MapperMismatch); }
        let bound = context.projection_binding();
        let profile = index::perfect_context(context, bound).ok_or(ProjectionError::IndexProfileMismatch)?;
        let marker = marker_key(); let index = ScheduledPerfectAudit::new(profile); let source = SourceFrontier::new();
        let current = RawLogCheckpoint { context, source_count: 0, source_root: source.checkpoint().root, index: index.checkpoint()? };
        let setup = RawSetupWork { projection_and_marker_hashes: 2, index_profile_hashes: 4,
            index_initial_hashes: index.index_hashes(), source_empty_hashes: 1 };
        Ok(Self { context, bound, marker, mapper, index, source, current, setup, failed: false })
    }
    pub fn setup_work(&self) -> RawSetupWork { self.setup }
    pub fn index_construction_hashes(&self) -> usize { self.index.index_hashes() }
    /// Includes partial current jobs; source/projection work remains separate.
    pub fn perfect_construction_work(&self) -> crate::PerfectAuditWork { self.index.audit_work() }
    pub fn memory(&self) -> RawStreamingPerfectMemory {
        let (source_frontier, source_levels, source_peaks) = self.source.memory();
        RawStreamingPerfectMemory { index: self.index.memory(), source_frontier, source_levels, source_peaks }
    }
    pub fn checkpoint(&self) -> Result<RawLogCheckpoint, ProjectionError> {
        if self.failed { Err(ProjectionError::Failed) } else { Ok(self.current) }
    }
    pub fn advance(&mut self, input: &[u8], transcript: &[RawPerfectEventTranscript], claimed: RawLogCheckpoint)
        -> Result<(RawLogCheckpoint, RawStreamingPerfectWork), ProjectionError>
    {
        if self.failed { return Err(ProjectionError::Failed); } self.failed = true;
        let count = self.current.source_count.checked_add(1).ok_or(ProjectionError::SizeOverflow)?;
        if !valid_shape(self.context, claimed) || claimed.source_count != count { return Err(ProjectionError::CheckpointMismatch); }
        let prepared = Prepared::new(self.context, &self.mapper, self.marker, input)?;
        let target = self.current.index.count.checked_add(prepared.work.events).ok_or(ProjectionError::SizeOverflow)?;
        if claimed.index.count != target || transcript.len() != prepared.work.events { return Err(ProjectionError::TranscriptMismatch); }
        let mut work = RawStreamingPerfectWork { projection: prepared.work, ..Default::default() };
        for ((event, _), entry) in prepared.events(&self.bound, count - 1).zip(transcript) {
            let step = self.index.append(event, entry.disclosure, entry.checkpoint)?; let service = step.scheduler;
            work.index_hashes += 1 + service.job_hashes + service.publication_hashes;
            work.perfect_service_steps += service.job_steps;
            work.perfect_service_bound = work.perfect_service_bound.checked_add(service.job_step_limit).ok_or(ProjectionError::SizeOverflow)?;
            work.perfect_height_visits += service.height_visits; work.level_items_at_growth += service.level_items_at_growth;
            work.source_run_allocations += step.source_run_allocations; work.recent_root_reads += step.publication_root_reads;
            work.recent_roots_written += step.recent_roots_written;
            work.disclosures += usize::from(entry.disclosure.is_some());
            work.seed_reads += usize::from(entry.disclosure.is_some_and(|r| r.seed.is_some()));
        }
        work.source = self.source.append(input)?; let source = self.source.checkpoint();
        let computed = RawLogCheckpoint { context: self.context, source_count: source.count, source_root: source.root, index: self.index.checkpoint()? };
        if computed != claimed { return Err(ProjectionError::CheckpointMismatch); }
        self.current = computed; self.failed = false; Ok((computed, work))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::raw_test_oracle::{context, Mapper, fixture};
    #[test]
    fn raw_perfect_current_audit_count_overflow_and_mapper_unwind_poison_use() {
        let ctx = context(RawIndexProfile::Perfect { max_keys: 4, failure_bits: 1 });
        let mut audit = RawStreamingPerfectAudit::new(ctx, Mapper).unwrap(); audit.current.source_count = usize::MAX;
        let cp = audit.current;
        assert_eq!(audit.advance(&fixture(0).raw, &[], cp), Err(ProjectionError::SizeOverflow));
        assert_eq!(audit.checkpoint(), Err(ProjectionError::Failed)); assert_eq!(audit.index_construction_hashes(), 2);
        struct PanicMapper;
        impl ProjectionMapper for PanicMapper {
            fn id(&self) -> Hash { Mapper.id() }
            fn labels(&self, _: &[u8]) -> Result<Vec<Vec<u8>>, crate::MappingError> { panic!("raw Perfect mapper interruption") }
        }
        let mut producer = RawLogArchive::new(ctx, Mapper).unwrap(); producer.append_perfect(&fixture(0).raw, |_, _| None).unwrap();
        let mut audit = RawStreamingPerfectAudit::new(ctx, PanicMapper).unwrap();
        assert!(std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| audit.advance(&fixture(0).raw,
            &producer.perfect_transcript(1).unwrap().0, producer.checkpoint(1).unwrap()))).is_err());
        assert_eq!(audit.checkpoint(), Err(ProjectionError::Failed)); assert_eq!(audit.index_construction_hashes(), 2);
    }
}
