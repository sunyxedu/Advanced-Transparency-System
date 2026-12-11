//! Raw-byte integration for the synchronous temporal archive. Replay retains
//! its own key history, not producer tables or historical proof state.
use super::*;
use crate::{DirectoryWork, SharedSeedCoefficient, SharedSeedDraw, SharedSeedRecipe,
    TemporalAudit, TemporalRef, TemporalWork};
use super::streaming_audit::SourceFrontier;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RawTemporalEventTranscript { pub recipes: Vec<SharedSeedRecipe>, pub checkpoint: Checkpoint }

fn include_delta(out: &mut TemporalWork, before: TemporalWork, after: TemporalWork) {
    macro_rules! fields { ($($f:ident),+) => { $(out.$f += after.$f-before.$f;)+ }; }
    fields!(events, table_attempts, tables, source_row_visits, coefficient_requests,
        coefficient_draws, primary_key_evaluations, secondary_key_evaluations,
        cleared_secondary_slots, source_parent_hashes, source_fold_hashes, source_leaf_hash_bytes);
    out.authenticated_hashes.hashes += after.authenticated_hashes.hashes-before.authenticated_hashes.hashes;
    out.authenticated_hashes.bytes += after.authenticated_hashes.bytes-before.authenticated_hashes.bytes;
    out.authenticated_hashes.compressions += after.authenticated_hashes.compressions-before.authenticated_hashes.compressions;
}

impl<M: ProjectionMapper> RawLogArchive<M> {
    pub fn temporal_construction_work(&self) -> Option<(TemporalWork, DirectoryWork)> {
        match &self.index { Index::Temporal(a) => Some((a.work(), a.directory_work())), _ => None }
    }
    pub fn append_temporal(&mut self, input: &[u8],
        mut sample: impl FnMut(TemporalRef, SharedSeedDraw) -> Option<SharedSeedCoefficient>)
        -> Result<RawAppendWork, ProjectionError>
    {
        if self.failed { return Err(ProjectionError::Failed); }
        if !matches!(self.context.profile, RawIndexProfile::Temporal { .. }) { return Err(ProjectionError::IndexProfileMismatch); }
        self.append_with(input, |index, event, work| {
            let Index::Temporal(a) = index else { return Err(ProjectionError::IndexProfileMismatch); };
            let before = a.work(); let db = a.directory_work();
            let result = a.append(event, &mut sample);
            let after = a.work(); let da = a.directory_work();
            include_delta(&mut work.temporal, before, after);
            work.index_hashes += after.hashes()-before.hashes();
            macro_rules! directory { ($($f:ident),+) => { $(work.temporal_directory.$f += da.$f-db.$f;)+ }; }
            directory!(appends, search_branches, insertion_inspections, key_comparisons, differing_bytes);
            result?; Ok(())
        })
    }
    /// Accepted recipes at each Event of this raw boundary. Copying the recipe
    /// vectors is charged separately from producer construction.
    pub fn temporal_transcript(&self, count: usize) -> Result<(Vec<RawTemporalEventTranscript>, RawTranscriptWork), ProjectionError> {
        let Index::Temporal(a) = &self.index else { return Err(ProjectionError::IndexProfileMismatch); };
        let cp = self.checkpoint(count)?;
        if count == 0 { return Ok((Vec::new(), RawTranscriptWork::default())); }
        let old = self.checkpoint(count-1)?;
        let mut entries = Vec::with_capacity(cp.index.count-old.index.count);
        let mut work = RawTranscriptWork::default();
        for end in old.index.count+1..=cp.index.count {
            let recipes = a.recipes(end)?;
            work.metadata_reads += recipes.len(); work.geometry_intervals += recipes.len();
            work.allocations += usize::from(recipes.capacity() > 0);
            work.capacity_bytes += recipes.capacity()*std::mem::size_of::<SharedSeedRecipe>();
            for recipe in &recipes {
                if let SharedSeedRecipe::Large { pool, selector_words, .. } = recipe {
                    work.seed_reads += 1+pool.len();
                    work.allocations += usize::from(pool.capacity()>0)+usize::from(selector_words.capacity()>0);
                    work.capacity_bytes += pool.capacity()*std::mem::size_of::<SharedSeedCoefficient>()
                        +selector_words.capacity()*std::mem::size_of::<u64>();
                }
            }
            entries.push(RawTemporalEventTranscript { recipes, checkpoint: a.checkpoint(end)? });
        }
        work.allocations += usize::from(entries.capacity()>0);
        work.capacity_bytes += entries.capacity()*std::mem::size_of::<RawTemporalEventTranscript>();
        Ok((entries, work))
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct RawTemporalAuditMemory { pub index: usize, pub source_frontier: usize,
    pub source_levels: usize, pub source_peaks: usize }
impl RawTemporalAuditMemory { pub fn heap_bytes(self) -> usize { self.index+self.source_frontier } }

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct RawTemporalAuditWork {
    pub projection: RawAppendWork, pub source: SourceFrontierWork,
    /// Selected replay counters, not a complete instruction or hash ledger.
    pub events: usize, pub accepted_tables: usize, pub source_row_visits: u128,
}

/// Every raw byte is independently mapped; a producer root, proof or recipe is
/// never accepted as evidence of its own source semantics. Failed transitions
/// poison further advances and certification. No durable signer state is supplied.
pub struct RawTemporalAudit<M> {
    context: RawLogContext, bound: Hash, marker: Hash, mapper: M,
    index: TemporalAudit, source: SourceFrontier, current: RawLogCheckpoint,
    setup: RawSetupWork, failed: bool,
}
impl<M: ProjectionMapper> RawTemporalAudit<M> {
    pub fn new(context: RawLogContext, mapper: M) -> Result<Self, ProjectionError> {
        if mapper.id() != context.mapper_id { return Err(ProjectionError::MapperMismatch); }
        let bound = context.projection_binding(); let marker = marker_key();
        let profile = index::temporal_context(context, bound).ok_or(ProjectionError::IndexProfileMismatch)?;
        let index = TemporalAudit::new(profile)?; let source = SourceFrontier::new();
        let current = RawLogCheckpoint { context, source_count: 0, source_root: source.checkpoint().root, index: index.current()? };
        let setup = RawSetupWork { projection_and_marker_hashes: 2, index_profile_hashes: 1,
            index_initial_hashes: 1, source_empty_hashes: 1 };
        Ok(Self { context, bound, marker, mapper, index, source, current, setup, failed: false })
    }
    pub fn setup_work(&self) -> RawSetupWork { self.setup }
    pub fn memory(&self) -> RawTemporalAuditMemory {
        let (source_frontier, source_levels, source_peaks) = self.source.memory();
        RawTemporalAuditMemory { index: self.index.heap_bytes(), source_frontier, source_levels, source_peaks }
    }
    pub fn checkpoint(&self) -> Result<RawLogCheckpoint, ProjectionError> {
        if self.failed { Err(ProjectionError::Failed) } else { Ok(self.current) }
    }
    pub fn advance(&mut self, own_input: &[u8], transcript: &[RawTemporalEventTranscript], claimed: RawLogCheckpoint)
        -> Result<(RawLogCheckpoint, RawTemporalAuditWork), ProjectionError>
    {
        if self.failed { return Err(ProjectionError::Failed); } self.failed = true;
        let count = self.current.source_count.checked_add(1).ok_or(ProjectionError::SizeOverflow)?;
        if !valid_shape(self.context, claimed) || claimed.source_count != count { return Err(ProjectionError::CheckpointMismatch); }
        let prepared = Prepared::new(self.context, &self.mapper, self.marker, own_input)?;
        let target = self.current.index.count.checked_add(prepared.work.events).ok_or(ProjectionError::SizeOverflow)?;
        if claimed.index.count != target || transcript.len() != prepared.work.events { return Err(ProjectionError::TranscriptMismatch); }
        let tables = self.index.accepted_tables(); let rows = self.index.source_row_visits();
        let mut work = RawTemporalAuditWork { projection: prepared.work, events: prepared.work.events, ..Default::default() };
        for ((own_event, _), entry) in prepared.events(&self.bound, count-1).zip(transcript) {
            self.index.append(own_event, &entry.recipes, entry.checkpoint)?;
        }
        work.accepted_tables = self.index.accepted_tables()-tables;
        work.source_row_visits = self.index.source_row_visits()-rows;
        work.source = self.source.append(own_input)?;
        let raw = self.source.checkpoint();
        let computed = RawLogCheckpoint { context: self.context, source_count: raw.count, source_root: raw.root, index: self.index.current()? };
        if computed != claimed { return Err(ProjectionError::CheckpointMismatch); }
        self.current = computed; self.failed = false; Ok((computed, work))
    }
}

#[cfg(test)]
#[path = "raw_temporal_tests.rs"]
mod tests;
