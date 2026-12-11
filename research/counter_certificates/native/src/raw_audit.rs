use super::*;
use crate::ReplayError;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RawAuditMemory { pub index: RawIndexMemory, pub source_tree: usize }
impl RawAuditMemory { pub fn heap_bytes(self) -> usize { self.index.heap_bytes() + self.source_tree } }

/// Independent state ingestion, with no producer-state import or raw payload
/// retention. Construction code is shared, so source-only byte oracles remain
/// necessary independent cross-checks. This is not a signature or durable state.
pub struct RawAuditReplica<M> {
    context: RawLogContext, bound: Hash, marker: Hash, mapper: M, index: Index, source: SourceArchive,
    current: RawLogCheckpoint, setup: RawSetupWork, failed: bool,
}
impl<M: ProjectionMapper> RawAuditReplica<M> {
    pub fn new(context: RawLogContext, mapper: M) -> Result<Self, ProjectionError> {
        // These profiles disclose after the producer's search window. Replay
        // must use their independent current-only later-window auditors.
        if matches!(context.profile, RawIndexProfile::Perfect { .. } | RawIndexProfile::SetChain { .. } | RawIndexProfile::CappedChain { .. } | RawIndexProfile::Temporal { .. }) { return Err(ProjectionError::IndexProfileMismatch); }
        let (bound, marker, index, current, setup) = initialize(context, mapper.id())?;
        Ok(Self { context, bound, marker, mapper, index, source: SourceArchive::new(), current, setup, failed: false })
    }
    pub fn setup_work(&self) -> RawSetupWork { self.setup }
    pub fn memory(&self) -> RawAuditMemory { RawAuditMemory { index: self.index.memory(), source_tree: self.source.heap_bytes() } }
    pub fn index_construction_hashes(&self) -> usize { self.index.hashes() }
    pub fn checkpoint(&self) -> Result<RawLogCheckpoint, ProjectionError> { if self.failed { Err(ProjectionError::Failed) } else { Ok(self.current) } }
    pub fn advance(&mut self, input: &[u8], transcript: &[RawEventTranscript], claimed: RawLogCheckpoint) -> Result<(RawLogCheckpoint, RawAppendWork), ProjectionError> {
        if self.failed { return Err(ProjectionError::Failed); }
        self.failed = true;
        let count = self.current.source_count.checked_add(1).ok_or(ProjectionError::SizeOverflow)?;
        if !valid_shape(self.context, claimed) || claimed.source_count != count { return Err(ProjectionError::CheckpointMismatch); }
        let prepared = Prepared::new(self.context, &self.mapper, self.marker, input)?;
        let target = self.current.index.count.checked_add(prepared.work.events).ok_or(ProjectionError::SizeOverflow)?;
        if claimed.index.count != target || transcript.len() != prepared.work.events { return Err(ProjectionError::TranscriptMismatch); }
        let mut work = prepared.work;
        for ((event, _), entry) in prepared.events(&self.bound, count - 1).zip(transcript) {
            let tick = self.index.len().checked_add(1).ok_or(ProjectionError::SizeOverflow)?;
            if entry.checkpoint.count != tick { return Err(ReplayError::CountMismatch.into()); }
            if matches!(self.context.profile, RawIndexProfile::Persistent) && !entry.seeds.is_empty() { return Err(ReplayError::SeedTranscriptMismatch.into()); }
            let mut seeds = entry.seeds.iter(); let mut exact = true;
            self.index.append(event, &mut |_| match seeds.next() {
                Some(&seed) => seed,
                None => { exact = false; BucketSeed::decode([0; 80]) },
            }, &mut work)?;
            if !exact || seeds.next().is_some() { return Err(ReplayError::SeedTranscriptMismatch.into()); }
            let (actual, checks) = self.index.transcript(tick)?;
            work.seed_transcript_height_visits += checks.height_visits; work.seed_transcript_reads += checks.seed_reads;
            if actual.seeds != entry.seeds { return Err(ReplayError::SeedTranscriptMismatch.into()); }
            if actual.checkpoint != entry.checkpoint { return Err(ReplayError::IndexRootMismatch.into()); }
        }
        let source = append_source(&mut self.source, input, &mut work)?;
        let computed = RawLogCheckpoint { context: self.context, source_count: source.count, source_root: source.root, index: self.index.checkpoint(target)? };
        if computed != claimed { return Err(ProjectionError::CheckpointMismatch); }
        self.current = computed; self.failed = false; Ok((computed, work))
    }
}
