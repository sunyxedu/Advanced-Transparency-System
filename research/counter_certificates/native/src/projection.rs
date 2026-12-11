use sha2::{Digest, Sha256};
use ats_grouped_catalog_research::{GeneratedSourceProof, SourceArchive, SourceCheckpoint,
    SourceError, verify_source_consistency};
pub use ats_grouped_catalog_research::{MappingError, ProjectionMapper, source_leaf_digest};
use crate::{ArchiveError, BucketSeed, Checkpoint, Event, ExtensionProof, Hash, HistoryProof,
    Interval, LatestProof, LatestWork, QueryWork, ReplayError, ScheduledArchive, ScheduledContext,
    ScheduledMemory, ScheduledReplayMemory, ScheduledSemanticReplay, SegmentWork,
    verify_scheduled_extension, verify_scheduled_history, verify_scheduled_latest};
use crate::segments::Segments;

const KEY_DOMAIN: &[u8] = b"ats-counter/projection-key/v1\0";
const EVENT_DOMAIN: &[u8] = b"ats-counter/projection-event/v1\0";

/// Pins exact source encoding and deterministic mapper semantics. The generic
/// mapper interface is shared with the earlier prototype, not its index roots.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ProjectionContext {
    pub source_id: Hash,
    pub source_format: Hash,
    pub mapper_id: Hash,
    pub base_height: u32,
}
impl ProjectionContext {
    pub fn index_context(self) -> Result<ScheduledContext, ArchiveError> {
        let mut hash = Sha256::new();
        hash.update(b"ats-counter/projection-profile/v1\0");
        hash.update(self.source_id);
        hash.update(self.source_format);
        hash.update(self.mapper_id);
        ScheduledContext::new(hash.finalize().into(), self.base_height)
    }
}

/// A complete raw-record boundary, not an authentication certificate. Queries
/// require an authenticated source and an honest full semantic replay of this
/// exact tuple; neither a hash root nor extension proofs establish that premise.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ProjectionCheckpoint {
    pub context: ProjectionContext,
    pub source_count: usize,
    pub source_root: Hash,
    pub index: Checkpoint,
}
impl ProjectionCheckpoint {
    pub fn digest(self) -> Hash {
        let mut hash = Sha256::new();
        hash.update(b"ats-counter/projection-checkpoint/v1\0");
        hash.update(self.context.source_id);
        hash.update(self.context.source_format);
        hash.update(self.context.mapper_id);
        hash.update(self.context.base_height.to_be_bytes());
        hash.update((self.source_count as u64).to_be_bytes());
        hash.update(self.source_root);
        hash.update((self.index.count as u64).to_be_bytes());
        hash.update(self.index.root);
        hash.finalize().into()
    }
    pub fn source(self) -> SourceCheckpoint { SourceCheckpoint { count: self.source_count, root: self.source_root } }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProjectionError {
    Mapping(MappingError), MapperMismatch, ReservedKeyCollision, SizeOverflow,
    UnknownCheckpoint, InvalidRange, InvalidEvent, Failed, CheckpointMismatch,
    TranscriptMismatch, IndexProfileMismatch, Index(ArchiveError), Replay(ReplayError), Source(SourceError),
    Perfect(crate::PerfectArchiveError), PerfectAudit(crate::PerfectAuditError),
    SetChain(crate::SetChainArchiveError),
    CappedChain(crate::CappedArchiveError),
    Temporal(crate::TemporalError),
}
impl From<crate::TemporalError> for ProjectionError { fn from(error: crate::TemporalError) -> Self { Self::Temporal(error) } }
impl From<crate::CappedArchiveError> for ProjectionError { fn from(error: crate::CappedArchiveError) -> Self { Self::CappedChain(error) } }
impl From<crate::SetChainArchiveError> for ProjectionError { fn from(error: crate::SetChainArchiveError) -> Self { Self::SetChain(error) } }
impl From<crate::PerfectArchiveError> for ProjectionError { fn from(error: crate::PerfectArchiveError) -> Self { Self::Perfect(error) } }
impl From<crate::PerfectAuditError> for ProjectionError { fn from(error: crate::PerfectAuditError) -> Self { Self::PerfectAudit(error) } }
impl From<ArchiveError> for ProjectionError { fn from(error: ArchiveError) -> Self { Self::Index(error) } }
impl From<ReplayError> for ProjectionError { fn from(error: ReplayError) -> Self { Self::Replay(error) } }
impl From<SourceError> for ProjectionError { fn from(error: SourceError) -> Self { Self::Source(error) } }
impl From<crate::Error> for ProjectionError {
    fn from(error: crate::Error) -> Self { Self::Index(ArchiveError::Counter(error)) }
}

pub fn projection_key(mapper_id: &Hash, label: &[u8]) -> Hash {
    let mut hash = Sha256::new();
    hash.update(KEY_DOMAIN);
    hash.update(mapper_id);
    hash.update((label.len() as u64).to_be_bytes());
    hash.update(label);
    hash.finalize().into()
}
fn record_key() -> Hash { Sha256::digest(b"ats-counter/projection-record-key/v1\0").into() }
fn projected_event(bound: &Hash, tag: u8, key: Hash, source: usize, auxiliary: usize, leaf: Hash) -> Event {
    let mut hash = Sha256::new();
    hash.update(EVENT_DOMAIN);
    hash.update(bound);
    hash.update([tag]);
    hash.update(key);
    hash.update((source as u64).to_be_bytes());
    hash.update((auxiliary as u64).to_be_bytes());
    hash.update(leaf);
    Event { key, record: hash.finalize().into() }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ProjectionAppendWork {
    /// Both passes through raw input, including each RFC leaf tag byte.
    pub source_leaf_hash_bytes: usize,
    pub mapper_output_labels: usize,
    pub label_bytes: usize,
    pub label_hash_bytes: usize,
    pub key_comparisons: usize,
    pub distinct_labels: usize,
    pub events: usize,
    pub event_hash_bytes: usize,
    pub event_steps: usize,
    pub event_steps_bound: u128,
    pub event_height_visits: usize,
    pub index_hashes: usize,
    pub index_descriptors_at_growth: usize,
    /// Auditor-only validation of actual release transcripts. These scans are
    /// additional to interval service, never hidden in event_steps.
    pub seed_transcript_height_visits: usize,
    pub seed_transcript_reads: usize,
    pub source_parent_hashes: usize,
    pub source_root_fold_hashes: usize,
    pub source_retained_nodes: usize,
    pub source_descriptor_bytes_bound: usize,
    pub retained_record_bytes: usize,
    pub storage: SegmentWork,
}

struct Prepared { keys: Vec<Hash>, leaf: Hash, marker: Hash, work: ProjectionAppendWork }
impl Prepared {
    fn new<M: ProjectionMapper>(context: ProjectionContext, mapper: &M, marker: Hash, input: &[u8]) -> Result<Self, ProjectionError> {
        if mapper.id() != context.mapper_id { return Err(ProjectionError::MapperMismatch); }
        let bytes = input.len().checked_add(1).ok_or(ProjectionError::SizeOverflow)?;
        let labels = mapper.labels(input).map_err(ProjectionError::Mapping)?;
        let mut work = ProjectionAppendWork { source_leaf_hash_bytes: bytes,
            mapper_output_labels: labels.len(), ..Default::default() };
        let mut keys = Vec::with_capacity(labels.len());
        for label in &labels {
            work.label_bytes = work.label_bytes.checked_add(label.len()).ok_or(ProjectionError::SizeOverflow)?;
            let encoded = label.len().checked_add(KEY_DOMAIN.len() + 32 + 8).ok_or(ProjectionError::SizeOverflow)?;
            work.label_hash_bytes = work.label_hash_bytes.checked_add(encoded).ok_or(ProjectionError::SizeOverflow)?;
            let key = projection_key(&context.mapper_id, label);
            if key == marker { return Err(ProjectionError::ReservedKeyCollision); }
            keys.push(key);
        }
        keys.sort_unstable_by(|left, right| { work.key_comparisons += 1; left.cmp(right) });
        keys.dedup();
        work.distinct_labels = keys.len();
        work.events = keys.len().checked_add(1).ok_or(ProjectionError::SizeOverflow)?;
        work.event_hash_bytes = work.events.checked_mul(EVENT_DOMAIN.len() + 32 + 1 + 32 + 8 + 8 + 32)
            .ok_or(ProjectionError::SizeOverflow)?;
        Ok(Self { keys, leaf: source_leaf_digest(input), marker, work })
    }
    fn events<'a>(&'a self, bound: &'a Hash, source: usize) -> impl Iterator<Item = (Event, Metadata)> + 'a {
        std::iter::once((projected_event(bound, 0, self.marker, source, self.keys.len(), self.leaf),
            Metadata { source, ordinal: self.keys.len(), incidence: false })).chain(
            self.keys.iter().enumerate().map(move |(ordinal, &key)|
                (projected_event(bound, 1, key, source, ordinal, self.leaf), Metadata { source, ordinal, incidence: true })))
    }
}

#[derive(Clone, Copy, Debug)]
struct Metadata { source: usize, ordinal: usize, incidence: bool }
#[derive(Clone, Copy)]
struct Boundary { source_root: Hash, index: Checkpoint }

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ProjectionMemory {
    pub index: ScheduledMemory,
    pub source_tree: usize,
    pub boundaries: usize,
    pub event_metadata: usize,
    pub record_descriptors: usize,
    pub record_payloads: usize,
}
impl ProjectionMemory {
    /// Excludes mapper-owned heap and temporary query/append output.
    pub fn heap_bytes(self) -> usize { self.index.heap_bytes() + self.source_tree + self.boundaries
        + self.event_metadata + self.record_descriptors + self.record_payloads }
}

/// Raw bytes are retained once. Event-position metadata avoids a binary search
/// over source boundaries for every query output. No CT parser is implied.
pub struct ProjectionArchive<M> {
    context: ProjectionContext,
    bound: Hash,
    marker: Hash,
    mapper: M,
    index: ScheduledArchive,
    source: SourceArchive,
    boundaries: Segments<Boundary>,
    metadata: Segments<Metadata>,
    records: Segments<Vec<u8>>,
    failed: bool,
}
impl<M: ProjectionMapper> ProjectionArchive<M> {
    pub fn new(context: ProjectionContext, mapper: M) -> Result<Self, ProjectionError> {
        if context.mapper_id != mapper.id() { return Err(ProjectionError::MapperMismatch); }
        let index = ScheduledArchive::new(context.index_context()?);
        Ok(Self { context, bound: index.bound_context(), marker: record_key(), mapper, index,
            source: SourceArchive::new(), boundaries: Segments::default(), metadata: Segments::default(),
            records: Segments::default(), failed: false })
    }
    pub fn context(&self) -> ProjectionContext { self.context }
    pub fn len(&self) -> usize { self.boundaries.len() }
    pub fn is_empty(&self) -> bool { self.len() == 0 }
    pub fn event_len(&self) -> usize { self.index.len() }
    pub fn checkpoint(&self, count: usize) -> Result<ProjectionCheckpoint, ProjectionError> {
        if self.failed { return Err(ProjectionError::Failed); }
        let boundary = if count == 0 { Boundary { source_root: Sha256::digest([]).into(), index: self.index.checkpoint(0)? } }
            else { *self.boundaries.get(count - 1).ok_or(ProjectionError::UnknownCheckpoint)? };
        Ok(ProjectionCheckpoint { context: self.context, source_count: count, source_root: boundary.source_root, index: boundary.index })
    }
    pub fn memory(&self) -> ProjectionMemory {
        ProjectionMemory { index: self.index.memory(), source_tree: self.source.heap_bytes(), boundaries: self.boundaries.heap_bytes(),
            event_metadata: self.metadata.heap_bytes(), record_descriptors: self.records.heap_bytes(),
            record_payloads: self.records.iter().map(Vec::capacity).sum() }
    }
    pub fn append(&mut self, input: &[u8], mut seed: impl FnMut(Interval) -> BucketSeed) -> Result<ProjectionAppendWork, ProjectionError> {
        if self.failed { return Err(ProjectionError::Failed); }
        self.len().checked_add(1).ok_or(ProjectionError::SizeOverflow)?;
        let prepared = Prepared::new(self.context, &self.mapper, self.marker, input)?;
        let target = self.index.len().checked_add(prepared.work.events).ok_or(ProjectionError::SizeOverflow)?;
        let source_position = self.len();
        let mut work = prepared.work;
        // All mapping/encoding checks above precede mutation. A panic from the
        // seed provider or any later failed operation leaves this flag set.
        self.failed = true;
        for (event, metadata) in prepared.events(&self.bound, source_position) {
            let index = self.index.append(event, &mut seed)?;
            work.event_steps += index.job_steps;
            work.event_steps_bound = work.event_steps_bound.checked_add(index.job_step_limit).ok_or(ProjectionError::SizeOverflow)?;
            work.event_height_visits += index.height_visits;
            work.index_hashes += 1 + index.job_hashes + index.publication_hashes;
            work.index_descriptors_at_growth += index.storage_descriptors_at_growth + index.level_items_at_growth;
            work.storage += self.metadata.push(metadata)?;
        }
        if self.index.len() != target { return Err(ProjectionError::InvalidEvent); }
        let index = self.index.checkpoint(target)?;
        // The reused public API hashes raw bytes again; the second pass is
        // explicitly charged. No prehashed-source mutation API is added.
        let (source, source_work) = self.source.append(input)?;
        work.source_leaf_hash_bytes = work.source_leaf_hash_bytes.checked_add(source_work.leaf_hash_bytes).ok_or(ProjectionError::SizeOverflow)?;
        work.source_parent_hashes = source_work.parent_hashes;
        work.source_root_fold_hashes = source_work.root_fold_hashes;
        work.source_retained_nodes = source_work.retained_nodes;
        work.source_descriptor_bytes_bound = source_work.descriptor_bytes_bound;
        work.retained_record_bytes = input.len();
        work.storage += self.records.push(input.to_vec())?;
        work.storage += self.boundaries.push(Boundary { source_root: source.root, index })?;
        self.failed = false;
        Ok(work)
    }
    fn raw_at(&self, position: usize) -> Result<RawRecordResult, ProjectionError> {
        let meta = self.metadata.get(position).filter(|meta| meta.incidence).ok_or(ProjectionError::InvalidEvent)?;
        let input = self.records.get(meta.source).ok_or(ProjectionError::InvalidEvent)?;
        Ok(RawRecordResult { position: meta.source, ordinal: meta.ordinal, leaf_input: input.clone() })
    }
    pub fn prove_history(&self, count: usize, label: &[u8]) -> Result<(ProjectionHistoryProof, ProjectionHistoryWork), ProjectionError> {
        let cp = self.checkpoint(count)?;
        let key = projection_key(&self.context.mapper_id, label);
        if key == self.marker { return Err(ProjectionError::ReservedKeyCollision); }
        let (events, index) = self.index.prove_history(cp.index.count, &key)?;
        let (positions, extraction_directory_bits) = self.index.historical_positions(cp.index.count, &key)?;
        let records: Result<Vec<_>, _> = positions.iter().map(|&position| self.raw_at(position)).collect();
        let records = records?;
        let work = ProjectionHistoryWork { index, extraction_directory_bits, metadata_lookups: records.len(),
            returned_bytes: records.iter().map(|raw| raw.leaf_input.len()).sum() };
        Ok((ProjectionHistoryProof { events, records }, work))
    }
    pub fn prove_latest(&self, count: usize, label: &[u8]) -> Result<(ProjectionLatestProof, LatestWork), ProjectionError> {
        let cp = self.checkpoint(count)?;
        let key = projection_key(&self.context.mapper_id, label);
        if key == self.marker { return Err(ProjectionError::ReservedKeyCollision); }
        let (events, work) = self.index.prove_latest(cp.index.count, &key)?;
        let record = events.latest.as_ref().map(|latest| self.raw_at(latest.position)).transpose()?;
        Ok((ProjectionLatestProof { events, record }, work))
    }
    pub fn prove_suffix_absence(&self, count: usize, label: &[u8], start: usize) -> Result<(ProjectionLatestProof, LatestWork), ProjectionError> {
        if start > count { return Err(ProjectionError::InvalidRange); }
        let proof = self.prove_latest(count, label)?;
        if proof.0.record.as_ref().is_some_and(|record| record.position >= start) { return Err(ArchiveError::NotAbsent.into()); }
        Ok(proof)
    }
    pub fn prove_source(&self, count: usize, position: usize) -> Result<GeneratedSourceProof, ProjectionError> {
        self.checkpoint(count)?;
        Ok(self.source.prove_inclusion(count, position)?)
    }
    pub fn prove_extension(&self, old: usize, new: usize) -> Result<ProjectionExtensionProof, ProjectionError> {
        let a = self.checkpoint(old)?;
        let b = self.checkpoint(new)?;
        Ok(ProjectionExtensionProof { source: self.source.prove_consistency(old, new)?.hashes,
            index: self.index.prove_extension(a.index.count, b.index.count)? })
    }
    /// Canonical release seeds and native checkpoints for the events of ONE
    /// complete source record. Generation scans logarithmically many heights per
    /// event; the returned transcript is linear in events plus released seeds.
    pub fn transcript(&self, count: usize) -> Result<Vec<ProjectionEventTranscript>, ProjectionError> {
        let current = self.checkpoint(count)?;
        if count == 0 { return Ok(Vec::new()); }
        let prior = self.checkpoint(count - 1)?;
        ((prior.index.count + 1)..=current.index.count).map(|tick| Ok(ProjectionEventTranscript {
            seeds: self.index.seed_transcript(tick)?, checkpoint: self.index.checkpoint(tick)? })).collect()
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RawRecordResult { pub position: usize, pub ordinal: usize, pub leaf_input: Vec<u8> }
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProjectionHistoryProof { pub events: HistoryProof, pub records: Vec<RawRecordResult> }
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ProjectionHistoryWork {
    pub index: QueryWork,
    pub extraction_directory_bits: usize,
    pub metadata_lookups: usize,
    pub returned_bytes: usize,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProjectionLatestProof { pub events: LatestProof, pub record: Option<RawRecordResult> }
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProjectionExtensionProof { pub source: Vec<Hash>, pub index: ExtensionProof }
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProjectionEventTranscript { pub seeds: Vec<BucketSeed>, pub checkpoint: Checkpoint }

pub(crate) fn valid_checkpoint_shape(context: ProjectionContext, cp: ProjectionCheckpoint) -> bool {
    cp.context == context && context.index_context().is_ok() && cp.index.count >= cp.source_count
        && (cp.source_count != 0 || (cp.index.count == 0 && cp.source_root == Hash::from(Sha256::digest([]))))
}
fn verify_raw(bound: &Hash, cp: ProjectionCheckpoint, key: Hash, digest: Hash, raw: &RawRecordResult) -> bool {
    raw.position < cp.source_count && raw.ordinal < cp.index.count &&
        projected_event(bound, 1, key, raw.position, raw.ordinal, source_leaf_digest(&raw.leaf_input)).record == digest
}

/// Success borrows the verified raw outputs; no per-output source Merkle path
/// or client remapping is needed ONLY under the full semantic audit premise.
pub fn verify_projection_history<'a>(context: ProjectionContext, cp: ProjectionCheckpoint, label: &[u8],
    proof: &'a ProjectionHistoryProof) -> Option<&'a [RawRecordResult]> {
    if !valid_checkpoint_shape(context, cp) { return None; }
    let index = context.index_context().ok()?;
    let key = projection_key(&context.mapper_id, label);
    if key == record_key() { return None; }
    let events = verify_scheduled_history(index, cp.index, &key, &proof.events)?;
    if events.len() != proof.records.len() { return None; }
    let bound = index.binding();
    let mut previous = None;
    for (event, raw) in events.iter().zip(&proof.records) {
        if previous.is_some_and(|position| position >= raw.position) || !verify_raw(&bound, cp, key, event.record, raw) { return None; }
        previous = Some(raw.position);
    }
    Some(&proof.records)
}

/// Outer None rejects; Some(None) proves this label has no source occurrence.
pub fn verify_projection_latest<'a>(context: ProjectionContext, cp: ProjectionCheckpoint, label: &[u8],
    proof: &'a ProjectionLatestProof) -> Option<Option<&'a RawRecordResult>> {
    if !valid_checkpoint_shape(context, cp) { return None; }
    let index = context.index_context().ok()?;
    let key = projection_key(&context.mapper_id, label);
    if key == record_key() { return None; }
    match (verify_scheduled_latest(index, cp.index, &key, &proof.events)?, &proof.record) {
        (None, None) => Some(None),
        (Some(event), Some(raw)) if verify_raw(&index.binding(), cp, key, event.event.record, raw) => Some(Some(raw)),
        _ => None,
    }
}
pub fn verify_projection_suffix_absence(context: ProjectionContext, cp: ProjectionCheckpoint, label: &[u8],
    start: usize, proof: &ProjectionLatestProof) -> bool {
    if start > cp.source_count { return false; }
    match verify_projection_latest(context, cp, label, proof) {
        Some(None) => true,
        Some(Some(record)) => record.position < start,
        None => false,
    }
}
/// Both chronological relations; not a substitute for semantic replay.
pub fn verify_projection_extension(context: ProjectionContext, old: ProjectionCheckpoint, new: ProjectionCheckpoint,
    proof: &ProjectionExtensionProof) -> bool {
    if !valid_checkpoint_shape(context, old) || !valid_checkpoint_shape(context, new) || old.source_count > new.source_count
        || new.index.count.checked_sub(old.index.count).is_none_or(|delta| delta < new.source_count - old.source_count)
        || (old.source_count == new.source_count && old != new) { return false; }
    verify_source_consistency(&old.source(), &new.source(), &proof.source)
        && verify_scheduled_extension(context.index_context().unwrap(), old.index, new.index, &proof.index)
}

/// Recomputes raw mapping, source hashes, and the independent streaming index
/// replay from the ACTUAL released seeds. Retains no raw bytes. Source-tree
/// storage is O(N); index live runs O(L). One replay tick can still cost O(L).
/// A successful return does not authenticate a source or sign a certificate.
pub struct ProjectionReplay<M> {
    context: ProjectionContext,
    bound: Hash,
    marker: Hash,
    mapper: M,
    index: ScheduledSemanticReplay,
    source: SourceArchive,
    current: ProjectionCheckpoint,
    failed: bool,
}
impl<M: ProjectionMapper> ProjectionReplay<M> {
    pub fn new(context: ProjectionContext, mapper: M) -> Result<Self, ProjectionError> {
        if context.mapper_id != mapper.id() { return Err(ProjectionError::MapperMismatch); }
        let index_context = context.index_context()?;
        let index = ScheduledSemanticReplay::new(index_context);
        let current = ProjectionCheckpoint { context, source_count: 0, source_root: Sha256::digest([]).into(), index: index.checkpoint()? };
        Ok(Self { context, bound: index_context.binding(), marker: record_key(), mapper, index,
            source: SourceArchive::new(), current, failed: false })
    }
    pub fn checkpoint(&self) -> Result<ProjectionCheckpoint, ProjectionError> {
        if self.failed { Err(ProjectionError::Failed) } else { Ok(self.current) }
    }
    pub fn index_memory(&self) -> ScheduledReplayMemory { self.index.memory() }
    pub fn source_heap_bytes(&self) -> usize { self.source.heap_bytes() }
    pub fn advance(&mut self, input: &[u8], transcript: &[ProjectionEventTranscript], claimed: ProjectionCheckpoint) -> Result<ProjectionCheckpoint, ProjectionError> {
        if self.failed { return Err(ProjectionError::Failed); }
        self.failed = true;
        let count = self.current.source_count.checked_add(1).ok_or(ProjectionError::SizeOverflow)?;
        if !valid_checkpoint_shape(self.context, claimed) || claimed.source_count != count { return Err(ProjectionError::CheckpointMismatch); }
        let prepared = Prepared::new(self.context, &self.mapper, self.marker, input)?;
        let target = self.current.index.count.checked_add(prepared.work.events).ok_or(ProjectionError::SizeOverflow)?;
        if target != claimed.index.count || transcript.len() != prepared.work.events { return Err(ProjectionError::TranscriptMismatch); }
        for ((event, _), entry) in prepared.events(&self.bound, count - 1).zip(transcript) {
            self.index.advance(event, &entry.seeds, entry.checkpoint)?;
        }
        let (source, _) = self.source.append(input)?;
        let computed = ProjectionCheckpoint { context: self.context, source_count: source.count, source_root: source.root, index: self.index.checkpoint()? };
        if computed != claimed { return Err(ProjectionError::CheckpointMismatch); }
        self.current = computed;
        self.failed = false;
        Ok(computed)
    }
}

/// An honest auditor's OWN scheduled archive, reconstructed solely from raw
/// bytes and actual released seeds. It retains a larger linear-space index than
/// the independent streaming reference, but has the producer's bounded model
/// append work. It exposes no publisher-state import and retains no raw bytes.
/// Sharing the producer's construction code is not an independent verifier;
/// ProjectionReplay remains the separately implemented reference oracle.
pub struct ProjectionAuditReplica<M> {
    context: ProjectionContext,
    bound: Hash,
    marker: Hash,
    mapper: M,
    index: ScheduledArchive,
    source: SourceArchive,
    current: ProjectionCheckpoint,
    failed: bool,
}
impl<M: ProjectionMapper> ProjectionAuditReplica<M> {
    pub fn new(context: ProjectionContext, mapper: M) -> Result<Self, ProjectionError> {
        if context.mapper_id != mapper.id() { return Err(ProjectionError::MapperMismatch); }
        let index = ScheduledArchive::new(context.index_context()?);
        let current = ProjectionCheckpoint { context, source_count: 0,
            source_root: Sha256::digest([]).into(), index: index.checkpoint(0)? };
        Ok(Self { context, bound: index.bound_context(), marker: record_key(), mapper, index,
            source: SourceArchive::new(), current, failed: false })
    }
    pub fn checkpoint(&self) -> Result<ProjectionCheckpoint, ProjectionError> {
        if self.failed { Err(ProjectionError::Failed) } else { Ok(self.current) }
    }
    pub fn index_memory(&self) -> ScheduledMemory { self.index.memory() }
    pub fn source_heap_bytes(&self) -> usize { self.source.heap_bytes() }
    /// Excludes mapper-owned heap, key-library workspace and input transcripts.
    pub fn heap_bytes(&self) -> usize { self.index.memory().heap_bytes() + self.source.heap_bytes() }
    pub fn advance(&mut self, input: &[u8], transcript: &[ProjectionEventTranscript], claimed: ProjectionCheckpoint)
        -> Result<(ProjectionCheckpoint, ProjectionAppendWork), ProjectionError> {
        if self.failed { return Err(ProjectionError::Failed); }
        self.failed = true;
        let count = self.current.source_count.checked_add(1).ok_or(ProjectionError::SizeOverflow)?;
        if !valid_checkpoint_shape(self.context, claimed) || claimed.source_count != count { return Err(ProjectionError::CheckpointMismatch); }
        let prepared = Prepared::new(self.context, &self.mapper, self.marker, input)?;
        let target = self.current.index.count.checked_add(prepared.work.events).ok_or(ProjectionError::SizeOverflow)?;
        if target != claimed.index.count || transcript.len() != prepared.work.events { return Err(ProjectionError::TranscriptMismatch); }
        let mut work = prepared.work;
        for ((event, _), entry) in prepared.events(&self.bound, count - 1).zip(transcript) {
            let tick = self.index.len().checked_add(1).ok_or(ProjectionError::SizeOverflow)?;
            if entry.checkpoint.count != tick { return Err(ReplayError::CountMismatch.into()); }
            let context = self.index.context();
            let releases: Vec<_> = (1..=tick.ilog2()).filter_map(|height| context.released(tick, height)).collect();
            work.seed_transcript_height_visits += tick.ilog2() as usize;
            if releases.len() != entry.seeds.len() { return Err(ReplayError::SeedTranscriptMismatch.into()); }
            let mut seeds = releases.iter().zip(&entry.seeds);
            let mut exact = true;
            let step = self.index.append(event, |interval| match seeds.next() {
                Some((&expected, &seed)) => { exact &= expected == interval; seed },
                None => { exact = false; BucketSeed::decode([0; 80]) },
            })?;
            if !exact || seeds.next().is_some() { return Err(ReplayError::SeedTranscriptMismatch.into()); }
            work.seed_transcript_reads += entry.seeds.len();
            if self.index.checkpoint(tick)? != entry.checkpoint { return Err(ReplayError::IndexRootMismatch.into()); }
            work.event_steps += step.job_steps;
            work.event_steps_bound = work.event_steps_bound.checked_add(step.job_step_limit).ok_or(ProjectionError::SizeOverflow)?;
            work.event_height_visits += step.height_visits;
            work.index_hashes += 1 + step.job_hashes + step.publication_hashes;
            work.index_descriptors_at_growth += step.storage_descriptors_at_growth + step.level_items_at_growth;
        }
        let (source, source_work) = self.source.append(input)?;
        work.source_leaf_hash_bytes = work.source_leaf_hash_bytes.checked_add(source_work.leaf_hash_bytes).ok_or(ProjectionError::SizeOverflow)?;
        work.source_parent_hashes = source_work.parent_hashes;
        work.source_root_fold_hashes = source_work.root_fold_hashes;
        work.source_retained_nodes = source_work.retained_nodes;
        work.source_descriptor_bytes_bound = source_work.descriptor_bytes_bound;
        let computed = ProjectionCheckpoint { context: self.context, source_count: source.count,
            source_root: source.root, index: self.index.checkpoint(target)? };
        if computed != claimed { return Err(ProjectionError::CheckpointMismatch); }
        self.current = computed;
        self.failed = false;
        Ok((computed, work))
    }
}

#[cfg(test)]
#[path = "projection_tests.rs"]
mod tests;
