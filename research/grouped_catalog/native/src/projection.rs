use crate::{CatalogKey, Checkpoint, ChronicleError, ChronicleExtension, DigestBytes, GeometryError,
    GeneratedSourceProof, HistoryProof, LogContext, RootReplay, ScheduledArchive, SourceArchive,
    SourceCheckpoint, SourceError, SourceRecord, checkpoint_digest, verify_extension, verify_history,
    verify_source_consistency};
use crate::object_arena::ObjectArena;
use sha2::{Digest, Sha256};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MappingError { MalformedRecord, UnsupportedRecord }

/// A pinned, deterministic mapping from actual source leaf-input bytes to
/// canonical labels. Duplicate labels are allowed and deduplicated by the
/// adapter. The implementation's parsing/normalization work is additional.
/// A generic mapper does not by itself establish CT name completeness.
pub trait ProjectionMapper {
    fn id(&self) -> DigestBytes;
    fn labels(&self, source_leaf_input: &[u8]) -> Result<Vec<Vec<u8>>, MappingError>;
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ProjectionContext {
    pub source_id: DigestBytes,
    pub source_format: DigestBytes,
    pub mapper_id: DigestBytes,
    pub base_height: u32,
}

impl ProjectionContext {
    /// v1 fixes SHA-256, the RFC binary source-tree hash, and the event codec.
    pub fn index_context(self) -> LogContext {
        let mut hash = Sha256::new();
        hash.update(b"ats-grouped/projection-profile/v1\0");
        hash.update(self.source_id);
        hash.update(self.source_format);
        hash.update(self.mapper_id);
        hash.update(self.base_height.to_be_bytes());
        LogContext { log_id: self.source_id, profile_id: hash.finalize().into(), base_height: self.base_height }
    }
}

/// Neither creating this object nor comparing its fields authenticates it.
/// A client needs an authenticated source checkpoint and an honest semantic
/// replay attestation binding this whole tuple, with its chosen audit policy.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ProjectionCheckpoint {
    pub context: ProjectionContext,
    pub source_count: usize,
    pub source_root: DigestBytes,
    pub index: Checkpoint,
}

impl ProjectionCheckpoint {
    pub fn digest(self) -> DigestBytes {
        let mut hash = Sha256::new();
        hash.update(b"ats-grouped/projection-checkpoint/v1\0");
        hash.update(self.context.source_id);
        hash.update(self.context.index_context().profile_id);
        hash.update((self.source_count as u64).to_be_bytes());
        hash.update(self.source_root);
        hash.update((self.index.count as u64).to_be_bytes());
        hash.update(self.index.digest);
        hash.finalize().into()
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProjectionError {
    Mapping(MappingError), MapperMismatch, ReservedKeyCollision, SizeOverflow,
    UnknownCheckpoint, InvalidEvent, FailedAppend, Index(ChronicleError), Source(SourceError),
}

impl From<ChronicleError> for ProjectionError {
    fn from(error: ChronicleError) -> Self { Self::Index(error) }
}

impl From<SourceError> for ProjectionError {
    fn from(error: SourceError) -> Self { Self::Source(error) }
}

pub fn source_leaf_digest(input: &[u8]) -> DigestBytes {
    let mut hash = Sha256::new();
    hash.update([0]);
    hash.update(input);
    hash.finalize().into()
}

pub fn projection_key(mapper_id: &DigestBytes, label: &[u8]) -> CatalogKey {
    let mut hash = Sha256::new();
    hash.update(b"ats-grouped/projection-key/v1\0");
    hash.update(mapper_id);
    hash.update((label.len() as u64).to_be_bytes());
    hash.update(label);
    hash.finalize().into()
}

fn record_key() -> CatalogKey { Sha256::digest(b"ats-grouped/projection-record-key/v1\0").into() }

fn event(tag: u8, key: CatalogKey, source: usize, auxiliary: usize, digest: DigestBytes) -> SourceRecord {
    let mut payload = Vec::with_capacity(49);
    payload.push(tag);
    payload.extend_from_slice(&(source as u64).to_be_bytes());
    payload.extend_from_slice(&(auxiliary as u64).to_be_bytes());
    payload.extend_from_slice(&digest);
    SourceRecord { key, payload }
}

fn incidence(record: &SourceRecord) -> Option<(usize, usize, DigestBytes)> {
    let bytes = &record.payload;
    if bytes.len() != 49 || bytes[0] != 1 { return None; }
    let source = usize::try_from(u64::from_be_bytes(bytes[1..9].try_into().ok()?)).ok()?;
    let ordinal = usize::try_from(u64::from_be_bytes(bytes[9..17].try_into().ok()?)).ok()?;
    Some((source, ordinal, bytes[17..49].try_into().ok()?))
}

#[derive(Clone, Copy)]
struct Boundary { source_root: DigestBytes, index: Checkpoint }

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ProjectionAppendWork {
    pub source_hash_bytes: usize,
    pub mapper_output_labels: usize,
    pub label_bytes: usize,
    pub key_comparisons: usize,
    pub distinct_labels: usize,
    pub events: usize,
    pub event_hash_bytes: usize,
    pub event_steps: usize,
    pub event_steps_bound: u128,
    pub event_height_visits: usize,
    pub event_descriptor_bytes_bound: usize,
    pub source_parent_hashes: usize,
    pub source_retained_nodes: usize,
    pub source_descriptor_bytes_bound: usize,
    pub checkpoint_root_references: usize,
}

trait EventBackend {
    fn len(&self) -> usize;
    fn append_event(&mut self, record: SourceRecord) -> Result<(usize, u128, usize, usize, usize), ChronicleError>;
    fn checkpoint(&self) -> Result<Checkpoint, ChronicleError>;
}

impl EventBackend for ScheduledArchive {
    fn len(&self) -> usize { self.len() }
    fn append_event(&mut self, record: SourceRecord) -> Result<(usize, u128, usize, usize, usize), ChronicleError> {
        let work = self.append(record)?;
        Ok((work.job_steps, work.job_steps_bound, work.height_visits, work.source_record_bytes,
            work.setup.descriptor_bytes_bound + work.level_descriptor_bytes_bound))
    }
    fn checkpoint(&self) -> Result<Checkpoint, ChronicleError> { self.checkpoint(self.len()) }
}

impl EventBackend for RootReplay {
    fn len(&self) -> usize { self.len() }
    fn append_event(&mut self, record: SourceRecord) -> Result<(usize, u128, usize, usize, usize), ChronicleError> {
        let work = self.append(&record)?;
        Ok((work.steps, work.steps_bound, work.height_visits, work.record_bytes, work.descriptor_bytes_bound))
    }
    fn checkpoint(&self) -> Result<Checkpoint, ChronicleError> { self.checkpoint(self.len()) }
}

struct ProjectionState<M> {
    context: ProjectionContext,
    mapper: M,
    source: SourceArchive,
    boundaries: ObjectArena<Boundary>,
    failed: bool,
}

impl<M: ProjectionMapper> ProjectionState<M> {
    fn new(context: ProjectionContext, mapper: M) -> Result<Self, ProjectionError> {
        if context.mapper_id != mapper.id() { return Err(ProjectionError::MapperMismatch); }
        if !context.index_context().valid() {
            return Err(ChronicleError::Geometry(GeometryError::InvalidBaseHeight).into());
        }
        Ok(Self { context, mapper, source: SourceArchive::new(), boundaries: ObjectArena::default(), failed: false })
    }

    fn checkpoint(&self, count: usize) -> Result<ProjectionCheckpoint, ProjectionError> {
        if self.failed { return Err(ProjectionError::FailedAppend); }
        let boundary = if count == 0 {
            Boundary { source_root: Sha256::digest([]).into(), index: Checkpoint { count: 0,
                digest: checkpoint_digest(&self.context.index_context(), 0, &[]).unwrap() } }
        } else { *self.boundaries.get(count - 1).ok_or(ProjectionError::UnknownCheckpoint)? };
        Ok(ProjectionCheckpoint { context: self.context, source_count: count,
            source_root: boundary.source_root, index: boundary.index })
    }

    fn append<B: EventBackend>(&mut self, backend: &mut B, input: &[u8]) -> Result<ProjectionAppendWork, ProjectionError> {
        if self.failed { return Err(ProjectionError::FailedAppend); }
        if self.mapper.id() != self.context.mapper_id { return Err(ProjectionError::MapperMismatch); }
        self.source.len().checked_add(1).ok_or(ProjectionError::SizeOverflow)?;
        let source_hash_bytes = input.len().checked_add(1).ok_or(ProjectionError::SizeOverflow)?;
        let labels = self.mapper.labels(input).map_err(ProjectionError::Mapping)?;
        let mut work = ProjectionAppendWork { source_hash_bytes, mapper_output_labels: labels.len(), ..Default::default() };
        let mut keys = Vec::with_capacity(labels.len());
        let reserved = record_key();
        for label in &labels {
            work.label_bytes = work.label_bytes.checked_add(label.len()).ok_or(ProjectionError::SizeOverflow)?;
            let key = projection_key(&self.context.mapper_id, label);
            if key == reserved { return Err(ProjectionError::ReservedKeyCollision); }
            keys.push(key);
        }
        drop(labels);
        keys.sort_unstable_by(|left, right| { work.key_comparisons += 1; left.cmp(right) });
        keys.dedup();
        work.distinct_labels = keys.len();
        work.events = keys.len().checked_add(1).ok_or(ProjectionError::SizeOverflow)?;
        let target = backend.len().checked_add(work.events).ok_or(ProjectionError::SizeOverflow)?;
        let source = self.source.len();
        let digest = source_leaf_digest(input);
        // All fallible mapping/encoding work precedes mutation. If the index
        // then fails, no partial raw boundary is publishable or queryable.
        self.failed = true;
        for record in std::iter::once(event(0, reserved, source, keys.len(), digest)).chain(
            keys.into_iter().enumerate().map(|(ordinal, key)| event(1, key, source, ordinal, digest))) {
            let (steps, bound, visits, bytes, descriptor_bytes) = backend.append_event(record)?;
            work.event_steps += steps;
            work.event_steps_bound += bound;
            work.event_height_visits += visits;
            work.event_hash_bytes += bytes;
            work.event_descriptor_bytes_bound += descriptor_bytes;
        }
        assert_eq!(backend.len(), target);
        let index = backend.checkpoint()?;
        let (source, source_work) = self.source.append_digest(digest)?;
        work.source_parent_hashes = source_work.parent_hashes + source_work.root_fold_hashes;
        work.source_retained_nodes = source_work.retained_nodes;
        work.source_descriptor_bytes_bound = source_work.descriptor_bytes_bound;
        work.checkpoint_root_references = crate::ready_cover(target, self.context.base_height)
            .expect("valid projection context").len();
        self.boundaries.push(Boundary { source_root: source.root, index });
        self.failed = false;
        Ok(work)
    }

    fn heap_bytes(&self) -> usize {
        self.boundaries.allocated_heap_bytes() + self.source.heap_bytes()
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RawRecordResult { pub position: usize, pub leaf_input: Vec<u8> }

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProjectionHistoryProof { pub events: HistoryProof, pub records: Vec<RawRecordResult> }

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProjectionExtensionProof { pub source: Vec<DigestBytes>, pub index: ChronicleExtension }

pub(crate) fn valid_checkpoint_shape(context: &ProjectionContext, checkpoint: &ProjectionCheckpoint) -> bool {
    *context == checkpoint.context && context.index_context().valid()
        && checkpoint.index.count >= checkpoint.source_count
        && (checkpoint.source_count != 0 || (checkpoint.index.count == 0
            && checkpoint.source_root == DigestBytes::from(Sha256::digest([]))))
}

/// Checks both chronological extensions for already authenticated complete
/// projection tuples. Semantic replay remains a separate authentication duty.
pub fn verify_projection_extension(context: &ProjectionContext, old: &ProjectionCheckpoint,
    new: &ProjectionCheckpoint, proof: &ProjectionExtensionProof) -> bool {
    if !valid_checkpoint_shape(context, old) || !valid_checkpoint_shape(context, new)
        || old.source_count > new.source_count || old.index.count > new.index.count { return false; }
    if old.source_count == new.source_count && old != new { return false; }
    if new.index.count - old.index.count < new.source_count - old.source_count { return false; }
    let source_old = SourceCheckpoint { count: old.source_count, root: old.source_root };
    let source_new = SourceCheckpoint { count: new.source_count, root: new.source_root };
    verify_source_consistency(&source_old, &source_new, &proof.source)
        && verify_extension(&context.index_context(), &old.index, &new.index, &proof.index)
}

/// The complete checkpoint must already be authenticated under the source
/// and semantic-auditor policy. This checks the supplied history against that
/// tuple; it neither verifies signatures nor infers semantics from chronology.
pub fn verify_projection_history(context: &ProjectionContext, checkpoint: &ProjectionCheckpoint,
    label: &[u8], proof: &ProjectionHistoryProof) -> bool {
    if !valid_checkpoint_shape(context, checkpoint) { return false; }
    let key = projection_key(&context.mapper_id, label);
    if key == record_key() || !verify_history(&context.index_context(), &checkpoint.index, &key, &proof.events) {
        return false;
    }
    let mut inputs = proof.records.iter();
    let mut previous = None;
    for entry in proof.events.parts.iter().flat_map(|part| &part.records) {
        let Some((source, _, digest)) = incidence(&entry.record) else { return false; };
        let Some(input) = inputs.next() else { return false; };
        if source >= checkpoint.source_count || previous.is_some_and(|old| old >= source)
            || input.position != source || source_leaf_digest(&input.leaf_input) != digest { return false; }
        previous = Some(source);
    }
    inputs.next().is_none()
}

/// Stores source bytes once, fixed-size index events, and completed boundaries.
/// The supplied mapper fixes the label semantics; source/audit authentication
/// and a concrete CT parser are separate protocol responsibilities.
pub struct ProjectionArchive<M> {
    state: ProjectionState<M>,
    index: ScheduledArchive,
    records: ObjectArena<Vec<u8>>,
}

impl<M: ProjectionMapper> ProjectionArchive<M> {
    pub fn new(context: ProjectionContext, mapper: M) -> Result<Self, ProjectionError> {
        Self::with_layout(context, mapper, crate::ArchiveLayout::default())
    }
    pub fn with_layout(context: ProjectionContext, mapper: M, layout: crate::ArchiveLayout) -> Result<Self, ProjectionError> {
        let state = ProjectionState::new(context, mapper)?;
        let index = ScheduledArchive::with_layout(context.index_context(), layout).map_err(ChronicleError::from)?;
        Ok(Self { state, index, records: ObjectArena::default() })
    }
    pub fn layout(&self) -> crate::ArchiveLayout { self.index.layout() }
    pub fn len(&self) -> usize { self.records.len() }
    pub fn is_empty(&self) -> bool { self.records.len() == 0 }
    pub fn event_count(&self) -> usize { self.index.len() }
    pub fn checkpoint(&self, count: usize) -> Result<ProjectionCheckpoint, ProjectionError> { self.state.checkpoint(count) }
    pub fn prove_extension(&self, old_count: usize, new_count: usize) -> Result<ProjectionExtensionProof, ProjectionError> {
        let old = self.checkpoint(old_count)?;
        let new = self.checkpoint(new_count)?;
        let source = self.state.source.prove_consistency(old_count, new_count)?.hashes;
        let index = self.index.prove_extension(old.index.count, new.index.count)?;
        Ok(ProjectionExtensionProof { source, index })
    }
    pub fn prove_source_inclusion(&self, count: usize, position: usize) -> Result<GeneratedSourceProof, ProjectionError> {
        self.checkpoint(count)?;
        Ok(self.state.source.prove_inclusion(count, position)?)
    }
    pub fn append(&mut self, leaf_input: Vec<u8>) -> Result<ProjectionAppendWork, ProjectionError> {
        let work = self.state.append(&mut self.index, &leaf_input)?;
        self.records.push(leaf_input);
        Ok(work)
    }
    /// Includes source payload capacity; excludes any heap owned by the mapper.
    pub fn heap_bytes(&self) -> usize {
        self.state.heap_bytes() + self.index.memory().total_heap_bytes() + self.records.allocated_heap_bytes()
            + self.records.iter().map(Vec::capacity).sum::<usize>()
    }
    pub fn prove_history(&self, count: usize, label: &[u8]) -> Result<ProjectionHistoryProof, ProjectionError> {
        let checkpoint = self.checkpoint(count)?;
        let key = projection_key(&self.state.context.mapper_id, label);
        if key == record_key() { return Err(ProjectionError::ReservedKeyCollision); }
        let events = self.index.prove_history(checkpoint.index.count, &key)?.proof;
        let records = events.parts.iter().flat_map(|part| &part.records).map(|entry| {
            let (position, _, _) = incidence(&entry.record).ok_or(ProjectionError::InvalidEvent)?;
            let leaf_input = self.records.get(position).ok_or(ProjectionError::InvalidEvent)?.clone();
            Ok(RawRecordResult { position, leaf_input })
        }).collect::<Result<_, ProjectionError>>()?;
        Ok(ProjectionHistoryProof { events, records })
    }
}

/// Replays every raw source record and its mapping, independent of publisher
/// index helpers. Matching a tuple is computational evidence, not a signature.
/// No raw inputs or mapper-output labels are retained after append.
pub struct ProjectionReplay<M> { state: ProjectionState<M>, index: RootReplay }

impl<M: ProjectionMapper> ProjectionReplay<M> {
    pub fn new(context: ProjectionContext, mapper: M) -> Result<Self, ProjectionError> {
        let state = ProjectionState::new(context, mapper)?;
        let index = RootReplay::new(context.index_context()).map_err(ChronicleError::from)?;
        Ok(Self { state, index })
    }
    pub fn len(&self) -> usize { self.state.source.len() }
    pub fn is_empty(&self) -> bool { self.len() == 0 }
    pub fn event_count(&self) -> usize { self.index.len() }
    pub fn checkpoint(&self, count: usize) -> Result<ProjectionCheckpoint, ProjectionError> { self.state.checkpoint(count) }
    pub fn append(&mut self, leaf_input: &[u8]) -> Result<ProjectionAppendWork, ProjectionError> {
        self.state.append(&mut self.index, leaf_input)
    }
    pub fn matches(&self, expected: &ProjectionCheckpoint) -> bool {
        self.checkpoint(expected.source_count).ok().as_ref() == Some(expected)
    }
    /// Excludes any heap owned by the caller's mapper implementation.
    pub fn heap_bytes(&self) -> usize { self.state.heap_bytes() + self.index.memory().total_heap_bytes() }
}

#[cfg(test)]
#[path = "projection_tests.rs"]
mod tests;
