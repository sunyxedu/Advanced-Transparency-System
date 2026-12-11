//! Matched raw-source contract for historical indexes.
//! A checkpoint still needs source authentication and honest full semantic audit.
use sha2::{Digest, Sha256};
use ats_grouped_catalog_research::{SourceArchive, SourceCheckpoint, GeneratedSourceProof,
    verify_source_consistency};
use crate::{ArchiveError, BaselineExtensionProof, BaselineHistoryProof, BaselineLatestProof,
    BaselineMemory, BucketSeed, Checkpoint, CompactHistoryProof, CompactQueryWork, CompactSummaryProof,
    Event, Hash, Interval, MapQueryWork, ProjectionError, ProjectionMapper, RawRecordResult,
    ScheduledCompactMemory, SegmentWork, SharedExtensionProof, source_leaf_digest,
    ScheduledPerfectMemory, PerfectQueryWork, PerfectHistoryProof, PerfectSummaryProof, PerfectSeedRelease};
use crate::segments::Segments;
use crate::{SetGapProof, SetOriginalExtensionProof, SetChainQueryWork, ScheduledSetChainMemory,
    SetChainScheduledAppend, SetChainBuildWork, SetChainControlWork, Occurrence};
use crate::{CappedQueryProof, CappedExtensionProof, CappedArchiveQueryWork, ScheduledCappedMemory,
    CappedScheduledAppend, CappedArchiveWork, CappedControlWork};

const KEY_DOMAIN: &[u8] = b"ats-raw/key/v1\0";
const EVENT_DOMAIN: &[u8] = b"ats-raw/event/v1\0";
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RawIndexProfile {
    Compact { density: u8, max_keys: u8, base_height: u32 }, Persistent,
    Perfect { max_keys: u8, failure_bits: u16 },
    SetChain { failure_bits: u16 },
    CappedChain { failure_bits: u16 },
    Temporal { arity_log: u8, failure_bits: u16 },
}
impl RawIndexProfile {
    pub(crate) fn valid(self) -> bool { match self {
        Self::Compact { density, max_keys, base_height } => [3, 4, 8, 16].contains(&density) && (2..=4).contains(&max_keys) && base_height < usize::BITS,
        Self::Persistent => true,
        Self::Temporal { arity_log, failure_bits } => (1..=8).contains(&arity_log) && failure_bits != 0,
        Self::Perfect { max_keys, failure_bits } => (2..=4).contains(&max_keys) && failure_bits != 0,
        Self::SetChain { failure_bits } | Self::CappedChain { failure_bits } => failure_bits != 0,
    } }
    fn encode(self, bytes: &mut Vec<u8>) { match self {
        Self::Compact { density, max_keys, base_height } => { bytes.extend([0, density, max_keys]); bytes.extend(base_height.to_be_bytes()); },
        Self::Persistent => bytes.push(1),
        Self::Temporal { arity_log, failure_bits } => { bytes.extend([5, arity_log]); bytes.extend(failure_bits.to_be_bytes()); }
        Self::Perfect { max_keys, failure_bits } => { bytes.extend([2, max_keys]); bytes.extend(failure_bits.to_be_bytes()); }
        Self::SetChain { failure_bits } => { bytes.push(3); bytes.extend(failure_bits.to_be_bytes()); }
        Self::CappedChain { failure_bits } => { bytes.push(4); bytes.extend(failure_bits.to_be_bytes()); }
    } }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RawLogContext { pub source_id: Hash, pub source_format: Hash, pub mapper_id: Hash, pub profile: RawIndexProfile }
impl RawLogContext {
    /// Common event encoding across backends; their commitments separately bind
    /// the index type, version and parameters, as does the outer checkpoint.
    pub fn projection_binding(self) -> Hash {
        let mut hash = Sha256::new(); hash.update(b"ats-raw/projection-profile/v1\0");
        hash.update(self.source_id); hash.update(self.source_format); hash.update(self.mapper_id); hash.finalize().into()
    }
    pub(crate) fn encode(self, bytes: &mut Vec<u8>) {
        bytes.extend(self.source_id); bytes.extend(self.source_format); bytes.extend(self.mapper_id); self.profile.encode(bytes);
    }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RawLogCheckpoint { pub context: RawLogContext, pub source_count: usize, pub source_root: Hash, pub index: Checkpoint }
impl RawLogCheckpoint {
    pub fn source(self) -> SourceCheckpoint { SourceCheckpoint { count: self.source_count, root: self.source_root } }
    pub fn digest(self) -> Hash {
        let mut bytes = b"ats-raw/checkpoint/v1\0".to_vec(); self.context.encode(&mut bytes);
        bytes.extend((self.source_count as u64).to_be_bytes()); bytes.extend(self.source_root);
        bytes.extend((self.index.count as u64).to_be_bytes()); bytes.extend(self.index.root); Sha256::digest(bytes).into()
    }
}
pub(crate) fn valid_shape(context: RawLogContext, cp: RawLogCheckpoint) -> bool {
    cp.context == context && context.profile.valid() && cp.index.count >= cp.source_count
        && (cp.source_count != 0 || (cp.index.count == 0 && cp.source_root == Hash::from(Sha256::digest([]))))
}
pub fn raw_log_key(mapper_id: &Hash, label: &[u8]) -> Hash {
    let mut hash = Sha256::new(); hash.update(KEY_DOMAIN); hash.update(mapper_id);
    hash.update((label.len() as u64).to_be_bytes()); hash.update(label); hash.finalize().into()
}
fn marker_key() -> Hash { Sha256::digest(b"ats-raw/record-key/v1\0").into() }
fn encode_event(bound: &Hash, tag: u8, key: Hash, source: usize, auxiliary: usize, leaf: Hash) -> Event {
    let mut hash = Sha256::new(); hash.update(EVENT_DOMAIN); hash.update(bound); hash.update([tag]); hash.update(key);
    hash.update((source as u64).to_be_bytes()); hash.update((auxiliary as u64).to_be_bytes()); hash.update(leaf);
    Event { key, record: hash.finalize().into() }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct RawSetupWork { pub projection_and_marker_hashes: usize, pub index_profile_hashes: usize,
    pub index_initial_hashes: usize, pub source_empty_hashes: usize }
impl RawSetupWork { pub fn hashes(self) -> usize { self.projection_and_marker_hashes + self.index_profile_hashes + self.index_initial_hashes + self.source_empty_hashes } }
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct RawAppendWork {
    pub source_leaf_hash_bytes: usize, pub mapper_output_labels: usize, pub label_bytes: usize,
    pub label_hash_bytes: usize, pub key_comparisons: usize, pub distinct_labels: usize,
    pub events: usize, pub event_hash_bytes: usize, pub index_hashes: usize,
    pub index_descriptors_at_growth: usize,
    pub compact_service_steps: usize, pub compact_service_bound: u128, pub compact_height_visits: usize,
    pub perfect_service_steps: usize, pub perfect_service_bound: u128, pub perfect_height_visits: usize,
    pub set_chain_service_steps: usize, pub set_chain_service_bound: u128, pub set_chain_control_visits: usize,
    pub set_chain_event_checks: usize, pub set_chain_directory_branches: usize, pub set_chain_key_comparisons: usize,
    pub set_chain_differing_bytes: usize, pub set_chain_source_reads: usize,
    pub capped: RawCappedWork,
    pub temporal: crate::TemporalWork, pub temporal_directory: crate::DirectoryWork,
    pub persistent_branch_reads: usize, pub persistent_copied_branches: usize,
    pub persistent_key_bytes: usize, pub persistent_source_event_reads: usize, pub persistent_chronology_parents: usize,
    pub seed_transcript_height_visits: usize, pub seed_transcript_reads: usize,
    pub source_parent_hashes: usize, pub source_root_fold_hashes: usize, pub source_retained_nodes: usize,
    pub source_descriptor_bytes_bound: usize, pub retained_record_bytes: usize, pub storage: SegmentWork,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RawIndexQueryWork { Compact(CompactQueryWork), Persistent(MapQueryWork), Perfect(PerfectQueryWork), SetChain(SetChainQueryWork), CappedChain(CappedArchiveQueryWork), Temporal(crate::TemporalQueryWork) }
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RawQueryWork { pub index: RawIndexQueryWork, pub extraction_nodes: usize,
    pub metadata_lookups: usize, pub returned_bytes: usize }
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct RawTranscriptWork { pub height_visits: usize, pub seed_reads: usize, pub checkpoint_rehashes: usize,
    /// Additional capped transcript extraction work; construction is separate.
    pub metadata_reads: usize, pub geometry_intervals: usize, pub allocations: usize, pub capacity_bytes: usize,
    pub hashed_bytes: u128, pub sha256_compressions: u128 }
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RawIndexMemory { Compact(ScheduledCompactMemory), Persistent(BaselineMemory), Perfect(ScheduledPerfectMemory), SetChain(ScheduledSetChainMemory), CappedChain(ScheduledCappedMemory), Temporal(crate::TemporalMemory) }
impl RawIndexMemory { pub fn heap_bytes(self) -> usize { match self {
    Self::Compact(value) => value.heap_bytes(), Self::Persistent(value) => value.heap_bytes(), Self::Perfect(value) => value.heap_bytes(),
    Self::SetChain(value) => value.heap_bytes(),
    Self::CappedChain(value) => value.heap_bytes(),
    Self::Temporal(value) => value.heap_bytes(),
} } }
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RawLogMemory { pub index: RawIndexMemory, pub source_tree: usize, pub boundaries: usize,
    pub event_metadata: usize, pub record_descriptors: usize, pub record_payloads: usize }
impl RawLogMemory { pub fn heap_bytes(self) -> usize { self.index.heap_bytes() + self.source_tree + self.boundaries + self.event_metadata + self.record_descriptors + self.record_payloads } }

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RawIndexHistoryProof { Compact(CompactHistoryProof), Persistent(BaselineHistoryProof), Perfect(PerfectHistoryProof), SetChain(RawSetChainHistoryProof), CappedChain(RawCappedHistoryProof), Temporal(crate::TemporalHistoryProof) }
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RawSetChainHistoryProof { pub gap: SetGapProof, pub values: Vec<Occurrence> }
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RawCappedHistoryProof { pub query: CappedQueryProof, pub values: Vec<Occurrence> }
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RawIndexLatestProof { Compact(CompactSummaryProof), Persistent(BaselineLatestProof), Perfect(PerfectSummaryProof), SetChain(SetGapProof), CappedChain(CappedQueryProof), Temporal(crate::TemporalLatestProof) }
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RawIndexExtensionProof { Compact(SharedExtensionProof), Persistent(BaselineExtensionProof), Perfect(SharedExtensionProof), SetChain(SetOriginalExtensionProof), CappedChain(CappedExtensionProof), Temporal(Vec<Hash>) }
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RawHistoryProof { pub index: RawIndexHistoryProof, pub records: Vec<RawRecordResult> }
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RawLatestProof { pub index: RawIndexLatestProof, pub record: Option<RawRecordResult> }
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RawExtensionProof { pub source: Vec<Hash>, pub index: RawIndexExtensionProof }
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RawEventTranscript { pub seeds: Vec<BucketSeed>, pub checkpoint: Checkpoint }
/// Accepted Perfect disclosure at this exact Event tick, not search attempts.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RawPerfectEventTranscript { pub disclosure: Option<PerfectSeedRelease>, pub checkpoint: Checkpoint }

#[derive(Clone, Copy, Debug)]
struct Metadata { source: usize, ordinal: usize, incidence: bool }
#[derive(Clone, Copy, Debug)]
struct Boundary { source_root: Hash, index: Checkpoint }
struct Prepared { keys: Vec<Hash>, leaf: Hash, marker: Hash, work: RawAppendWork }
impl Prepared {
    fn new<M: ProjectionMapper>(context: RawLogContext, mapper: &M, marker: Hash, input: &[u8]) -> Result<Self, ProjectionError> {
        if mapper.id() != context.mapper_id { return Err(ProjectionError::MapperMismatch); }
        let bytes = input.len().checked_add(1).ok_or(ProjectionError::SizeOverflow)?;
        let labels = mapper.labels(input).map_err(ProjectionError::Mapping)?;
        let mut work = RawAppendWork { source_leaf_hash_bytes: bytes, mapper_output_labels: labels.len(), ..Default::default() };
        let mut keys = Vec::with_capacity(labels.len());
        for label in &labels {
            work.label_bytes = work.label_bytes.checked_add(label.len()).ok_or(ProjectionError::SizeOverflow)?;
            work.label_hash_bytes = work.label_hash_bytes.checked_add(label.len().checked_add(KEY_DOMAIN.len() + 32 + 8).ok_or(ProjectionError::SizeOverflow)?).ok_or(ProjectionError::SizeOverflow)?;
            let key = raw_log_key(&context.mapper_id, label); if key == marker { return Err(ProjectionError::ReservedKeyCollision); } keys.push(key);
        }
        keys.sort_unstable_by(|left, right| { work.key_comparisons += 1; left.cmp(right) }); keys.dedup();
        work.distinct_labels = keys.len(); work.events = keys.len().checked_add(1).ok_or(ProjectionError::SizeOverflow)?;
        work.event_hash_bytes = work.events.checked_mul(EVENT_DOMAIN.len() + 32 + 1 + 32 + 8 + 8 + 32).ok_or(ProjectionError::SizeOverflow)?;
        Ok(Self { keys, leaf: source_leaf_digest(input), marker, work })
    }
    fn events<'a>(&'a self, bound: &'a Hash, source: usize) -> impl Iterator<Item = (Event, Metadata)> + 'a {
        std::iter::once((encode_event(bound, 0, self.marker, source, self.keys.len(), self.leaf), Metadata { source, ordinal: self.keys.len(), incidence: false }))
            .chain(self.keys.iter().enumerate().map(move |(ordinal, &key)| (encode_event(bound, 1, key, source, ordinal, self.leaf), Metadata { source, ordinal, incidence: true })))
    }
}

#[path = "raw_index.rs"]
mod index;
use index::Index;
#[path = "raw_capped_work.rs"]
mod capped_work;
pub use capped_work::RawCappedWork;

fn initialize(context: RawLogContext, mapper_id: Hash) -> Result<(Hash, Hash, Index, RawLogCheckpoint, RawSetupWork), ProjectionError> {
    if mapper_id != context.mapper_id { return Err(ProjectionError::MapperMismatch); }
    let bound = context.projection_binding(); let marker = marker_key();
    let (index, profile_hashes) = Index::new(context, bound)?;
    let empty = RawLogCheckpoint { context, source_count: 0, source_root: Sha256::digest([]).into(), index: index.checkpoint(0)? };
    let work = RawSetupWork { projection_and_marker_hashes: 2, index_profile_hashes: profile_hashes,
        index_initial_hashes: index.hashes(), source_empty_hashes: 1 };
    Ok((bound, marker, index, empty, work))
}
fn append_source(source: &mut SourceArchive, input: &[u8], work: &mut RawAppendWork) -> Result<SourceCheckpoint, ProjectionError> {
    // Public source API performs a second raw-byte hash pass; both are charged.
    let (cp, source) = source.append(input)?;
    work.source_leaf_hash_bytes = work.source_leaf_hash_bytes.checked_add(source.leaf_hash_bytes).ok_or(ProjectionError::SizeOverflow)?;
    work.source_parent_hashes = source.parent_hashes; work.source_root_fold_hashes = source.root_fold_hashes;
    work.source_retained_nodes = source.retained_nodes; work.source_descriptor_bytes_bound = source.descriptor_bytes_bound;
    Ok(cp)
}

pub struct RawLogArchive<M> {
    context: RawLogContext, bound: Hash, marker: Hash, mapper: M, index: Index, source: SourceArchive,
    empty: RawLogCheckpoint, setup: RawSetupWork, boundaries: Segments<Boundary>, metadata: Segments<Metadata>,
    records: Segments<Vec<u8>>, failed: bool,
}
impl<M: ProjectionMapper> RawLogArchive<M> {
    pub fn new(context: RawLogContext, mapper: M) -> Result<Self, ProjectionError> {
        let (bound, marker, index, empty, setup) = initialize(context, mapper.id())?;
        Ok(Self { context, bound, marker, mapper, index, source: SourceArchive::new(), empty, setup,
            boundaries: Segments::default(), metadata: Segments::default(), records: Segments::default(), failed: false })
    }
    pub fn context(&self) -> RawLogContext { self.context }
    pub fn len(&self) -> usize { self.boundaries.len() }
    pub fn is_empty(&self) -> bool { self.len() == 0 }
    pub fn event_len(&self) -> usize { self.index.len() }
    pub fn setup_work(&self) -> RawSetupWork { self.setup }
    /// Backend's own construction ledger; setup profile hashes and all raw,
    /// transcript and later query work remain separately reported.
    pub fn index_construction_hashes(&self) -> usize { self.index.hashes() }
    /// Diagnostic cumulative Perfect work, including currently active jobs.
    /// Source/projection/signature work and the directory's bounded key search
    /// are separate. This getter is not part of append service.
    pub fn perfect_construction_work(&self) -> Option<crate::PerfectWork> {
        match &self.index { Index::Perfect(index) => Some(index.perfect_work()), _ => None }
    }
    pub fn set_chain_construction_work(&self) -> Option<(SetChainBuildWork, SetChainControlWork)> {
        match &self.index { Index::SetChain(index) => Some((index.work(), index.control_work())), _ => None }
    }
    pub fn capped_construction_work(&self) -> Option<(CappedArchiveWork, CappedControlWork)> {
        match &self.index { Index::CappedChain(index) => Some((index.work(), index.control_work())), _ => None }
    }
    pub fn checkpoint(&self, count: usize) -> Result<RawLogCheckpoint, ProjectionError> {
        // Temporal publication is immutable: a failed partial raw record cannot
        // invalidate any already published raw boundary. Appends stay poisoned.
        if self.failed && !matches!(self.context.profile, RawIndexProfile::Temporal { .. }) { return Err(ProjectionError::Failed); }
        if count == 0 { return Ok(self.empty); }
        let boundary = self.boundaries.get(count - 1).ok_or(ProjectionError::UnknownCheckpoint)?;
        Ok(RawLogCheckpoint { context: self.context, source_count: count, source_root: boundary.source_root, index: boundary.index })
    }
    pub fn memory(&self) -> RawLogMemory {
        RawLogMemory { index: self.index.memory(), source_tree: self.source.heap_bytes(), boundaries: self.boundaries.heap_bytes(),
            event_metadata: self.metadata.heap_bytes(), record_descriptors: self.records.heap_bytes(), record_payloads: self.records.iter().map(Vec::capacity).sum() }
    }
    pub fn append(&mut self, input: &[u8], mut sample: impl FnMut(Interval) -> BucketSeed) -> Result<RawAppendWork, ProjectionError> {
        if self.failed { return Err(ProjectionError::Failed); }
        if matches!(self.context.profile, RawIndexProfile::Perfect { .. } | RawIndexProfile::SetChain { .. } | RawIndexProfile::CappedChain { .. } | RawIndexProfile::Temporal { .. }) { return Err(ProjectionError::IndexProfileMismatch); }
        self.append_with(input, |index, event, work| index.append(event, &mut sample, work))
    }
    pub fn append_perfect(&mut self, input: &[u8], mut sample: impl FnMut(Interval, usize) -> Option<Hash>) -> Result<RawAppendWork, ProjectionError> {
        if self.failed { return Err(ProjectionError::Failed); }
        if !matches!(self.context.profile, RawIndexProfile::Perfect { .. }) { return Err(ProjectionError::IndexProfileMismatch); }
        self.append_with(input, |index, event, work| index.append_perfect(event, &mut sample, work))
    }
    pub fn append_set_chain(&mut self, input: &[u8], mut sample: impl FnMut(Interval, usize) -> Option<Hash>) -> Result<RawAppendWork, ProjectionError> {
        if self.failed { return Err(ProjectionError::Failed); }
        if !matches!(self.context.profile, RawIndexProfile::SetChain { .. }) { return Err(ProjectionError::IndexProfileMismatch); }
        self.append_with(input, |index, event, work| index.append_set_chain(event, &mut sample, work))
    }
    pub fn append_capped(&mut self, input: &[u8], mut sample: impl FnMut(Interval, usize) -> Option<Hash>) -> Result<RawAppendWork, ProjectionError> {
        if self.failed { return Err(ProjectionError::Failed); }
        if !matches!(self.context.profile, RawIndexProfile::CappedChain { .. }) { return Err(ProjectionError::IndexProfileMismatch); }
        self.append_with(input, |index, event, work| index.append_capped(event, &mut sample, work))
    }
    fn append_with(&mut self, input: &[u8], mut append: impl FnMut(&mut Index, Event, &mut RawAppendWork) -> Result<(), ProjectionError>)
        -> Result<RawAppendWork, ProjectionError>
    {
        if self.failed { return Err(ProjectionError::Failed); }
        self.len().checked_add(1).ok_or(ProjectionError::SizeOverflow)?;
        let prepared = Prepared::new(self.context, &self.mapper, self.marker, input)?;
        let target = self.index.len().checked_add(prepared.work.events).ok_or(ProjectionError::SizeOverflow)?;
        let position = self.len(); let mut work = prepared.work; self.failed = true;
        for (event, metadata) in prepared.events(&self.bound, position) {
            append(&mut self.index, event, &mut work)?; work.storage += self.metadata.push(metadata)?;
        }
        if self.index.len() != target { return Err(ProjectionError::InvalidEvent); }
        let index = self.index.checkpoint(target)?; let source = append_source(&mut self.source, input, &mut work)?;
        work.retained_record_bytes = input.len(); work.storage += self.records.push(input.to_vec())?;
        work.storage += self.boundaries.push(Boundary { source_root: source.root, index })?;
        self.failed = false; Ok(work)
    }
    fn raw_at(&self, position: usize) -> Result<RawRecordResult, ProjectionError> {
        let meta = self.metadata.get(position).filter(|entry| entry.incidence).ok_or(ProjectionError::InvalidEvent)?;
        let bytes = self.records.get(meta.source).ok_or(ProjectionError::InvalidEvent)?;
        Ok(RawRecordResult { position: meta.source, ordinal: meta.ordinal, leaf_input: bytes.clone() })
    }
    fn key(&self, label: &[u8]) -> Result<Hash, ProjectionError> {
        let key = raw_log_key(&self.context.mapper_id, label);
        if key == self.marker { Err(ProjectionError::ReservedKeyCollision) } else { Ok(key) }
    }
    pub fn prove_history(&self, count: usize, label: &[u8]) -> Result<(RawHistoryProof, RawQueryWork), ProjectionError> {
        let cp = self.checkpoint(count)?; let key = self.key(label)?; let mut records = Vec::new();
        let (index, mut work) = self.index.history(cp.index.count, &key, |position| { records.push(self.raw_at(position)?); Ok(()) })?;
        work.metadata_lookups = records.len(); work.returned_bytes = records.iter().map(|record| record.leaf_input.len()).sum();
        Ok((RawHistoryProof { index, records }, work))
    }
    pub fn prove_latest(&self, count: usize, label: &[u8]) -> Result<(RawLatestProof, RawQueryWork), ProjectionError> {
        let cp = self.checkpoint(count)?; let key = self.key(label)?;
        let (index, last, mut work) = self.index.latest(cp.index.count, &key)?;
        let record = last.map(|position| self.raw_at(position)).transpose()?;
        work.metadata_lookups = usize::from(record.is_some()); work.returned_bytes = record.as_ref().map_or(0, |record| record.leaf_input.len());
        Ok((RawLatestProof { index, record }, work))
    }
    pub fn prove_suffix_absence(&self, count: usize, label: &[u8], start: usize) -> Result<(RawLatestProof, RawQueryWork), ProjectionError> {
        if start > count { return Err(ProjectionError::InvalidRange); }
        let result = self.prove_latest(count, label)?;
        if result.0.record.as_ref().is_some_and(|record| record.position >= start) { return Err(ArchiveError::NotAbsent.into()); }
        Ok(result)
    }
    pub fn prove_source(&self, count: usize, position: usize) -> Result<GeneratedSourceProof, ProjectionError> {
        self.checkpoint(count)?; Ok(self.source.prove_inclusion(count, position)?)
    }
    pub fn prove_extension(&self, old: usize, new: usize) -> Result<RawExtensionProof, ProjectionError> {
        let a = self.checkpoint(old)?; let b = self.checkpoint(new)?;
        Ok(RawExtensionProof { source: self.source.prove_consistency(old, new)?.hashes, index: self.index.extension(a.index.count, b.index.count)? })
    }
    pub fn transcript(&self, count: usize) -> Result<(Vec<RawEventTranscript>, RawTranscriptWork), ProjectionError> {
        if matches!(self.context.profile, RawIndexProfile::Perfect { .. } | RawIndexProfile::SetChain { .. } | RawIndexProfile::CappedChain { .. } | RawIndexProfile::Temporal { .. }) { return Err(ProjectionError::IndexProfileMismatch); }
        let current = self.checkpoint(count)?; if count == 0 { return Ok((Vec::new(), RawTranscriptWork::default())); }
        let prior = self.checkpoint(count - 1)?; let mut entries = Vec::new(); let mut work = RawTranscriptWork::default();
        for tick in prior.index.count + 1..=current.index.count {
            let (entry, step) = self.index.transcript(tick)?; entries.push(entry);
            work.height_visits += step.height_visits; work.seed_reads += step.seed_reads; work.checkpoint_rehashes += step.checkpoint_rehashes;
        }
        Ok((entries, work))
    }
    pub fn perfect_transcript(&self, count: usize) -> Result<(Vec<RawPerfectEventTranscript>, RawTranscriptWork), ProjectionError> {
        if !matches!(self.context.profile, RawIndexProfile::Perfect { .. }) { return Err(ProjectionError::IndexProfileMismatch); }
        let current = self.checkpoint(count)?; if count == 0 { return Ok((Vec::new(), RawTranscriptWork::default())); }
        let prior = self.checkpoint(count - 1)?; let mut entries = Vec::new(); let mut work = RawTranscriptWork::default();
        for tick in prior.index.count + 1..=current.index.count {
            let (entry, step) = self.index.perfect_transcript(tick)?; entries.push(entry);
            work.seed_reads += step.seed_reads;
        }
        Ok((entries, work))
    }
    pub fn set_chain_transcript(&self, count: usize) -> Result<(Vec<SetChainScheduledAppend>, RawTranscriptWork), ProjectionError> {
        if !matches!(self.context.profile, RawIndexProfile::SetChain { .. }) { return Err(ProjectionError::IndexProfileMismatch); }
        let current = self.checkpoint(count)?; if count == 0 { return Ok((Vec::new(), RawTranscriptWork::default())); }
        let prior = self.checkpoint(count - 1)?; let mut entries = Vec::new(); let mut work = RawTranscriptWork::default();
        for tick in prior.index.count + 1..=current.index.count {
            let (entry, step) = self.index.set_chain_transcript(tick)?; entries.push(entry);
            work.seed_reads += step.seed_reads;
        }
        Ok((entries, work))
    }
    pub fn capped_transcript(&self, count: usize) -> Result<(Vec<CappedScheduledAppend>, RawTranscriptWork), ProjectionError> {
        if !matches!(self.context.profile, RawIndexProfile::CappedChain { .. }) { return Err(ProjectionError::IndexProfileMismatch); }
        let current = self.checkpoint(count)?; if count == 0 { return Ok((Vec::new(), RawTranscriptWork::default())); }
        let prior = self.checkpoint(count - 1)?; let mut entries = Vec::with_capacity(current.index.count - prior.index.count); let mut work = RawTranscriptWork::default();
        for tick in prior.index.count + 1..=current.index.count {
            let (entry, step) = self.index.capped_transcript(tick)?; entries.push(entry);
            work.seed_reads += step.seed_reads; work.checkpoint_rehashes += step.checkpoint_rehashes;
            work.metadata_reads += step.metadata_reads; work.geometry_intervals += step.geometry_intervals;
            work.allocations += step.allocations; work.capacity_bytes += step.capacity_bytes;
            work.hashed_bytes += step.hashed_bytes; work.sha256_compressions += step.sha256_compressions;
        }
        // Also charge the outer per-record vector, independently of seed vectors.
        work.allocations += usize::from(entries.capacity() > 0);
        work.capacity_bytes += entries.capacity() * std::mem::size_of::<CappedScheduledAppend>();
        Ok((entries, work))
    }
}

fn verify_raw(bound: &Hash, cp: RawLogCheckpoint, key: Hash, digest: Hash, raw: &RawRecordResult) -> bool {
    raw.position < cp.source_count && raw.ordinal < cp.index.count
        && encode_event(bound, 1, key, raw.position, raw.ordinal, source_leaf_digest(&raw.leaf_input)).record == digest
}
pub fn verify_raw_history<'a>(context: RawLogContext, cp: RawLogCheckpoint, label: &[u8], proof: &'a RawHistoryProof) -> Option<&'a [RawRecordResult]> {
    if !valid_shape(context, cp) { return None; }
    let bound = context.projection_binding(); let key = raw_log_key(&context.mapper_id, label); if key == marker_key() { return None; }
    let events = index::verify_history(context, bound, cp.index, &key, &proof.index)?;
    if events.len() != proof.records.len() { return None; }
    let mut previous = None;
    for (event, raw) in events.iter().zip(&proof.records) {
        if previous.is_some_and(|position| position >= raw.position) || !verify_raw(&bound, cp, key, event.record, raw) { return None; }
        previous = Some(raw.position);
    }
    Some(&proof.records)
}
pub fn verify_raw_latest<'a>(context: RawLogContext, cp: RawLogCheckpoint, label: &[u8], proof: &'a RawLatestProof) -> Option<Option<&'a RawRecordResult>> {
    if !valid_shape(context, cp) { return None; }
    let bound = context.projection_binding(); let key = raw_log_key(&context.mapper_id, label); if key == marker_key() { return None; }
    match (index::verify_latest(context, bound, cp.index, &key, &proof.index)?, &proof.record) {
        (None, None) => Some(None),
        (Some(event), Some(raw)) if verify_raw(&bound, cp, key, event.record, raw) => Some(Some(raw)),
        _ => None,
    }
}
pub fn verify_raw_suffix_absence(context: RawLogContext, cp: RawLogCheckpoint, label: &[u8], start: usize, proof: &RawLatestProof) -> bool {
    start <= cp.source_count && verify_raw_latest(context, cp, label, proof).is_some_and(|last| last.is_none_or(|record| record.position < start))
}
pub fn verify_raw_extension(context: RawLogContext, old: RawLogCheckpoint, new: RawLogCheckpoint, proof: &RawExtensionProof) -> bool {
    valid_shape(context, old) && valid_shape(context, new) && old.source_count <= new.source_count
        && new.index.count.checked_sub(old.index.count).is_some_and(|delta| delta >= new.source_count - old.source_count)
        && (old.source_count != new.source_count || old == new)
        && verify_source_consistency(&old.source(), &new.source(), &proof.source)
        && index::verify_extension(context, context.projection_binding(), old.index, new.index, &proof.index)
}

#[path = "raw_temporal.rs"]
mod temporal;
pub use temporal::{RawTemporalEventTranscript, RawTemporalAudit, RawTemporalAuditMemory, RawTemporalAuditWork};

#[path = "raw_audit.rs"]
mod audit;
pub use audit::{RawAuditReplica, RawAuditMemory};

#[path = "raw_streaming_audit.rs"]
mod streaming_audit;
pub use streaming_audit::{RawStreamingPersistentAudit, RawStreamingAuditMemory, RawStreamingAuditWork, SourceFrontierWork};
#[path = "raw_streaming_compact.rs"]
mod streaming_compact;
pub use streaming_compact::{RawStreamingCompactAudit, RawStreamingCompactMemory, RawStreamingCompactWork};
#[path = "raw_streaming_perfect.rs"]
mod streaming_perfect;
pub use streaming_perfect::{RawStreamingPerfectAudit, RawStreamingPerfectMemory, RawStreamingPerfectWork};
#[path = "raw_streaming_set_chain.rs"]
mod streaming_set_chain;
pub use streaming_set_chain::{RawStreamingSetChainAudit, RawStreamingSetChainMemory, RawStreamingSetChainWork};
#[path = "raw_streaming_capped.rs"]
mod streaming_capped;
pub use streaming_capped::{RawStreamingCappedAudit, RawStreamingCappedMemory, RawStreamingCappedWork};

#[cfg(test)]
#[path = "raw_log_tests.rs"]
mod tests;
#[cfg(test)]
#[path = "raw_perfect_tests.rs"]
mod perfect_tests;
#[cfg(test)]
#[path = "raw_set_chain_tests.rs"]
mod set_chain_tests;

#[cfg(test)]
#[path = "raw_capped_tests.rs"]
mod capped_tests;
