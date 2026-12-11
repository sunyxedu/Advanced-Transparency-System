//! Authenticated packed unary counters for a proposed historical log relation.
//! Eager and scheduled proofs require authenticated, fully audited roots.
//! The scheduler bounds model work. The raw-source adapter pins a deterministic
//! mapper; no CT parser, durable auditor, seed RNG, production latency bound or
//! post-quantum parameter claim is supplied.

use sha2::{Digest, Sha256};

mod buckets;
pub use buckets::{BucketSeed, bucket_count};
mod groups;
pub use groups::{Group, GroupError, GroupWork, Interval, Occurrence, join_groups, singleton_group, summarize_group};
mod protocol;
mod directory;
pub use directory::DirectoryWork;
mod segments;
pub use segments::SegmentWork;
mod node_slots;
mod implicit_inverse;
mod representatives;
mod shared_seed_bits;
mod temporal_geometry;
pub use temporal_geometry::{TemporalKind, TemporalRef, temporal_birth_count, temporal_births, temporal_cover};
mod temporal;
pub use temporal::{TemporalContext, TemporalError, TemporalRecord, TemporalSourceProof, TemporalTableProof,
    TemporalExclusion, TemporalLatestProof, TemporalHistoryProof, TemporalWork, TemporalQueryWork,
    TemporalMemory, TemporalArchive, TemporalAudit, verify_temporal_source, verify_temporal_latest,
    verify_temporal_history, verify_temporal_extension};
mod shared_seed;
pub use shared_seed::{SharedSeedCoefficient, SharedSeedEntry, SharedSeedError, SharedSeedWork,
    SharedSeedFailure, SharedSeedDraw, SharedSeedLimits, SharedSeedRoot, SharedSeedDescriptor,
    SharedSeedRecipe, SharedSeedSecondaryProof, SharedSeedEvaluationProof, SharedSeedMemory,
    SharedSeedTable, SharedSeedBitRoot, SharedSeedBitProof, SharedSeedHashWork,
    shared_seed_hash, replay_shared_seed, verify_shared_seed_evaluation, verify_shared_seed_collision};
mod packed_set;
mod set_run;
mod set_chain_protocol;
mod capped_chain;
mod capped_chain_archive;
pub use capped_chain_archive::{CappedChainArchive, CappedArchiveError, CappedArchiveAppend,
    CappedChronologyWork, CappedArchiveWork, CappedArchiveMemory, CappedArchiveQueryWork,
    CappedChainAudit, CappedAuditWork, CappedAuditMemory};
pub use capped_chain_archive::{ScheduledCappedChainArchive, ScheduledCappedChainAudit, CappedScheduledAppend,
    CappedControlWork, CappedControlMemory, ScheduledCappedMemory, ScheduledCappedAuditMemory};
pub use capped_chain::{CappedChainContext, CappedBranch, CappedStep, CappedSourceProof,
    capped_chain_branch, verify_capped_chain_path, CappedGapSibling, CappedGapStep, CappedGapAnchor,
    CappedGapProof, CappedOriginalSourceProof, CappedEndpoint, CappedClaim, CappedQueryProof, CappedSourceQuery,
    verify_capped_gap_latest, verify_capped_range_absence, verify_capped_original_source,
    verify_capped_latest, verify_capped_history, verify_capped_suffix_absence, verify_capped_source,
    CappedOriginalExtensionProof, CappedExtensionWork, CappedExtensionProof,
    verify_capped_original_extension, verify_capped_original_extension_with_work, verify_capped_extension};
mod head_snapshot;
mod head_capture;
mod head_epochs;
pub use head_epochs::{HeadEpochError, HeadEpochFrame, HeadEpochAppend, HeadEpochHashWork,
    HeadEpochProducer, HeadEpochProducerWork, HeadEpochProducerMemory, HeadEpochLookupWork,
    HeadEpochAudit, HeadEpochAuditWork, HeadEpochAuditMemory};
pub use head_capture::{HeadCapture, HeadCaptureError, HeadCaptureWork, HeadCaptureLookupWork,
    HeadCaptureMemory, CapturedHead};
pub use head_snapshot::{HeadSnapshotError, HeadSnapshotHashWork, HeadSnapshotRoot, HeadSnapshotOpening,
    HeadSnapshotProof, HeadSnapshotQueryWork, HeadSnapshotBuilder, HeadSnapshotBuildWork,
    HeadSnapshotMode, HeadSnapshotProduct, HeadSnapshotMemory, HeadSnapshot,
    HeadSnapshotStore, HeadSnapshotStoreWork, HeadSnapshotStoreMemory,
    set_chain_stage_context, set_chain_stage_event, verify_set_chain_stage_head,
    verify_head_snapshot, verify_head_snapshot_with_work, verify_head_snapshot_history,
    verify_head_snapshot_suffix_absence};
mod set_chain_archive;
mod set_chain_schedule;
pub use set_chain_schedule::{SetChainSchedule, SetChainServiceWindow};
pub use set_chain_archive::{SetChainArchive, SetChainArchiveError, SetChainAppend, SetChainSeed,
    SetChainBuildWork, SetChainIntervalWork, SetChainQueryWork, SetChainArchiveMemory,
    SetChainAudit, SetChainAuditMemory, SetChainAuditWork};
pub use set_chain_archive::{ScheduledSetChainArchive, ScheduledSetChainAudit, SetChainScheduledAppend,
    SetChainControlWork, SetChainControlMemory, ScheduledSetChainMemory, ScheduledSetChainAuditMemory};
mod set_chain_extension;
pub use set_chain_extension::{SetOriginalExtensionProof, SetExtensionWork, verify_set_chain_original_extension,
    verify_set_chain_original_extension_with_work};
mod set_chain_gap;
pub use set_chain_gap::{SetGapSibling, SetGapStep, SetGapAnchor, SetGapProof, SetOriginalSourceProof,
    verify_set_chain_gap_latest, verify_set_chain_gap_history, verify_set_chain_gap_suffix_absence, verify_set_chain_original_source};
mod set_chain_folds;
pub use set_chain_folds::{SetFoldError, SetReadyRange, SetFoldSuffix, SetFoldMode, SetFoldWork,
    SetFoldQueryWork, SetFoldMemory, SetFoldPublisher, set_chain_ready_at, set_chain_anchor_interval,
    set_chain_checkpoint, verify_set_chain_fold_suffix};
mod set_interval;
pub use set_interval::{SetIntervalError, SetIntervalMemory, SetIntervalTable, SetIntervalLookup,
    SetIntervalQueryWork, SetIntervalProduct, SetIntervalStage, SetIntervalWork, SetIntervalJob};
#[cfg(test)]
pub(crate) mod set_chain_oracle;
pub use set_chain_protocol::{SetChainContext, SetChainHead, SetChainLeaf, SetChainStep,
    SetChainSourceProof, SetChainOwner, SetChainExclusion, set_chain_branch,
    verify_set_chain_path, verify_set_chain_source, verify_set_chain_values, verify_set_chain_exclusion};
pub use set_run::{SetRun, SetRunEntry, SetRunPositions, SetRunError, SetRunMemory, SetRunBuilder, SetRunStage, SetRunWork};
pub use packed_set::{PackedSetError, PackedSetRoot, PackedSetBlockProof, PackedSetOpening,
    PackedSetSlot, PackedSetMemory, PackedSetTable, PackedSetJob, PackedSetMode,
    PackedSetProduct, PackedSetStage, PackedSetWork, verify_packed_set_slot, verify_packed_set_collision};
pub use representatives::{RepresentativeBuilder, RepresentativeError, RepresentativeIndex,
    RepresentativeMemory, RepresentativeStage, RepresentativeWork};
pub use implicit_inverse::{ImplicitInverseIndex, InverseIndexError, InverseBuildWork,
    InverseQueryWork, InverseIndexMemory, ImplicitInverseBuilder, InverseBuildStage, InverseJobWork};
mod perfect_slots;
pub use perfect_slots::{PerfectSlotError, PerfectSlotBuildWork, PerfectSlotRoot, PerfectSlotOpening,
    PerfectSlotValue, PerfectSlotMemory, PerfectSlotTable, PerfectSlotRootWork,
    PerfectSlotJob, PerfectSlotJobWork, PerfectSlotMode, PerfectSlotProduct, PerfectSlotStage,
    verify_perfect_slot, verify_perfect_slot_collision};
mod perfect_protocol;
#[cfg(test)]
pub(crate) mod perfect_oracle;
pub use perfect_protocol::{PerfectContext, PerfectHeader, PerfectLargeOpening, PerfectTailProof,
    PerfectBirth, PerfectGroupCertificate, PerfectClaim, PerfectOccupant, PerfectQueryProof,
    PerfectHistoryProof, PerfectSummaryProof, PerfectAnswer, verify_perfect_batch,
    verify_perfect_history, verify_perfect_summary, verify_perfect_latest, verify_perfect_suffix_absence,
    verify_perfect_source, verify_perfect_extension};
mod perfect_archive;
pub use perfect_archive::{PerfectArchive, PerfectArchiveError, PerfectWork, PerfectQueryWork, PerfectMemory, ScheduledPerfectArchive, ScheduledPerfectMemory};
mod perfect_replay;
pub use perfect_replay::{StreamingPerfectAudit, PerfectAuditError, PerfectAuditWork, PerfectAuditMemory, ScheduledPerfectAudit, ScheduledPerfectAuditMemory};
mod perfect_schedule;
pub use perfect_schedule::{ScheduledPerfectContext, PerfectServiceWindow, PerfectSeedRelease, PerfectScheduledAppendWork};
mod perfect_scheduled_verify;
pub use perfect_scheduled_verify::{verify_scheduled_perfect_history, verify_scheduled_perfect_summary,
    verify_scheduled_perfect_latest, verify_scheduled_perfect_suffix_absence, verify_scheduled_perfect_source, verify_scheduled_perfect_extension};
mod archive;
pub use archive::{ArchiveError, ArchiveMemory, ArchiveWork, EagerArchive, QueryWork};
mod chronology;
pub use chronology::{ExtensionProof, IntervalProof, SourceProof, range_cover, verify_extension, verify_interval, verify_source};
mod latest;
pub use latest::{LatestProof, LatestRecordProof, LatestWork, PositionedEvent, verify_latest, verify_suffix_absence};
mod replay;
pub use replay::{ReplayError, ReplayMemory, SemanticReplay};
mod counter_build;
pub use counter_build::{CounterBuildError, CounterBuilder, CounterBuildStage, CounterBuildWork};
mod interval_build;
pub use interval_build::{INTERVAL_STEP_FACTOR, IntervalBuildStage, IntervalBuildWork};
mod schedule_geometry;
pub use schedule_geometry::{PublicationWork, ReadyCheckpointCache, ScheduledContext, scheduled_checkpoint};
mod scheduled;
pub use scheduled::{ScheduledAppendWork, ScheduledArchive, ScheduledMemory, SchedulerWork};
mod scheduled_verify;
pub use scheduled_verify::{verify_scheduled_extension, verify_scheduled_history, verify_scheduled_interval,
    verify_scheduled_latest, verify_scheduled_source, verify_scheduled_suffix_absence, verify_scheduled_summary};
mod scheduled_replay;
pub use scheduled_replay::{ScheduledReplayMemory, ScheduledSemanticReplay};
mod projection;
pub use projection::{MappingError, ProjectionMapper, ProjectionContext, ProjectionCheckpoint,
    ProjectionError, ProjectionArchive, ProjectionReplay, ProjectionAuditReplica, ProjectionAppendWork, ProjectionMemory,
    ProjectionHistoryProof, ProjectionHistoryWork, ProjectionLatestProof, ProjectionExtensionProof,
    ProjectionEventTranscript, RawRecordResult, projection_key, source_leaf_digest,
    verify_projection_history, verify_projection_latest, verify_projection_suffix_absence,
    verify_projection_extension};
mod certification;
mod raw_log;
pub use raw_log::{RawIndexProfile, RawLogContext, RawLogCheckpoint, RawSetupWork, RawAppendWork,
    RawIndexQueryWork, RawQueryWork, RawTranscriptWork, RawIndexMemory, RawLogMemory,
    RawIndexHistoryProof, RawIndexLatestProof, RawIndexExtensionProof, RawHistoryProof, RawLatestProof,
    RawTemporalEventTranscript, RawTemporalAudit, RawTemporalAuditMemory, RawTemporalAuditWork,
    RawExtensionProof, RawEventTranscript, RawPerfectEventTranscript, RawLogArchive, RawAuditReplica, RawAuditMemory,
    RawStreamingPersistentAudit, RawStreamingAuditMemory, RawStreamingAuditWork, SourceFrontierWork,
    RawStreamingCompactAudit, RawStreamingCompactMemory, RawStreamingCompactWork,
    RawStreamingPerfectAudit, RawStreamingPerfectMemory, RawStreamingPerfectWork,
    RawStreamingSetChainAudit, RawStreamingSetChainMemory, RawStreamingSetChainWork, RawSetChainHistoryProof,
    RawStreamingCappedAudit, RawStreamingCappedMemory, RawStreamingCappedWork, RawCappedHistoryProof, RawCappedWork,
    raw_log_key, verify_raw_history, verify_raw_latest, verify_raw_suffix_absence, verify_raw_extension};
mod raw_certification;
pub use raw_certification::{RawReplayPolicy, RawReplayCertificate, CertifiedRawLog,
    RawSigningSession, RawStreamingSigningSession, RawStreamingCompactSigningSession, RawStreamingPerfectSigningSession,
    RawStreamingSetChainSigningSession, RawStreamingCappedSigningSession, RawTemporalSigningSession, sign_raw_source};
mod raw_wire;
pub use raw_wire::{RawWireMessage, WireError, encode_raw_message, decode_raw_message};
pub use certification::{CertificateWork, CertificationError, CertifiedProjection, ReplayAttestation,
    ReplayCertificate, ReplayPolicy, ReplayPublicKey, ReplaySigningKey, ReplaySigningSession,
    REPLAY_PUBLIC_KEY_BYTES, REPLAY_SIGNATURE_BYTES, sign_native_source};
mod persistent_map;
pub use persistent_map::{HistoryValue, MapStep, MapProof, MapHistoryProof, MapAppendWork, MapWork,
    MapQueryWork, MapMemory, PersistentHistoryMap, CurrentMapAppendWork, CurrentMapMemory, verify_map, verify_map_history,
    verify_map_latest, verify_map_suffix_absence, MapTransitionWork, verify_map_transition};
mod baseline_archive;
pub use baseline_archive::{PersistentHistoryArchive, BaselineAppendWork, BaselineMemory,
    StreamingPersistentArchive, StreamingBaselineAppendWork, StreamingBaselineMemory,
    BaselineChronicleAppendWork, BaselineChronicleWork, BaselineChronicleMemory,
    BaselineChroniclePath, BaselineHistoryProof, BaselineLatestProof, BaselineSourceProof,
    BaselineExtensionProof, verify_baseline_history, verify_baseline_latest,
    verify_baseline_suffix_absence, verify_baseline_source, verify_baseline_extension};
mod shared_chronology;
pub use shared_chronology::{SharedContext, SharedLabel, SharedStep, SharedIntervalProof,
    SharedSourceProof, SharedExtensionProof, SharedDenseBirth, SharedDenseCertificate,
    shared_leaf, shared_branch, shared_checkpoint, verify_shared_path, verify_shared_interval,
    verify_shared_source, verify_shared_extension, verify_shared_single_key_summary,
    verify_shared_dense_summary, verify_shared_dense_history};
mod wide_counter;
pub use wide_counter::{RankDigest, WideCounterRoot, WideCounterTree, WideBuildWork,
    WideCounterBuilder, WideCounterBuildStage, WideCounterJobWork,
    WideCounterRootBuilder, WideCounterRootStage, WideCounterRootWork,
    WideSelectProof, WideCounterProof, verify_wide_select, verify_wide_counter};
mod small_catalog;
pub use small_catalog::{SmallCatalogContext, SmallCatalogEntry, SmallCatalogOpening, SmallGroupCertificate,
    small_catalog_digest, small_catalog_root, verify_small_catalog, verify_small_history,
    verify_small_group, verify_small_group_history};
mod compact_protocol;
pub use compact_protocol::{CompactContext, CompactHeader, CompactLargeOpening, CompactTailProof,
    CompactBirth, CompactGroupCertificate, CompactClaim, CompactQueryProof, CompactHistoryProof,
    CompactSummaryProof, CompactAnswer, verify_compact_batch, verify_compact_history,
    verify_compact_summary, verify_compact_latest, verify_compact_suffix_absence,
    verify_compact_source, verify_compact_extension};
mod compact_archive;
mod compact_root_build;
pub use compact_root_build::{CompactRootIntervalBuilder, CompactRootProduct, CompactRootStage};
mod compact_streaming;
pub use compact_streaming::{StreamingCompactArchive, StreamingCompactAppendWork, StreamingCompactMemory};
#[cfg(test)]
pub(crate) mod compact_oracle;
#[cfg(test)]
pub(crate) mod raw_test_oracle;
pub use compact_archive::{CompactArchive, CompactWork, CompactQueryWork, CompactMemory,
    COMPACT_INTERVAL_STEP_FACTOR, CompactIntervalStage, ScheduledCompactContext, ScheduledCompactArchive,
    ScheduledCompactMemory, verify_scheduled_compact_history, verify_scheduled_compact_summary,
    verify_scheduled_compact_latest, verify_scheduled_compact_suffix_absence,
    verify_scheduled_compact_source, verify_scheduled_compact_extension};
pub use protocol::{BatchEntry, BatchProof, BirthProof, Checkpoint, ChronicleStep, Event, GroupCertificate,
    Header, HistoryProof, QueryProof, SummaryAnswer, SummaryProof, branch_root, checkpoint, cover,
    verify_batch, verify_chronicle, verify_history, verify_summary};

pub type Hash = [u8; 32];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Summary {
    pub bit_len: usize,
    pub ones: usize,
    pub hash: Hash,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CounterRoot {
    pub block_bits: u32,
    pub summary: Summary,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SelectProof {
    pub leaf_index: usize,
    pub block: u64,
    /// Bottom-up siblings. Directions and lengths follow canonical block ranges.
    pub siblings: Vec<Summary>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CounterProof {
    pub start: SelectProof,
    pub end: SelectProof,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error { InvalidBlockWidth, SizeOverflow, OutsideCounter, OutsideSelect }

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct BuildWork {
    pub counters: usize,
    pub initialized_words: usize,
    pub marker_writes: usize,
    pub leaf_hashes: usize,
    pub branch_hashes: usize,
}

fn integer(hash: &mut Sha256, value: usize) { hash.update((value as u64).to_be_bytes()); }

fn leaf_hash(bit_len: usize, block: u64) -> Summary {
    let ones = block.count_ones() as usize;
    let mut hash = Sha256::new();
    hash.update(b"ats-counter/leaf/v1\0");
    integer(&mut hash, bit_len);
    integer(&mut hash, ones);
    hash.update(block.to_le_bytes());
    Summary { bit_len, ones, hash: hash.finalize().into() }
}

fn parent(left: Summary, right: Summary) -> Option<Summary> {
    let bit_len = left.bit_len.checked_add(right.bit_len)?;
    let ones = left.ones.checked_add(right.ones)?;
    if left.ones > left.bit_len || right.ones > right.bit_len { return None; }
    let mut hash = Sha256::new();
    hash.update(b"ats-counter/branch/v1\0");
    for child in [left, right] {
        integer(&mut hash, child.bit_len);
        integer(&mut hash, child.ones);
        hash.update(child.hash);
    }
    Some(Summary { bit_len, ones, hash: hash.finalize().into() })
}

fn selected_bit(mut block: u64, ordinal: usize) -> Option<usize> {
    if ordinal >= block.count_ones() as usize { return None; }
    // At most 63 iterations for the native word, independent of array length.
    for _ in 0..ordinal { block &= block - 1; }
    Some(block.trailing_zeros() as usize)
}

impl CounterRoot {
    fn blocks(self) -> Option<usize> {
        if !(1..=64).contains(&self.block_bits) || self.summary.bit_len == 0
            || self.summary.ones == 0 || self.summary.ones > self.summary.bit_len { return None; }
        Some(self.summary.bit_len.div_ceil(self.block_bits as usize))
    }

    pub fn counters(self) -> Option<usize> { self.blocks()?; self.summary.ones.checked_sub(1) }
    pub fn total(self) -> Option<usize> { self.blocks()?; self.summary.bit_len.checked_sub(self.summary.ones) }

    fn range_bits(self, lo: usize, hi: usize) -> Option<usize> {
        let width = self.block_bits as usize;
        let start = lo.checked_mul(width)?;
        // The final block may end at usize::MAX without hi*width fitting usize.
        let end = if hi == self.blocks()? { self.summary.bit_len } else { hi.checked_mul(width)? };
        end.checked_sub(start)
    }
}

/// Complete postorder tree; counter values and a select directory are not retained.
/// Building is synchronous. Its O(counter_count + packed_words) work is not a
/// claim of bounded append latency for the eventual log controller.
#[derive(Clone, Debug)]
pub struct CounterTree {
    root: CounterRoot,
    blocks: Vec<u64>,
    nodes: Vec<Summary>,
    work: BuildWork,
}

impl CounterTree {
    pub fn build(counters: &[usize], block_bits: u32) -> Result<Self, Error> {
        if !(1..=64).contains(&block_bits) { return Err(Error::InvalidBlockWidth); }
        let ones = counters.len().checked_add(1).ok_or(Error::SizeOverflow)?;
        let total = counters.iter().try_fold(0usize, |sum, &value| sum.checked_add(value)).ok_or(Error::SizeOverflow)?;
        let bit_len = total.checked_add(ones).ok_or(Error::SizeOverflow)?;
        let words = bit_len.div_ceil(block_bits as usize);
        let nodes = words.checked_mul(2).and_then(|v| v.checked_sub(1)).ok_or(Error::SizeOverflow)?;
        words.checked_mul(std::mem::size_of::<u64>()).filter(|&bytes| bytes <= isize::MAX as usize).ok_or(Error::SizeOverflow)?;
        nodes.checked_mul(std::mem::size_of::<Summary>()).filter(|&bytes| bytes <= isize::MAX as usize).ok_or(Error::SizeOverflow)?;
        let mut result = Self { root: CounterRoot { block_bits, summary: Summary { bit_len, ones, hash: [0; 32] } },
            blocks: vec![0; words], nodes: Vec::with_capacity(nodes),
            work: BuildWork { counters: counters.len(), initialized_words: words, marker_writes: ones, ..Default::default() } };
        let mut position = 0;
        for value in counters.iter().copied().chain(std::iter::once(0)) {
            result.blocks[position / block_bits as usize] |= 1 << (position % block_bits as usize);
            if position + 1 == bit_len { break; }
            position += value + 1;
        }
        assert_eq!(position + 1, bit_len);
        let root = result.build_range(0, words);
        assert_eq!(root + 1, nodes);
        assert_eq!(result.nodes[root].bit_len, bit_len);
        assert_eq!(result.nodes[root].ones, ones);
        result.root.summary = result.nodes[root];
        Ok(result)
    }

    fn build_range(&mut self, lo: usize, hi: usize) -> usize {
        let summary = if hi - lo == 1 {
            self.work.leaf_hashes += 1;
            leaf_hash(self.root.range_bits(lo, hi).unwrap(), self.blocks[lo])
        } else {
            let mid = lo + (hi - lo) / 2;
            let left = self.build_range(lo, mid);
            let right = self.build_range(mid, hi);
            self.work.branch_hashes += 1;
            parent(self.nodes[left], self.nodes[right]).expect("representable counter tree")
        };
        let index = self.nodes.len();
        self.nodes.push(summary);
        index
    }

    pub fn root(&self) -> CounterRoot { self.root }
    pub fn work(&self) -> BuildWork { self.work }
    pub fn packed_words(&self) -> usize { self.blocks.len() }
    pub fn retained_nodes(&self) -> usize { self.nodes.len() }
    pub fn heap_bytes(&self) -> usize {
        self.blocks.capacity() * std::mem::size_of::<u64>()
            + self.nodes.capacity() * std::mem::size_of::<Summary>()
    }

    pub fn open_select(&self, ordinal: usize) -> Result<(usize, SelectProof), Error> {
        if ordinal >= self.root.summary.ones { return Err(Error::OutsideSelect); }
        let (mut lo, mut hi, mut node) = (0, self.blocks.len(), self.nodes.len() - 1);
        let mut local = ordinal;
        let mut siblings = Vec::new();
        while hi - lo > 1 {
            let mid = lo + (hi - lo) / 2;
            let left = node - 2 * (hi - mid);
            let right = node - 1;
            if local < self.nodes[left].ones {
                siblings.push(self.nodes[right]);
                node = left;
                hi = mid;
            } else {
                local -= self.nodes[left].ones;
                siblings.push(self.nodes[left]);
                node = right;
                lo = mid;
            }
        }
        siblings.reverse();
        let block = self.blocks[lo];
        let position = lo * self.root.block_bits as usize + selected_bit(block, local).expect("nonempty selected block");
        Ok((position, SelectProof { leaf_index: lo, block, siblings }))
    }

    pub fn open_counter(&self, counter: usize) -> Result<(usize, CounterProof), Error> {
        if counter >= self.root.counters().unwrap() { return Err(Error::OutsideCounter); }
        let (first, start) = self.open_select(counter)?;
        let (last, end) = self.open_select(counter + 1)?;
        Ok((last - first - 1, CounterProof { start, end }))
    }
}

/// The root must be authenticated by the enclosing relation. No helper arrays,
/// claimed counter value, branch directions or caller-supplied ranks are trusted.
pub fn verify_select(root: CounterRoot, ordinal: usize, proof: &SelectProof) -> Option<usize> {
    let blocks = root.blocks()?;
    if ordinal >= root.summary.ones || proof.leaf_index >= blocks { return None; }
    let depth = if blocks <= 1 { 0 } else { usize::BITS - (blocks - 1).leading_zeros() };
    if proof.siblings.len() > depth as usize { return None; }
    let mut ranges = Vec::new();
    let (mut lo, mut hi) = (0, blocks);
    while hi - lo > 1 {
        let mid = lo + (hi - lo) / 2;
        if proof.leaf_index < mid {
            ranges.push((false, root.range_bits(mid, hi)?));
            hi = mid;
        } else {
            ranges.push((true, root.range_bits(lo, mid)?));
            lo = mid;
        }
    }
    if proof.siblings.len() != ranges.len() { return None; }
    let bit_len = root.range_bits(lo, hi)?;
    if bit_len < 64 && proof.block >> bit_len != 0 { return None; }
    let mut current = leaf_hash(bit_len, proof.block);
    let mut preceding_ones = 0usize;
    for (&sibling, &(right, sibling_len)) in proof.siblings.iter().zip(ranges.iter().rev()) {
        if sibling.bit_len != sibling_len || sibling.ones > sibling.bit_len { return None; }
        if right {
            preceding_ones = preceding_ones.checked_add(sibling.ones)?;
            current = parent(sibling, current)?;
        } else { current = parent(current, sibling)?; }
    }
    if current != root.summary { return None; }
    let local = ordinal.checked_sub(preceding_ones)?;
    let bit = selected_bit(proof.block, local)?;
    proof.leaf_index.checked_mul(root.block_bits as usize)?.checked_add(bit)
}

pub fn verify_counter(root: CounterRoot, counter: usize, value: usize, proof: &CounterProof) -> bool {
    let Some(count) = root.counters() else { return false; };
    if counter >= count { return false; }
    let Some(first) = verify_select(root, counter, &proof.start) else { return false; };
    let Some(last) = verify_select(root, counter + 1, &proof.end) else { return false; };
    last.checked_sub(first).and_then(|span| span.checked_sub(1)) == Some(value)
}

#[cfg(test)]
mod tests;
#[cfg(test)]
mod archive_tests;
