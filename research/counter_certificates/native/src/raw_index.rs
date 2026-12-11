use super::*;
use crate::{CompactQueryProof, Occurrence, PersistentHistoryArchive, ScheduledCompactArchive,
    ScheduledCompactContext, verify_baseline_extension, verify_baseline_history, verify_baseline_latest,
    verify_scheduled_compact_extension, verify_scheduled_compact_history, verify_scheduled_compact_latest,
    ScheduledPerfectArchive, ScheduledPerfectContext, PerfectQueryProof,
    verify_scheduled_perfect_extension, verify_scheduled_perfect_history, verify_scheduled_perfect_latest};
use std::borrow::Cow;
use crate::{ScheduledCappedChainArchive, CappedChainContext, CappedClaim, HeadSnapshotProof,
    verify_capped_latest, verify_capped_history, verify_capped_extension};
use crate::{SetChainContext, SetChainSchedule, ScheduledSetChainArchive,
    verify_set_chain_gap_history, verify_set_chain_gap_latest, verify_set_chain_original_extension};

use crate::{TemporalArchive, TemporalContext, verify_temporal_history, verify_temporal_latest, verify_temporal_extension};
pub(super) fn temporal_context(context: RawLogContext, bound: Hash) -> Option<TemporalContext> {
    match context.profile {
        RawIndexProfile::Temporal { arity_log, failure_bits } if context.profile.valid() => Some(TemporalContext { log_id: bound, arity_log, failure_bits }), _ => None,
    }
}

pub(super) enum Index { Compact(ScheduledCompactArchive), Persistent(PersistentHistoryArchive), Perfect(ScheduledPerfectArchive), SetChain(ScheduledSetChainArchive), CappedChain(ScheduledCappedChainArchive), Temporal(TemporalArchive) }
pub(super) fn capped_context(context: RawLogContext, bound: Hash) -> Option<(CappedChainContext, u16)> {
    match context.profile {
        RawIndexProfile::CappedChain { failure_bits } if failure_bits != 0 => Some((CappedChainContext::new(bound), failure_bits)), _ => None,
    }
}
pub(super) fn set_chain_context(context: RawLogContext, bound: Hash) -> Option<SetChainSchedule> {
    match context.profile {
        RawIndexProfile::SetChain { failure_bits } => SetChainSchedule::new(SetChainContext::new(bound), failure_bits), _ => None,
    }
}
pub(super) fn set_chain_descriptors(work: SetChainBuildWork, control: SetChainControlWork) -> usize {
    work.source_storage.descriptor_items_at_growth + work.node_storage.descriptor_items_at_growth
        + work.directory_storage.descriptor_items_at_growth + work.publication.records.descriptor_items_at_growth
        + work.publication.tails.descriptor_items_at_growth + work.publication.active_items_at_growth + control.level_items_at_growth
}
pub(super) fn set_chain_delta(before: SetChainBuildWork, after: SetChainBuildWork,
    cb: SetChainControlWork, ca: SetChainControlWork, work: &mut RawAppendWork)
{
    work.index_hashes += after.hashes() - before.hashes();
    work.set_chain_service_steps += after.intervals.prepare_steps + after.intervals.finalize_steps
        - before.intervals.prepare_steps - before.intervals.finalize_steps;
    work.set_chain_control_visits += ca.prepare_visits + ca.finalize_visits - cb.prepare_visits - cb.finalize_visits;
    work.set_chain_event_checks += ca.release_checks + ca.phase_checks + ca.disclosure_checks
        - cb.release_checks - cb.phase_checks - cb.disclosure_checks;
    work.set_chain_directory_branches += after.head_branches + after.directory_traversal.search_branches + after.directory_traversal.insertion_inspections
        - before.head_branches - before.directory_traversal.search_branches - before.directory_traversal.insertion_inspections;
    work.set_chain_key_comparisons += after.head_key_comparisons + after.directory_traversal.key_comparisons
        - before.head_key_comparisons - before.directory_traversal.key_comparisons;
    work.set_chain_differing_bytes += after.directory_traversal.differing_bytes - before.directory_traversal.differing_bytes;
    work.set_chain_source_reads += after.source_reads - before.source_reads;
    work.index_descriptors_at_growth += set_chain_descriptors(after, ca) - set_chain_descriptors(before, cb);
}
pub(super) fn perfect_context(context: RawLogContext, bound: Hash) -> Option<ScheduledPerfectContext> {
    match context.profile {
        RawIndexProfile::Perfect { max_keys, failure_bits } => ScheduledPerfectContext::new(bound, max_keys, failure_bits),
        _ => None,
    }
}
fn compact_context(context: RawLogContext, bound: Hash) -> Option<ScheduledCompactContext> {
    match context.profile {
        RawIndexProfile::Compact { density, max_keys, base_height } => ScheduledCompactContext::new(bound, density, max_keys, base_height).ok(),
        _ => None,
    }
}
impl Index {
    pub fn new(context: RawLogContext, bound: Hash) -> Result<(Self, usize), ProjectionError> {
        if !context.profile.valid() { return Err(ArchiveError::InvalidInterval.into()); }
        Ok(match context.profile {
            RawIndexProfile::Compact { .. } => (Self::Compact(ScheduledCompactArchive::new(compact_context(context, bound).ok_or(ArchiveError::InvalidInterval)?)), 4),
            RawIndexProfile::Temporal { .. } => (Self::Temporal(TemporalArchive::new(temporal_context(context, bound).ok_or(ArchiveError::InvalidInterval)?)?), 1),
            RawIndexProfile::Persistent => (Self::Persistent(PersistentHistoryArchive::new(bound)), 0),
            RawIndexProfile::Perfect { .. } => (Self::Perfect(ScheduledPerfectArchive::new(perfect_context(context, bound).ok_or(ArchiveError::InvalidInterval)?)), 4),
            RawIndexProfile::CappedChain { .. } => {
                let (c, s) = capped_context(context, bound).ok_or(ArchiveError::InvalidInterval)?;
                (Self::CappedChain(ScheduledCappedChainArchive::new(c, s)?), 2)
            }
            RawIndexProfile::SetChain { .. } => (Self::SetChain(ScheduledSetChainArchive::new(set_chain_context(context, bound).ok_or(ArchiveError::InvalidInterval)?)), 1),
        })
    }
    pub fn len(&self) -> usize { match self { Self::Compact(a) => a.len(), Self::Persistent(a) => a.len(), Self::Perfect(a) => a.len(), Self::SetChain(a) => a.len(), Self::CappedChain(a) => a.len(), Self::Temporal(a) => a.len() } }
    pub fn hashes(&self) -> usize { match self { Self::Compact(a) => a.index_hashes(), Self::Persistent(a) => a.index_hashes(), Self::Perfect(a) => a.index_hashes(), Self::SetChain(a) => a.work().hashes(), Self::CappedChain(a) => a.work().hashes(), Self::Temporal(a) => 1 + a.work().hashes() } }
    pub fn memory(&self) -> RawIndexMemory { match self {
        Self::Compact(a) => RawIndexMemory::Compact(a.memory()), Self::Persistent(a) => RawIndexMemory::Persistent(a.memory()), Self::Perfect(a) => RawIndexMemory::Perfect(a.memory()),
        Self::SetChain(a) => RawIndexMemory::SetChain(a.memory()), Self::CappedChain(a) => RawIndexMemory::CappedChain(a.memory()), Self::Temporal(a) => RawIndexMemory::Temporal(a.memory()),
    } }
    pub fn checkpoint(&self, count: usize) -> Result<Checkpoint, ProjectionError> { Ok(match self {
        Self::Compact(a) => a.checkpoint(count)?, Self::Persistent(a) => a.checkpoint(count)?, Self::Perfect(a) => a.checkpoint(count)?,
        Self::SetChain(a) => a.checkpoint(count)?, Self::Temporal(a) => a.checkpoint(count)?,
        // Raw boundaries and genesis use the already charged publication result.
        // Historical capped transcript extraction explicitly charges its rehash.
        Self::CappedChain(a) if count == a.len() => a.current()?,
        Self::CappedChain(_) => return Err(ProjectionError::UnknownCheckpoint),
    }) }
    pub fn append(&mut self, event: Event, sample: &mut impl FnMut(Interval) -> BucketSeed, work: &mut RawAppendWork) -> Result<(), ProjectionError> {
        match self {
            Self::Compact(a) => {
                let step = a.append(event, sample)?;
                work.compact_service_steps += step.job_steps;
                work.compact_service_bound = work.compact_service_bound.checked_add(step.job_step_limit).ok_or(ProjectionError::SizeOverflow)?;
                work.compact_height_visits += step.height_visits;
                work.index_hashes += 1 + step.job_hashes + step.publication_hashes;
                work.index_descriptors_at_growth += step.storage_descriptors_at_growth + step.level_items_at_growth;
            }
            Self::Persistent(a) => {
                let step = a.append(event)?;
                work.persistent_branch_reads += step.map.branch_reads;
                work.persistent_copied_branches += step.map.copied_branches;
                work.persistent_key_bytes += step.map.key_bytes_scanned;
                work.persistent_source_event_reads += step.map.source_event_reads;
                work.persistent_chronology_parents += step.chronology.parents;
                work.index_hashes += step.hashes();
                work.index_descriptors_at_growth += step.map.storage.descriptor_items_at_growth
                    + step.chronology.storage.descriptor_items_at_growth + step.chronology.frontier_items_at_growth;
            }
            Self::Perfect(_) | Self::SetChain(_) | Self::CappedChain(_) | Self::Temporal(_) => return Err(ProjectionError::IndexProfileMismatch),
        }
        Ok(())
    }
    pub fn append_perfect(&mut self, event: Event, sample: &mut impl FnMut(Interval, usize) -> Option<Hash>, work: &mut RawAppendWork) -> Result<(), ProjectionError> {
        let Self::Perfect(a) = self else { return Err(ProjectionError::IndexProfileMismatch); };
        let step = a.append(event, sample)?.scheduler;
        work.perfect_service_steps += step.job_steps;
        work.perfect_service_bound = work.perfect_service_bound.checked_add(step.job_step_limit).ok_or(ProjectionError::SizeOverflow)?;
        work.perfect_height_visits += step.height_visits; work.index_hashes += 1 + step.job_hashes + step.publication_hashes;
        work.index_descriptors_at_growth += step.storage_descriptors_at_growth + step.level_items_at_growth; Ok(())
    }
    pub fn append_set_chain(&mut self, event: Event, sample: &mut impl FnMut(Interval, usize) -> Option<Hash>, work: &mut RawAppendWork) -> Result<(), ProjectionError> {
        let Self::SetChain(a) = self else { return Err(ProjectionError::IndexProfileMismatch); };
        let before = a.work(); let cb = a.control_work(); let step = a.append(event, sample)?;
        set_chain_delta(before, a.work(), cb, a.control_work(), work);
        work.set_chain_service_bound = work.set_chain_service_bound.checked_add(a.schedule().producer_step_limit(step.checkpoint.count))
            .ok_or(ProjectionError::SizeOverflow)?; Ok(())
    }
    pub fn append_capped(&mut self, event: Event, sample: &mut impl FnMut(Interval, usize) -> Option<Hash>, work: &mut RawAppendWork) -> Result<(), ProjectionError> {
        let Self::CappedChain(a) = self else { return Err(ProjectionError::IndexProfileMismatch); };
        let before = capped_work::producer(a.work(), a.control_work()); let step = a.append(event, sample)?;
        let after = a.work(); capped_work::include(before, capped_work::producer(after, a.control_work()), work);
        let limit = a.schedule().prepare_step_limit(step.checkpoint.count) as u128 + 920 * u128::from(after.heads.capture.inserts.ilog2());
        work.capped.service_bound = work.capped.service_bound.checked_add(limit).ok_or(ProjectionError::SizeOverflow)?;
        Ok(())
    }
    pub fn history(&self, count: usize, key: &Hash, mut emit: impl FnMut(usize) -> Result<(), ProjectionError>) -> Result<(RawIndexHistoryProof, RawQueryWork), ProjectionError> {
        let mut visited = 0;
        let (proof, index) = match self {
            Self::Temporal(a) => {
                let (proof, work) = a.history(count, *key)?; visited = 1;
                for value in &proof.occurrences { emit(value.position)?; }
                (RawIndexHistoryProof::Temporal(proof), RawIndexQueryWork::Temporal(work))
            }
            Self::Compact(a) => {
                let (proof, work) = a.prove_history(count, key)?;
                for (interval, node) in a.context().cover(count).into_iter().zip(&proof.roots) { history_outputs(interval, key, node, &mut emit, &mut visited)?; }
                (RawIndexHistoryProof::Compact(proof), RawIndexQueryWork::Compact(work))
            }
            Self::Persistent(a) => {
                let (proof, work) = a.prove_history(count, key)?; visited = 1;
                for occurrence in &proof.history.occurrences { emit(occurrence.position)?; }
                (RawIndexHistoryProof::Persistent(proof), RawIndexQueryWork::Persistent(work))
            }
            Self::Perfect(a) => {
                let (proof, work) = a.prove_history(count, key)?;
                for (interval, node) in a.context().cover(count).into_iter().zip(&proof.roots) { perfect_history_outputs(interval, key, node, &mut emit)?; visited += 1; }
                (RawIndexHistoryProof::Perfect(proof), RawIndexQueryWork::Perfect(work))
            }
            Self::CappedChain(a) => {
                let (query, values, work) = a.history(count, key)?; visited = 1;
                for value in &values { emit(value.position)?; }
                (RawIndexHistoryProof::CappedChain(RawCappedHistoryProof { query, values }), RawIndexQueryWork::CappedChain(work))
            }
            Self::SetChain(a) => {
                let (gap, values, work) = a.history(count, key)?; visited = 1;
                for value in &values { emit(value.position)?; }
                (RawIndexHistoryProof::SetChain(RawSetChainHistoryProof { gap, values }), RawIndexQueryWork::SetChain(work))
            }
        };
        Ok((proof, RawQueryWork { index, extraction_nodes: visited, metadata_lookups: 0, returned_bytes: 0 }))
    }
    pub fn latest(&self, count: usize, key: &Hash) -> Result<(RawIndexLatestProof, Option<usize>, RawQueryWork), ProjectionError> {
        let mut visited = 0;
        let (proof, latest, index) = match self {
            Self::Temporal(a) => {
                let (proof, work) = a.latest(count, *key)?; visited = 1;
                let last = proof.head.as_ref().map(|head| head.position);
                (RawIndexLatestProof::Temporal(proof), last, RawIndexQueryWork::Temporal(work))
            }
            Self::Compact(a) => {
                let (proof, work) = a.prove_summary(count, key)?; let mut last = None;
                for (interval, node) in a.context().cover(count).into_iter().zip(&proof.roots) {
                    if let Some(value) = latest_output(interval, key, node, &mut visited)? { last = Some(value); }
                }
                (RawIndexLatestProof::Compact(proof), last, RawIndexQueryWork::Compact(work))
            }
            Self::Persistent(a) => {
                let (proof, work) = a.prove_latest(count, key)?; visited = 1;
                let last = proof.map.terminal.filter(|(found, _)| found == key).map(|(_, value)| value.last.position);
                (RawIndexLatestProof::Persistent(proof), last, RawIndexQueryWork::Persistent(work))
            }
            Self::Perfect(a) => {
                let (proof, work) = a.prove_summary(count, key)?; let mut last = None;
                for (interval, node) in a.context().cover(count).into_iter().zip(&proof.roots) {
                    if let Some(value) = perfect_latest_output(interval, key, node)? { last = Some(value); } visited += 1;
                }
                (RawIndexLatestProof::Perfect(proof), last, RawIndexQueryWork::Perfect(work))
            }
            Self::CappedChain(a) => {
                let (proof, work) = a.latest(count, key)?; visited = 1;
                // Only the requested head is an answer. A Snapshot range anchor
                // is an arbitrary boundary leaf and must never select raw bytes.
                let last = match &proof.claim {
                    CappedClaim::Recent(gap) => gap.anchor.as_ref().map(|a| a.leaf.position),
                    CappedClaim::Snapshot { head: HeadSnapshotProof::Present(p), .. } => Some(p.head.position),
                    CappedClaim::Snapshot { .. } => None,
                };
                (RawIndexLatestProof::CappedChain(proof), last, RawIndexQueryWork::CappedChain(work))
            }
            Self::SetChain(a) => {
                let (proof, work) = a.latest(count, key)?; visited = 1;
                let last = proof.anchor.as_ref().map(|anchor| anchor.leaf.position);
                (RawIndexLatestProof::SetChain(proof), last, RawIndexQueryWork::SetChain(work))
            }
        };
        Ok((proof, latest, RawQueryWork { index, extraction_nodes: visited, metadata_lookups: 0, returned_bytes: 0 }))
    }
    pub fn extension(&self, old: usize, new: usize) -> Result<RawIndexExtensionProof, ProjectionError> { Ok(match self {
        Self::Compact(a) => RawIndexExtensionProof::Compact(a.prove_extension(old, new)?.0),
        Self::Persistent(a) => RawIndexExtensionProof::Persistent(a.prove_extension(old, new)?),
        Self::Perfect(a) => RawIndexExtensionProof::Perfect(a.prove_extension(old, new)?.0),
        Self::SetChain(a) => RawIndexExtensionProof::SetChain(a.extension(old, new)?.0),
        Self::CappedChain(a) => RawIndexExtensionProof::CappedChain(a.extension(old, new)?.0),
        Self::Temporal(a) => RawIndexExtensionProof::Temporal(a.extension(old, new)?),
    }) }
    pub fn transcript(&self, count: usize) -> Result<(RawEventTranscript, RawTranscriptWork), ProjectionError> {
        let checkpoint = self.checkpoint(count)?;
        let (seeds, work) = match self {
            Self::Compact(a) => {
                let seeds = a.seed_transcript(count)?;
                let work = RawTranscriptWork { height_visits: if count == 0 { 0 } else { count.ilog2() as usize }, seed_reads: seeds.len(), checkpoint_rehashes: 0, ..Default::default() };
                (seeds, work)
            }
            Self::Persistent(a) => (Vec::new(), RawTranscriptWork { checkpoint_rehashes: usize::from(count != 0 && count != a.len()), ..Default::default() }),
            Self::Perfect(_) | Self::SetChain(_) | Self::CappedChain(_) | Self::Temporal(_) => return Err(ProjectionError::IndexProfileMismatch),
        };
        Ok((RawEventTranscript { seeds, checkpoint }, work))
    }
    pub fn perfect_transcript(&self, count: usize) -> Result<(RawPerfectEventTranscript, RawTranscriptWork), ProjectionError> {
        let Self::Perfect(a) = self else { return Err(ProjectionError::IndexProfileMismatch); };
        let disclosure = a.seed_transcript(count)?; let checkpoint = a.checkpoint(count)?;
        Ok((RawPerfectEventTranscript { disclosure, checkpoint }, RawTranscriptWork {
            seed_reads: usize::from(disclosure.is_some_and(|r| r.seed.is_some())), ..Default::default()
        }))
    }
    pub fn set_chain_transcript(&self, count: usize) -> Result<(SetChainScheduledAppend, RawTranscriptWork), ProjectionError> {
        let Self::SetChain(a) = self else { return Err(ProjectionError::IndexProfileMismatch); };
        let (entry, _) = a.transcript(count)?;
        let work = RawTranscriptWork { seed_reads: entry.disclosures.len(), ..Default::default() }; Ok((entry, work))
    }
    pub fn capped_transcript(&self, count: usize) -> Result<(CappedScheduledAppend, RawTranscriptWork), ProjectionError> {
        let Self::CappedChain(a) = self else { return Err(ProjectionError::IndexProfileMismatch); };
        let (entry, w) = a.transcript(count)?;
        let work = RawTranscriptWork { seed_reads: entry.disclosures.len(), checkpoint_rehashes: w.hashes(),
            metadata_reads: w.endpoint_source_reads + w.endpoint_spans + w.chronology.node_reads + w.table_reads + w.chronology.disclosure_reads,
            geometry_intervals: w.chronology.geometry_intervals, allocations: w.chronology.allocations, capacity_bytes: w.chronology.capacity_bytes,
            hashed_bytes: w.hashed_bytes(), sha256_compressions: w.sha256_compressions(), ..Default::default() };
        Ok((entry, work))
    }
}

fn perfect_history_outputs(interval: Interval, key: &Hash, proof: &PerfectQueryProof,
    emit: &mut impl FnMut(usize) -> Result<(), ProjectionError>) -> Result<(), ProjectionError>
{
    match proof {
        PerfectQueryProof::Leaf(event) => { if event.key == *key { emit(interval.start)?; } }
        PerfectQueryProof::Pair(events) => { for (i, event) in events.iter().enumerate() { if event.key == *key { emit(interval.start + i)?; } } }
        PerfectQueryProof::Dense { occurrences, .. } => { if let Some(values) = occurrences { for value in values { emit(value.position)?; } } }
        PerfectQueryProof::Small { occurrences, .. } | PerfectQueryProof::Group { occurrences, .. } => {
            for value in occurrences.as_ref().ok_or(ProjectionError::InvalidEvent)? { emit(value.position)?; }
        }
        PerfectQueryProof::Zero { .. } | PerfectQueryProof::Collision { .. } => {}
    }
    Ok(())
}
fn perfect_latest_output(interval: Interval, key: &Hash, proof: &PerfectQueryProof) -> Result<Option<usize>, ProjectionError> {
    Ok(match proof {
        PerfectQueryProof::Leaf(event) => (event.key == *key).then_some(interval.start),
        PerfectQueryProof::Pair(events) => events.iter().enumerate().rev().find(|(_, e)| e.key == *key).map(|(i, _)| interval.start + i),
        PerfectQueryProof::Dense { key: sole, latest, .. } => {
            if sole == key { if latest.is_none() { return Err(ProjectionError::InvalidEvent); } Some(interval.end().ok_or(ProjectionError::InvalidEvent)? - 1) } else { None }
        }
        PerfectQueryProof::Small { opening, .. } => opening.entries.iter().find(|e| e.key == *key).map(|e| e.group.last),
        PerfectQueryProof::Group { claim, .. } => Some(claim.group.last),
        PerfectQueryProof::Zero { .. } | PerfectQueryProof::Collision { .. } => None,
    })
}

// These helpers read the archive's OWN generated proofs to locate raw outputs.
// They never authenticate client input; detached verifiers below do that.
fn history_outputs(interval: Interval, key: &Hash, proof: &CompactQueryProof, emit: &mut impl FnMut(usize) -> Result<(), ProjectionError>, visited: &mut usize) -> Result<(), ProjectionError> {
    *visited += 1;
    match proof {
        CompactQueryProof::Leaf(event) => { if event.key == *key { emit(interval.start)?; } }
        CompactQueryProof::Pair(events) => { for (i, event) in events.iter().enumerate() { if event.key == *key { emit(interval.start + i)?; } } }
        CompactQueryProof::Dense { occurrences, .. } => { if let Some(values) = occurrences { for value in values { emit(value.position)?; } } }
        CompactQueryProof::Small { occurrences, .. } | CompactQueryProof::Group { occurrences, .. } => {
            for value in occurrences.as_ref().ok_or(ProjectionError::InvalidEvent)? { emit(value.position)?; }
        }
        CompactQueryProof::Zero { .. } => {}
        CompactQueryProof::Split { left, right, .. } => {
            let (a, b) = interval.children().ok_or(ProjectionError::InvalidEvent)?;
            history_outputs(a, key, left, emit, visited)?; history_outputs(b, key, right, emit, visited)?;
        }
    }
    Ok(())
}
fn latest_output(interval: Interval, key: &Hash, proof: &CompactQueryProof, visited: &mut usize) -> Result<Option<usize>, ProjectionError> {
    *visited += 1;
    Ok(match proof {
        CompactQueryProof::Leaf(event) => (event.key == *key).then_some(interval.start),
        CompactQueryProof::Pair(events) => events.iter().enumerate().rev().find(|(_, event)| event.key == *key).map(|(i, _)| interval.start + i),
        CompactQueryProof::Dense { key: sole, latest, .. } => {
            if sole == key { if latest.is_none() { return Err(ProjectionError::InvalidEvent); } Some(interval.end().ok_or(ProjectionError::InvalidEvent)? - 1) } else { None }
        }
        CompactQueryProof::Small { opening, .. } => opening.entries.iter().find(|entry| entry.key == *key).map(|entry| entry.group.last),
        CompactQueryProof::Zero { .. } => None,
        CompactQueryProof::Group { claim, .. } => Some(claim.group.last),
        CompactQueryProof::Split { left, right, .. } => {
            let (a, b) = interval.children().ok_or(ProjectionError::InvalidEvent)?;
            let x = latest_output(a, key, left, visited)?; let y = latest_output(b, key, right, visited)?; y.or(x)
        }
    })
}
pub(super) fn verify_history<'a>(context: RawLogContext, bound: Hash, cp: Checkpoint, key: &Hash, proof: &'a RawIndexHistoryProof) -> Option<Cow<'a, [Occurrence]>> {
    match (context.profile, proof) {
        (RawIndexProfile::Temporal { .. }, RawIndexHistoryProof::Temporal(proof)) =>
            verify_temporal_history(temporal_context(context, bound)?, cp, *key, proof).then_some(Cow::Borrowed(proof.occurrences.as_slice())),
        (RawIndexProfile::Compact { .. }, RawIndexHistoryProof::Compact(proof)) => Some(Cow::Owned(verify_scheduled_compact_history(compact_context(context, bound)?, cp, key, proof)?)),
        (RawIndexProfile::Persistent, RawIndexHistoryProof::Persistent(proof)) => Some(Cow::Borrowed(verify_baseline_history(&bound, cp, key, proof)?)),
        (RawIndexProfile::Perfect { .. }, RawIndexHistoryProof::Perfect(proof)) => Some(Cow::Owned(verify_scheduled_perfect_history(perfect_context(context, bound)?, cp, key, proof)?)),
        (RawIndexProfile::CappedChain { .. }, RawIndexHistoryProof::CappedChain(proof)) =>
            verify_capped_history(capped_context(context, bound)?.0, cp, key, &proof.query, &proof.values)
                .then_some(Cow::Borrowed(proof.values.as_slice())),
        (RawIndexProfile::SetChain { .. }, RawIndexHistoryProof::SetChain(proof)) =>
            verify_set_chain_gap_history(set_chain_context(context, bound)?.context(), cp, key, &proof.gap, &proof.values)
                .then_some(Cow::Borrowed(proof.values.as_slice())),
        _ => None,
    }
}
pub(super) fn verify_latest(context: RawLogContext, bound: Hash, cp: Checkpoint, key: &Hash, proof: &RawIndexLatestProof) -> Option<Option<Occurrence>> {
    match (context.profile, proof) {
        (RawIndexProfile::Temporal { .. }, RawIndexLatestProof::Temporal(proof)) =>
            Some(verify_temporal_latest(temporal_context(context, bound)?, cp, *key, proof)?.map(|head| head.last)),
        (RawIndexProfile::Compact { .. }, RawIndexLatestProof::Compact(proof)) => verify_scheduled_compact_latest(compact_context(context, bound)?, cp, key, proof),
        (RawIndexProfile::Persistent, RawIndexLatestProof::Persistent(proof)) => verify_baseline_latest(&bound, cp, key, proof),
        (RawIndexProfile::Perfect { .. }, RawIndexLatestProof::Perfect(proof)) => verify_scheduled_perfect_latest(perfect_context(context, bound)?, cp, key, proof),
        (RawIndexProfile::CappedChain { .. }, RawIndexLatestProof::CappedChain(proof)) =>
            Some(verify_capped_latest(capped_context(context, bound)?.0, cp, key, proof)?
                .map(|leaf| Occurrence { position: leaf.position, record: leaf.event.record })),
        (RawIndexProfile::SetChain { .. }, RawIndexLatestProof::SetChain(proof)) =>
            Some(verify_set_chain_gap_latest(set_chain_context(context, bound)?.context(), cp, key, proof)?
                .map(|leaf| Occurrence { position: leaf.position, record: leaf.event.record })),
        _ => None,
    }
}
pub(super) fn verify_extension(context: RawLogContext, bound: Hash, old: Checkpoint, new: Checkpoint, proof: &RawIndexExtensionProof) -> bool {
    match (context.profile, proof) {
        (RawIndexProfile::Temporal { .. }, RawIndexExtensionProof::Temporal(proof)) =>
            temporal_context(context, bound).is_some_and(|c| verify_temporal_extension(c, old, new, proof)),
        (RawIndexProfile::Compact { .. }, RawIndexExtensionProof::Compact(proof)) => compact_context(context, bound).is_some_and(|c| verify_scheduled_compact_extension(c, old, new, proof)),
        (RawIndexProfile::Persistent, RawIndexExtensionProof::Persistent(proof)) => verify_baseline_extension(&bound, old, new, proof),
        (RawIndexProfile::Perfect { .. }, RawIndexExtensionProof::Perfect(proof)) => perfect_context(context, bound).is_some_and(|c| verify_scheduled_perfect_extension(c, old, new, proof)),
        (RawIndexProfile::CappedChain { .. }, RawIndexExtensionProof::CappedChain(proof)) =>
            capped_context(context, bound).is_some_and(|(c, _)| verify_capped_extension(c, old, new, proof)),
        (RawIndexProfile::SetChain { .. }, RawIndexExtensionProof::SetChain(proof)) =>
            set_chain_context(context, bound).is_some_and(|c| verify_set_chain_original_extension(c.context(), old, new, proof)),
        _ => false,
    }
}
