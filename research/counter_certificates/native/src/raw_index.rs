use super::*;
use crate::{CompactQueryProof, Occurrence, PersistentHistoryArchive, ScheduledCompactArchive,
    ScheduledCompactContext, verify_baseline_extension, verify_baseline_history, verify_baseline_latest,
    verify_scheduled_compact_extension, verify_scheduled_compact_history, verify_scheduled_compact_latest,
    ScheduledPerfectArchive, ScheduledPerfectContext, PerfectQueryProof,
    verify_scheduled_perfect_extension, verify_scheduled_perfect_history, verify_scheduled_perfect_latest};
use std::borrow::Cow;

pub(super) enum Index { Compact(ScheduledCompactArchive), Persistent(PersistentHistoryArchive), Perfect(ScheduledPerfectArchive) }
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
            RawIndexProfile::Persistent => (Self::Persistent(PersistentHistoryArchive::new(bound)), 0),
            RawIndexProfile::Perfect { .. } => (Self::Perfect(ScheduledPerfectArchive::new(perfect_context(context, bound).ok_or(ArchiveError::InvalidInterval)?)), 4),
        })
    }
    pub fn len(&self) -> usize { match self { Self::Compact(a) => a.len(), Self::Persistent(a) => a.len(), Self::Perfect(a) => a.len() } }
    pub fn hashes(&self) -> usize { match self { Self::Compact(a) => a.index_hashes(), Self::Persistent(a) => a.index_hashes(), Self::Perfect(a) => a.index_hashes() } }
    pub fn memory(&self) -> RawIndexMemory { match self {
        Self::Compact(a) => RawIndexMemory::Compact(a.memory()), Self::Persistent(a) => RawIndexMemory::Persistent(a.memory()), Self::Perfect(a) => RawIndexMemory::Perfect(a.memory()),
    } }
    pub fn checkpoint(&self, count: usize) -> Result<Checkpoint, ProjectionError> { Ok(match self {
        Self::Compact(a) => a.checkpoint(count)?, Self::Persistent(a) => a.checkpoint(count)?, Self::Perfect(a) => a.checkpoint(count)?,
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
            Self::Perfect(_) => return Err(ProjectionError::IndexProfileMismatch),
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
    pub fn history(&self, count: usize, key: &Hash, mut emit: impl FnMut(usize) -> Result<(), ProjectionError>) -> Result<(RawIndexHistoryProof, RawQueryWork), ProjectionError> {
        let mut visited = 0;
        let (proof, index) = match self {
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
        };
        Ok((proof, RawQueryWork { index, extraction_nodes: visited, metadata_lookups: 0, returned_bytes: 0 }))
    }
    pub fn latest(&self, count: usize, key: &Hash) -> Result<(RawIndexLatestProof, Option<usize>, RawQueryWork), ProjectionError> {
        let mut visited = 0;
        let (proof, latest, index) = match self {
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
        };
        Ok((proof, latest, RawQueryWork { index, extraction_nodes: visited, metadata_lookups: 0, returned_bytes: 0 }))
    }
    pub fn extension(&self, old: usize, new: usize) -> Result<RawIndexExtensionProof, ProjectionError> { Ok(match self {
        Self::Compact(a) => RawIndexExtensionProof::Compact(a.prove_extension(old, new)?.0),
        Self::Persistent(a) => RawIndexExtensionProof::Persistent(a.prove_extension(old, new)?),
        Self::Perfect(a) => RawIndexExtensionProof::Perfect(a.prove_extension(old, new)?.0),
    }) }
    pub fn transcript(&self, count: usize) -> Result<(RawEventTranscript, RawTranscriptWork), ProjectionError> {
        let checkpoint = self.checkpoint(count)?;
        let (seeds, work) = match self {
            Self::Compact(a) => {
                let seeds = a.seed_transcript(count)?;
                let work = RawTranscriptWork { height_visits: if count == 0 { 0 } else { count.ilog2() as usize }, seed_reads: seeds.len(), checkpoint_rehashes: 0 };
                (seeds, work)
            }
            Self::Persistent(a) => (Vec::new(), RawTranscriptWork { checkpoint_rehashes: usize::from(count != 0 && count != a.len()), ..Default::default() }),
            Self::Perfect(_) => return Err(ProjectionError::IndexProfileMismatch),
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
        (RawIndexProfile::Compact { .. }, RawIndexHistoryProof::Compact(proof)) => Some(Cow::Owned(verify_scheduled_compact_history(compact_context(context, bound)?, cp, key, proof)?)),
        (RawIndexProfile::Persistent, RawIndexHistoryProof::Persistent(proof)) => Some(Cow::Borrowed(verify_baseline_history(&bound, cp, key, proof)?)),
        (RawIndexProfile::Perfect { .. }, RawIndexHistoryProof::Perfect(proof)) => Some(Cow::Owned(verify_scheduled_perfect_history(perfect_context(context, bound)?, cp, key, proof)?)),
        _ => None,
    }
}
pub(super) fn verify_latest(context: RawLogContext, bound: Hash, cp: Checkpoint, key: &Hash, proof: &RawIndexLatestProof) -> Option<Option<Occurrence>> {
    match (context.profile, proof) {
        (RawIndexProfile::Compact { .. }, RawIndexLatestProof::Compact(proof)) => verify_scheduled_compact_latest(compact_context(context, bound)?, cp, key, proof),
        (RawIndexProfile::Persistent, RawIndexLatestProof::Persistent(proof)) => verify_baseline_latest(&bound, cp, key, proof),
        (RawIndexProfile::Perfect { .. }, RawIndexLatestProof::Perfect(proof)) => verify_scheduled_perfect_latest(perfect_context(context, bound)?, cp, key, proof),
        _ => None,
    }
}
pub(super) fn verify_extension(context: RawLogContext, bound: Hash, old: Checkpoint, new: Checkpoint, proof: &RawIndexExtensionProof) -> bool {
    match (context.profile, proof) {
        (RawIndexProfile::Compact { .. }, RawIndexExtensionProof::Compact(proof)) => compact_context(context, bound).is_some_and(|c| verify_scheduled_compact_extension(c, old, new, proof)),
        (RawIndexProfile::Persistent, RawIndexExtensionProof::Persistent(proof)) => verify_baseline_extension(&bound, old, new, proof),
        (RawIndexProfile::Perfect { .. }, RawIndexExtensionProof::Perfect(proof)) => perfect_context(context, bound).is_some_and(|c| verify_scheduled_perfect_extension(c, old, new, proof)),
        _ => false,
    }
}
