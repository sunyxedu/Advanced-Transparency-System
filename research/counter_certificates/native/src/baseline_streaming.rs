//! Same baseline commitments with only current map and chronology frontier.
use super::*;
use crate::persistent_map::CurrentHistoryMap;
use crate::{CurrentMapAppendWork, CurrentMapMemory};

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct StreamingBaselineAppendWork {
    pub events: usize, pub map: CurrentMapAppendWork, pub chronology_parents: usize,
    pub chronology_hashes: usize, pub frontier_items_at_growth: usize,
}
impl StreamingBaselineAppendWork {
    pub fn hashes(self) -> usize { self.map.hashes + self.chronology_hashes + 2 * self.events }
    pub(crate) fn include(&mut self, other: Self) {
        self.events += other.events; self.map.include(other.map); self.chronology_parents += other.chronology_parents;
        self.chronology_hashes += other.chronology_hashes; self.frontier_items_at_growth += other.frontier_items_at_growth;
    }
}
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct StreamingBaselineMemory { pub map: CurrentMapMemory, pub chronology_frontier: usize,
    pub chronology_levels: usize, pub chronology_peaks: usize }
impl StreamingBaselineMemory {
    pub fn heap_bytes(self) -> usize { self.map.heap_bytes() + self.chronology_frontier }
}

/// Forward-only reconstruction; never answers historical producer queries.
/// It is not an attestation, a source mapper, or durable auditor state.
pub struct StreamingPersistentArchive {
    context: Hash, map: CurrentHistoryMap, frontier: Vec<Option<Peak>>, folded: Hash,
    current: Checkpoint, chronology_hashes: usize, failed: bool,
}
impl StreamingPersistentArchive {
    pub fn new(log_context: Hash) -> Self {
        let context = binding(&log_context); let map = CurrentHistoryMap::new(context);
        let folded = empty_fold(&context); let chronology = from_fold(&context, 0, folded);
        let current = combined(&context, 0, map.checkpoint().unwrap().root, chronology.root);
        Self { context, map, frontier: Vec::new(), folded, current, chronology_hashes: 2, failed: false }
    }
    pub fn checkpoint(&self) -> Result<Checkpoint, ArchiveError> {
        if self.failed { Err(ArchiveError::Failed) } else { Ok(self.current) }
    }
    pub fn index_hashes(&self) -> usize { self.map.hashes() + self.chronology_hashes + 2 * self.current.count + 2 }
    pub fn memory(&self) -> StreamingBaselineMemory {
        StreamingBaselineMemory { map: self.map.memory(), chronology_frontier: self.frontier.capacity() * std::mem::size_of::<Option<Peak>>(),
            chronology_levels: self.frontier.len(), chronology_peaks: self.frontier.iter().flatten().count() }
    }
    pub fn append(&mut self, event: Event) -> Result<StreamingBaselineAppendWork, ArchiveError> {
        if self.failed { return Err(ArchiveError::Failed); } self.failed = true;
        let count = self.current.count.checked_add(1).ok_or(ArchiveError::SizeOverflow)?;
        let mut work = StreamingBaselineAppendWork { events: 1, map: self.map.append(event)?, ..Default::default() };
        let mut root = leaf_hash(event); let mut before = self.folded; let mut height = 0u32;
        while let Some(left) = self.frontier.get_mut(height as usize).and_then(Option::take) {
            root = branch(left.root, root); before = left.before; height += 1; work.chronology_parents += 1;
        }
        if self.frontier.len() == height as usize {
            if self.frontier.len() == self.frontier.capacity() { work.frontier_items_at_growth = self.frontier.len(); }
            self.frontier.push(None);
        }
        if self.frontier.get(height as usize).is_none_or(Option::is_some) { return Err(ArchiveError::Invariant); }
        let interval = Interval { start: count - (1usize << height), height };
        self.folded = fold_peak(&self.context, interval, before, root);
        let chronology = from_fold(&self.context, count, self.folded);
        self.frontier[height as usize] = Some(Peak { root, before });
        self.current = combined(&self.context, count, self.map.checkpoint()?.root, chronology.root);
        work.chronology_hashes = work.chronology_parents + 2; self.chronology_hashes += work.chronology_hashes;
        self.failed = false; Ok(work)
    }
}
