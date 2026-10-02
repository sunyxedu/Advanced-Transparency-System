//! Complete digest-event comparison backend: a persistent key-history map and
//! a separate chronological commitment. Raw mapping, authenticated source roots
//! and honest semantic audit are still required by an enclosing protocol.
use sha2::{Digest, Sha256};
use crate::{ArchiveError, Checkpoint, Event, Hash, HistoryValue, Interval, MapAppendWork,
    MapHistoryProof, MapMemory, MapProof, MapQueryWork, Occurrence, PersistentHistoryMap,
    SegmentWork, cover, range_cover};
use crate::chronology::parent;
use crate::node_slots::NodeSlots;
use crate::segments::Segments;
use crate::persistent_map::{empty_map_checkpoint, map_commitment, verify_history_chain};

fn binding(context: &Hash) -> Hash {
    let mut hash = Sha256::new(); hash.update(b"ats-baseline/archive-profile/v1\0"); hash.update(context); hash.finalize().into()
}
fn leaf_hash(event: Event) -> Hash {
    let mut hash = Sha256::new(); hash.update([0]); hash.update(event.key); hash.update(event.record); hash.finalize().into()
}
fn branch(left: Hash, right: Hash) -> Hash {
    let mut hash = Sha256::new(); hash.update([1]); hash.update(left); hash.update(right); hash.finalize().into()
}
fn empty_fold(context: &Hash) -> Hash {
    let mut hash = Sha256::new(); hash.update(b"ats-baseline/chrono-empty/v1\0"); hash.update(context); hash.finalize().into()
}
fn fold_peak(context: &Hash, interval: Interval, before: Hash, root: Hash) -> Hash {
    let mut hash = Sha256::new(); hash.update(b"ats-baseline/chrono-peak/v1\0"); hash.update(context);
    hash.update((interval.start as u64).to_be_bytes()); hash.update((interval.height as u64).to_be_bytes());
    hash.update(before); hash.update(root); hash.finalize().into()
}
fn from_fold(context: &Hash, count: usize, folded: Hash) -> Checkpoint {
    let mut hash = Sha256::new(); hash.update(b"ats-baseline/chrono-checkpoint/v1\0"); hash.update(context);
    hash.update((count as u64).to_be_bytes()); hash.update(folded); Checkpoint { count, root: hash.finalize().into() }
}
fn chrono_checkpoint(context: &Hash, count: usize, roots: &[Hash]) -> Option<Checkpoint> {
    if roots.len() != count.count_ones() as usize { return None; }
    let mut folded = empty_fold(context);
    for (interval, &root) in cover(count).into_iter().zip(roots) { folded = fold_peak(context, interval, folded, root); }
    Some(from_fold(context, count, folded))
}
fn combined(context: &Hash, count: usize, map: Hash, chronology: Hash) -> Checkpoint {
    let mut hash = Sha256::new(); hash.update(b"ats-baseline/archive-checkpoint/v1\0"); hash.update(context);
    hash.update((count as u64).to_be_bytes()); hash.update(map); hash.update(chronology);
    Checkpoint { count, root: hash.finalize().into() }
}

#[derive(Clone, Copy, Debug)]
struct Peak { root: Hash, before: Hash }
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct BaselineChronicleAppendWork {
    pub parents: usize,
    pub hashes: usize,
    pub storage: SegmentWork,
    pub frontier_items_at_growth: usize,
}
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct BaselineChronicleWork {
    pub appends: usize,
    pub parents: usize,
    pub hashes: usize,
    pub storage: SegmentWork,
    pub frontier_items_at_growth: usize,
}
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct BaselineChronicleMemory { pub leaf_hashes: usize, pub internal_hashes: usize, pub checkpoints: usize, pub frontier: usize }
impl BaselineChronicleMemory {
    pub fn heap_bytes(self) -> usize { self.leaf_hashes + self.internal_hashes + self.checkpoints + self.frontier }
}
#[derive(Debug)]
struct Chronicle {
    context: Hash,
    leaves: Segments<Hash>,
    nodes: NodeSlots<Hash>,
    checkpoints: Segments<Hash>,
    frontier: Vec<Option<Peak>>,
    folded: Hash,
    empty: Checkpoint,
    work: BaselineChronicleWork,
}
impl Chronicle {
    fn new(context: Hash) -> Self {
        let folded = empty_fold(&context);
        Self { context, leaves: Segments::default(), nodes: NodeSlots::default(), checkpoints: Segments::default(),
            frontier: Vec::new(), folded, empty: from_fold(&context, 0, folded),
            work: BaselineChronicleWork { hashes: 2, ..Default::default() } }
    }
    fn append(&mut self, leaf: Hash) -> Result<BaselineChronicleAppendWork, ArchiveError> {
        let count = self.leaves.len().checked_add(1).ok_or(ArchiveError::SizeOverflow)?;
        let mut work = BaselineChronicleAppendWork::default();
        work.storage += self.nodes.reserve_next(count)?;
        work.storage += self.leaves.push(leaf)?;
        let mut height = 0u32;
        let mut root = leaf;
        let mut before = self.folded;
        while let Some(left) = self.frontier.get_mut(height as usize).and_then(Option::take) {
            root = branch(left.root, root);
            before = left.before;
            height += 1;
            let interval = Interval { start: count - (1usize << height), height };
            self.nodes.publish(interval, root)?;
            work.parents += 1;
        }
        if self.frontier.len() == height as usize {
            if self.frontier.len() == self.frontier.capacity() { work.frontier_items_at_growth = self.frontier.len(); }
            self.frontier.push(None);
        }
        if self.frontier.get(height as usize).is_none_or(Option::is_some) { return Err(ArchiveError::Invariant); }
        let interval = Interval { start: count - (1usize << height), height };
        self.folded = fold_peak(&self.context, interval, before, root);
        let cp = from_fold(&self.context, count, self.folded);
        self.frontier[height as usize] = Some(Peak { root, before });
        work.storage += self.checkpoints.push(cp.root)?;
        work.hashes = work.parents + 2;
        self.work.appends += 1;
        self.work.parents += work.parents;
        self.work.hashes += work.hashes;
        self.work.storage += work.storage;
        self.work.frontier_items_at_growth += work.frontier_items_at_growth;
        Ok(work)
    }
    fn root(&self, interval: Interval) -> Result<Hash, ArchiveError> {
        if interval.end().is_none_or(|end| end > self.leaves.len()) { return Err(ArchiveError::InvalidInterval); }
        if interval.height == 0 { self.leaves.get(interval.start).copied().ok_or(ArchiveError::InvalidInterval) }
        else { self.nodes.get(interval).copied().ok_or(ArchiveError::InvalidInterval) }
    }
    fn checkpoint(&self, count: usize) -> Result<Checkpoint, ArchiveError> {
        if count == 0 { return Ok(self.empty); }
        Ok(Checkpoint { count, root: *self.checkpoints.get(count - 1).ok_or(ArchiveError::OutsideHistory)? })
    }
    fn roots(&self, count: usize) -> Result<Vec<Hash>, ArchiveError> { cover(count).into_iter().map(|interval| self.root(interval)).collect() }
    fn inclusion(&self, count: usize, position: usize) -> Result<BaselineChroniclePath, ArchiveError> {
        if position >= count { return Err(ArchiveError::InvalidInterval); }
        self.checkpoint(count)?;
        let intervals = cover(count);
        let target = Interval { start: position, height: 0 };
        let ancestor = intervals.iter().find(|interval| interval.contains(target)).ok_or(ArchiveError::Invariant)?;
        let mut siblings = Vec::new();
        for height in 0..ancestor.height {
            let size = 1usize << height;
            let start = (position & !(size - 1)) ^ size;
            siblings.push(self.root(Interval { start, height })?);
        }
        Ok(BaselineChroniclePath { roots: self.roots(count)?, siblings })
    }
    fn memory(&self) -> BaselineChronicleMemory {
        BaselineChronicleMemory { leaf_hashes: self.leaves.heap_bytes(), internal_hashes: self.nodes.heap_bytes(),
            checkpoints: self.checkpoints.heap_bytes(), frontier: self.frontier.capacity() * std::mem::size_of::<Option<Peak>>() }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BaselineChroniclePath { pub roots: Vec<Hash>, pub siblings: Vec<Hash> }
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BaselineHistoryProof { pub history: MapHistoryProof, pub chronology: Hash }
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BaselineLatestProof { pub map: MapProof, pub chronology: Hash }
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BaselineSourceProof { pub map: Hash, pub event: Event, pub inclusion: BaselineChroniclePath }
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BaselineExtensionProof { pub old_map: Hash, pub new_map: Hash, pub old_roots: Vec<Hash>, pub suffix_roots: Vec<Hash> }
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct BaselineAppendWork { pub map: MapAppendWork, pub chronology: BaselineChronicleAppendWork }
impl BaselineAppendWork {
    /// Includes one event-leaf hash and one complete checkpoint wrapper.
    pub fn hashes(self) -> usize { self.map.hashes + self.chronology.hashes + 2 }
}
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct BaselineMemory { pub map: MapMemory, pub chronology: BaselineChronicleMemory }
impl BaselineMemory { pub fn heap_bytes(self) -> usize { self.map.heap_bytes() + self.chronology.heap_bytes() } }

/// Digest-event counterpart for comparison with the complete counter archive.
/// The map and chronology are both committed; source-to-map correctness still
/// requires honest full semantic auditing. No raw adapter/certificate is implied.
#[derive(Debug)]
pub struct PersistentHistoryArchive {
    context: Hash,
    map: PersistentHistoryMap,
    chronology: Chronicle,
    current: Checkpoint,
    empty: Checkpoint,
    failed: bool,
}
impl PersistentHistoryArchive {
    pub fn new(log_context: Hash) -> Self {
        let context = binding(&log_context);
        let map = PersistentHistoryMap::new(context);
        let chronology = Chronicle::new(context);
        let empty = combined(&context, 0, map.checkpoint(0).unwrap().root, chronology.empty.root);
        Self { context, map, chronology, current: empty, empty, failed: false }
    }
    pub fn len(&self) -> usize { self.map.len() }
    pub fn is_empty(&self) -> bool { self.len() == 0 }
    pub fn distinct(&self) -> usize { self.map.distinct() }
    pub fn memory(&self) -> BaselineMemory { BaselineMemory { map: self.map.memory(), chronology: self.chronology.memory() } }
    pub fn map_work(&self) -> crate::MapWork { self.map.work() }
    pub fn chronology_work(&self) -> BaselineChronicleWork { self.chronology.work }
    /// Successful construction/publication only: setup, map, chronology, event
    /// leaf hashes, and complete wrappers. Later query/replay/source costs differ.
    pub fn index_hashes(&self) -> usize { self.map.work().hashes + self.chronology.work.hashes + 2 * self.len() + 2 }
    fn ensure_prefix(&self, count: usize) -> Result<(), ArchiveError> {
        if self.failed { Err(ArchiveError::Failed) }
        else if count > self.len() { Err(ArchiveError::OutsideHistory) } else { Ok(()) }
    }
    pub fn checkpoint(&self, count: usize) -> Result<Checkpoint, ArchiveError> {
        self.ensure_prefix(count)?;
        if count == 0 { return Ok(self.empty); }
        if count == self.len() { return Ok(self.current); }
        Ok(combined(&self.context, count, self.map.checkpoint(count)?.root, self.chronology.checkpoint(count)?.root))
    }
    pub fn append(&mut self, event: Event) -> Result<BaselineAppendWork, ArchiveError> {
        self.ensure_prefix(self.len())?;
        self.failed = true;
        let map = self.map.append(event)?;
        let chronology = self.chronology.append(leaf_hash(event))?;
        let count = self.len();
        self.current = combined(&self.context, count, self.map.checkpoint(count)?.root, self.chronology.checkpoint(count)?.root);
        self.failed = false;
        Ok(BaselineAppendWork { map, chronology })
    }
    pub fn prove_history(&self, count: usize, key: &Hash) -> Result<(BaselineHistoryProof, MapQueryWork), ArchiveError> {
        self.ensure_prefix(count)?;
        let (history, work) = self.map.prove_history(count, key)?;
        Ok((BaselineHistoryProof { history, chronology: self.chronology.checkpoint(count)?.root }, work))
    }
    pub fn prove_latest(&self, count: usize, key: &Hash) -> Result<(BaselineLatestProof, MapQueryWork), ArchiveError> {
        self.ensure_prefix(count)?;
        let (map, work) = self.map.prove_map(count, key)?;
        Ok((BaselineLatestProof { map, chronology: self.chronology.checkpoint(count)?.root }, work))
    }
    pub fn prove_suffix_absence(&self, count: usize, key: &Hash, start: usize) -> Result<(BaselineLatestProof, MapQueryWork), ArchiveError> {
        if start > count { return Err(ArchiveError::InvalidInterval); }
        let proof = self.prove_latest(count, key)?;
        if proof.0.map.terminal.is_some_and(|(found, value)| found == *key && value.last.position >= start) { return Err(ArchiveError::NotAbsent); }
        Ok(proof)
    }
    pub fn prove_source(&self, count: usize, position: usize) -> Result<BaselineSourceProof, ArchiveError> {
        self.ensure_prefix(count)?;
        Ok(BaselineSourceProof { map: self.map.checkpoint(count)?.root,
            event: self.map.source_event(position).ok_or(ArchiveError::InvalidInterval)?,
            inclusion: self.chronology.inclusion(count, position)? })
    }
    pub fn prove_extension(&self, old: usize, new: usize) -> Result<BaselineExtensionProof, ArchiveError> {
        self.ensure_prefix(old)?; self.ensure_prefix(new)?;
        let suffix = range_cover(old, new).ok_or(ArchiveError::InvalidInterval)?;
        Ok(BaselineExtensionProof { old_map: self.map.checkpoint(old)?.root, new_map: self.map.checkpoint(new)?.root,
            old_roots: self.chronology.roots(old)?, suffix_roots: suffix.into_iter().map(|interval| self.chronology.root(interval)).collect::<Result<_, _>>()? })
    }
}

fn authenticated_value(context: &Hash, cp: Checkpoint, key: &Hash, map: &MapProof, chronology: Hash) -> Option<Option<HistoryValue>> {
    let (map, value) = map_commitment(context, cp.count, key, map)?;
    (combined(context, cp.count, map.root, chronology) == cp).then_some(value)
}
pub fn verify_baseline_history<'a>(log_context: &Hash, cp: Checkpoint, key: &Hash, proof: &'a BaselineHistoryProof) -> Option<&'a [Occurrence]> {
    let context = binding(log_context);
    let value = authenticated_value(&context, cp, key, &proof.history.map, proof.chronology)?;
    verify_history_chain(&context, cp.count, key, value, &proof.history.occurrences)
}
pub fn verify_baseline_latest(log_context: &Hash, cp: Checkpoint, key: &Hash, proof: &BaselineLatestProof) -> Option<Option<Occurrence>> {
    Some(authenticated_value(&binding(log_context), cp, key, &proof.map, proof.chronology)?.map(|value| value.last))
}
pub fn verify_baseline_suffix_absence(log_context: &Hash, cp: Checkpoint, key: &Hash, start: usize, proof: &BaselineLatestProof) -> bool {
    if start > cp.count { return false; }
    match verify_baseline_latest(log_context, cp, key, proof) {
        Some(None) => true,
        Some(Some(last)) => last.position < start,
        None => false,
    }
}
pub fn verify_baseline_source(log_context: &Hash, cp: Checkpoint, position: usize, proof: &BaselineSourceProof) -> Option<Event> {
    if position >= cp.count { return None; }
    let context = binding(log_context);
    let chrono = chrono_checkpoint(&context, cp.count, &proof.inclusion.roots)?;
    if combined(&context, cp.count, proof.map, chrono.root) != cp { return None; }
    let intervals = cover(cp.count);
    let target = Interval { start: position, height: 0 };
    let (slot, ancestor) = intervals.iter().enumerate().find(|(_, interval)| interval.contains(target))?;
    if proof.inclusion.siblings.len() != ancestor.height as usize { return None; }
    let mut root = leaf_hash(proof.event);
    for (height, &sibling) in proof.inclusion.siblings.iter().enumerate() {
        root = if position & (1usize << height) == 0 { branch(root, sibling) } else { branch(sibling, root) };
    }
    (root == proof.inclusion.roots[slot]).then_some(proof.event)
}
/// Chronological preservation of event openings, not correctness of new map
/// contents. Authenticating the source-to-map relation remains a full audit duty.
pub fn verify_baseline_extension(log_context: &Hash, old: Checkpoint, new: Checkpoint, proof: &BaselineExtensionProof) -> bool {
    if old.count > new.count || (old.count == new.count && old != new) { return false; }
    let context = binding(log_context);
    if old.count == 0 && proof.old_map != empty_map_checkpoint(&context).root { return false; }
    let Some(old_chrono) = chrono_checkpoint(&context, old.count, &proof.old_roots) else { return false; };
    if combined(&context, old.count, proof.old_map, old_chrono.root) != old { return false; }
    let Some(suffix) = range_cover(old.count, new.count) else { return false; };
    if proof.suffix_roots.len() != suffix.len() { return false; }
    let mut stack = Vec::<(Interval, Hash)>::new();
    for (interval, &root) in cover(old.count).into_iter().zip(&proof.old_roots).chain(suffix.into_iter().zip(&proof.suffix_roots)) {
        stack.push((interval, root));
        while stack.len() >= 2 {
            let n = stack.len(); let (left, a) = stack[n - 2]; let (right, b) = stack[n - 1];
            let Some(interval) = parent(left, right) else { break; };
            stack.truncate(n - 2); stack.push((interval, branch(a, b)));
        }
    }
    let intervals = cover(new.count);
    if stack.len() != intervals.len() || !stack.iter().zip(&intervals).all(|((actual, _), expected)| actual == expected) { return false; }
    let roots: Vec<_> = stack.iter().map(|(_, root)| *root).collect();
    let Some(new_chrono) = chrono_checkpoint(&context, new.count, &roots) else { return false; };
    combined(&context, new.count, proof.new_map, new_chrono.root) == new
}

#[path = "baseline_streaming.rs"]
mod streaming;
pub use streaming::{StreamingBaselineAppendWork, StreamingBaselineMemory, StreamingPersistentArchive};

#[cfg(test)]
#[path = "baseline_archive_tests.rs"]
mod tests;
