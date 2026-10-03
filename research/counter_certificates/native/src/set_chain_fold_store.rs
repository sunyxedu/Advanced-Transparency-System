use std::mem::size_of;
use std::num::NonZeroUsize;
use super::*;
use crate::segments::Segments;

// IDs are one-based for Option's native-word niche. Old records never move or
// change; historical roots are obtained from the enclosing node archive, not
// duplicated in this store.
type RecordId = Option<NonZeroUsize>;
#[derive(Clone, Copy, Debug)]
struct FoldRecord { interval: Interval, folded: Hash, previous: RecordId }
#[derive(Clone, Copy, Debug)]
struct ActiveFold { interval: Interval, folded: Hash, record: RecordId }
#[derive(Clone, Copy, Debug)]
struct Tail { record: RecordId, root: Hash }
#[derive(Debug, Default)]
struct History { records: Segments<FoldRecord>, tails: Segments<Tail> }

fn add(value: &mut usize, amount: usize) -> Result<(), SetFoldError> {
    *value = value.checked_add(amount).ok_or(SetFoldError::SizeOverflow)?; Ok(())
}
fn add_segment(work: &mut SegmentWork, delta: SegmentWork) -> Result<(), SetFoldError> {
    add(&mut work.items, delta.items)?; add(&mut work.block_allocations, delta.block_allocations)?;
    add(&mut work.descriptor_growths, delta.descriptor_growths)?;
    add(&mut work.descriptor_items_at_growth, delta.descriptor_items_at_growth)
}

/// Appends only the changed ready suffix. Historical mode keeps O(L) immutable
/// folded hashes/addresses; current mode keeps only O(log L) active entries.
/// Total publication body work O(L), worst append O(log L), including charged
/// segmented-directory movement but excluding allocator and callback latency.
/// This is not a construction scheduler or a semantic audit of supplied roots.
#[derive(Debug)]
pub struct SetFoldPublisher {
    binding: Hash, empty: Hash, genesis: Checkpoint, current: Checkpoint,
    active: Vec<ActiveFold>, history: Option<History>, work: SetFoldWork, failed: bool,
}
impl SetFoldPublisher {
    pub fn new(context: SetChainContext, mode: SetFoldMode) -> Self {
        let binding = context.binding(); let empty = empty_fold(&binding); let genesis = checkpoint_from_fold(&binding, 0, empty);
        Self { binding, empty, genesis, current: genesis, active: Vec::new(),
            history: (mode == SetFoldMode::Historical).then(History::default),
            work: SetFoldWork { empty_hashes: 1, wrapper_hashes: 1, ..Default::default() }, failed: false }
    }
    pub fn mode(&self) -> SetFoldMode { if self.history.is_some() { SetFoldMode::Historical } else { SetFoldMode::Current } }
    pub fn current(&self) -> Result<Checkpoint, SetFoldError> {
        if self.failed { Err(SetFoldError::Failed) } else { Ok(self.current) }
    }
    /// Previously completed checkpoints remain readable after a failed future
    /// publication. Current/signing use must call current(), which then fails.
    pub fn checkpoint(&self, count: usize) -> Result<Checkpoint, SetFoldError> {
        if count > self.current.count { return Err(SetFoldError::OutsideHistory); }
        if count == self.current.count { return Ok(self.current); }
        let history = self.history.as_ref().ok_or(SetFoldError::NoHistory)?;
        if count == 0 { return Ok(self.genesis); }
        let tail = history.tails.get(count - 1).ok_or(SetFoldError::Invariant)?;
        Ok(Checkpoint { count, root: tail.root })
    }
    pub fn work(&self) -> SetFoldWork { self.work }
    pub fn memory(&self) -> SetFoldMemory {
        let (records, tails, historical_heap_bytes) = self.history.as_ref().map_or((0, 0, 0), |h|
            (h.records.len(), h.tails.len(), h.records.heap_bytes() + h.tails.heap_bytes()));
        SetFoldMemory { active_entries: self.active.len(), active_capacity: self.active.capacity(), records, tails,
            active_heap_bytes: self.active.capacity() * size_of::<ActiveFold>(), historical_heap_bytes, header_bytes: size_of::<Self>() }
    }
    fn reserve_active(&mut self) -> Result<(), SetFoldError> {
        if self.active.len() == self.active.capacity() {
            let capacity = self.active.len().checked_mul(2).ok_or(SetFoldError::SizeOverflow)?.max(1);
            capacity.checked_mul(size_of::<ActiveFold>()).filter(|&bytes| bytes <= isize::MAX as usize).ok_or(SetFoldError::SizeOverflow)?;
            self.active.try_reserve_exact(capacity - self.active.len()).map_err(|_| SetFoldError::Allocation)?;
            add(&mut self.work.active_growths, 1)?; add(&mut self.work.active_items_at_growth, self.active.len())?;
        }
        Ok(())
    }
    pub fn advance(&mut self, count: usize, mut root: impl FnMut(Interval) -> Option<Hash>) -> Result<Checkpoint, SetFoldError> {
        if self.failed { return Err(SetFoldError::Failed); }
        if self.current.count.checked_add(1) != Some(count) { return Err(SetFoldError::OutsideHistory); }
        self.failed = true; // also covers caller unwind after any private mutation
        let start = publication_start(count).ok_or(SetFoldError::Invariant)?;
        while let Some(last) = self.active.last() {
            add(&mut self.work.active_inspections, 1)?;
            if last.interval.start < start { break; }
            self.active.pop(); add(&mut self.work.removed, 1)?;
        }
        if self.active.last().map_or(0, |last| last.interval.end().unwrap()) != start { return Err(SetFoldError::Invariant); }
        let mut folded = self.active.last().map_or(self.empty, |last| last.folded);
        let mut previous = self.active.last().and_then(|last| last.record);
        for interval in SetReadyRange::new(start, count, count).ok_or(SetFoldError::Invariant)? {
            add(&mut self.work.root_lookups, 1)?;
            let node_root = root(interval).ok_or(SetFoldError::MissingRoot)?;
            add(&mut self.work.fold_hashes, 1)?;
            folded = fold_peak(&self.binding, interval, folded, node_root);
            if let Some(history) = &mut self.history {
                let id = NonZeroUsize::new(history.records.len().checked_add(1).ok_or(SetFoldError::SizeOverflow)?).unwrap();
                let storage = history.records.push(FoldRecord { interval, folded, previous }).map_err(|_| SetFoldError::SizeOverflow)?;
                add_segment(&mut self.work.records, storage)?; previous = Some(id);
            }
            self.reserve_active()?;
            self.active.push(ActiveFold { interval, folded, record: previous }); add(&mut self.work.added, 1)?;
        }
        add(&mut self.work.wrapper_hashes, 1)?;
        let cp = checkpoint_from_fold(&self.binding, count, folded);
        if let Some(history) = &mut self.history {
            let storage = history.tails.push(Tail { record: previous, root: cp.root }).map_err(|_| SetFoldError::SizeOverflow)?;
            add_segment(&mut self.work.tails, storage)?;
        }
        add(&mut self.work.updates, 1)?; self.current = cp; self.failed = false; Ok(cp)
    }
    /// Obtain just the original prefix hash, without allocating a query vector
    /// or scanning the old left prefix. The enclosing query derives the suffix
    /// geometry and looks up its roots in its immutable source-node archive.
    pub fn prefix_before(&self, count: usize, start: usize) -> Result<(Hash, SetFoldQueryWork), SetFoldError> {
        if count > self.current.count || start > count { return Err(SetFoldError::OutsideHistory); }
        let history = self.history.as_ref().ok_or(SetFoldError::NoHistory)?;
        let mut current = if count == 0 { None } else { history.tails.get(count - 1).ok_or(SetFoldError::Invariant)?.record };
        let mut expected_end = count; let mut work = SetFoldQueryWork::default();
        let max_reads = 3 * (usize::BITS - (count - start).leading_zeros()) as usize + 1;
        while let Some(id) = current {
            if work.record_reads == max_reads { return Err(SetFoldError::Invariant); }
            let record = history.records.get(id.get() - 1).ok_or(SetFoldError::Invariant)?;
            work.record_reads += 1;
            if record.interval.end() != Some(expected_end)
                || record.previous.is_some_and(|previous| previous.get() >= id.get()) { return Err(SetFoldError::Invariant); }
            if record.interval.start < start {
                return if expected_end == start { Ok((record.folded, work)) } else { Err(SetFoldError::InvalidCut) };
            }
            expected_end = record.interval.start; work.suffix_records += 1; current = record.previous;
        }
        if expected_end != 0 || start != 0 { return Err(SetFoldError::InvalidCut); }
        Ok((self.empty, work))
    }
}

#[cfg(test)]
#[path = "set_chain_fold_store_tests.rs"]
mod tests;
