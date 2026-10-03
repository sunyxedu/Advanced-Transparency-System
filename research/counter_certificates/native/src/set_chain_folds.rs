//! Original delayed checkpoints, with persistent suffix folds or current-only
//! publication state. Ready roots must come from independent source semantics.
use crate::{Checkpoint, Hash, Interval, SegmentWork, SetChainContext};
use crate::protocol::{checkpoint_from_fold, empty_fold, fold_peak};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SetFoldError { OutsideHistory, InvalidCut, SizeOverflow, Allocation, MissingRoot, Invariant, NoHistory, Failed }

pub fn set_chain_ready_at(interval: Interval) -> Option<usize> {
    let end = interval.end()?;
    if interval.height == 0 { Some(end) } else { end.checked_add(1usize.checked_shl(interval.height)?) }
}

/// Allocation-free greedy geometry. Each next() uses constant native word
/// operations; at most one halving is needed to satisfy base-zero readiness.
#[derive(Clone, Debug)]
pub struct SetReadyRange { start: usize, end: usize, count: usize }
impl SetReadyRange {
    pub fn new(start: usize, end: usize, count: usize) -> Option<Self> {
        (start <= end && end <= count).then_some(Self { start, end, count })
    }
}
impl Iterator for SetReadyRange {
    type Item = Interval;
    fn next(&mut self) -> Option<Interval> {
        if self.start == self.end { return None; }
        let mut height = (self.end - self.start).ilog2().min(self.start.trailing_zeros());
        if height > 0 && (1usize << height) > (self.count - self.start) / 2 { height -= 1; }
        let interval = Interval { start: self.start, height };
        self.start += 1usize << height; Some(interval)
    }
}

/// Largest ready ancestor containing this original source position. For gap
/// g=count-position-1 it inspects O(log(g+2)) candidate ancestors.
pub fn set_chain_anchor_interval(count: usize, position: usize) -> Option<Interval> {
    if position >= count { return None; }
    let mut current = Interval { start: position, height: 0 };
    for height in 1..usize::BITS {
        let size = 1usize << height;
        let parent = Interval { start: position & !(size - 1), height };
        if !set_chain_ready_at(parent).is_some_and(|at| at <= count) { break; }
        current = parent;
    }
    Some(current)
}
pub(crate) fn publication_start(count: usize) -> Option<usize> {
    if count == 0 { return None; }
    let height = count.trailing_zeros().min(count.ilog2().saturating_sub(1));
    if height == 0 { Some(count - 1) } else { count.checked_sub(1usize.checked_shl(height + 1)?) }
}

/// Full-cover comparator/interface. The incremental publisher below does not
/// call this on every append and never reconstructs the unchanged left prefix.
pub fn set_chain_checkpoint(context: SetChainContext, count: usize, roots: &[Hash]) -> Option<Checkpoint> {
    let mut input = roots.iter(); let binding = context.binding(); let mut folded = empty_fold(&binding);
    for interval in SetReadyRange::new(0, count, count)? {
        folded = fold_peak(&binding, interval, folded, *input.next()?);
    }
    if input.next().is_some() { return None; }
    Some(checkpoint_from_fold(&binding, count, folded))
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SetFoldSuffix { pub prefix: Hash, pub roots: Vec<Hash> }
/// Hash authentication of one ORIGINAL cover suffix only. It neither proves
/// source truth nor exclusion; the enclosing query must verify each root's
/// corresponding interval relation and derive its anchor/cut independently.
pub fn verify_set_chain_fold_suffix(context: SetChainContext, cp: Checkpoint, start: usize, proof: &SetFoldSuffix) -> bool {
    if start > cp.count || (start < cp.count && set_chain_anchor_interval(cp.count, start).is_none_or(|i| i.start != start)) {
        return false;
    }
    let binding = context.binding();
    if start == 0 && proof.prefix != empty_fold(&binding) { return false; }
    let mut folded = proof.prefix; let mut roots = proof.roots.iter();
    for interval in SetReadyRange::new(start, cp.count, cp.count).expect("validated suffix range") {
        let Some(&root) = roots.next() else { return false; };
        folded = fold_peak(&binding, interval, folded, root);
    }
    roots.next().is_none() && checkpoint_from_fold(&binding, cp.count, folded) == cp
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SetFoldMode { Historical, Current }
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct SetFoldWork {
    pub updates: usize, pub active_inspections: usize, pub removed: usize, pub added: usize, pub root_lookups: usize,
    pub empty_hashes: usize, pub fold_hashes: usize, pub wrapper_hashes: usize,
    pub active_growths: usize, pub active_items_at_growth: usize,
    pub records: SegmentWork, pub tails: SegmentWork,
}
impl SetFoldWork {
    pub fn hashes(self) -> usize { self.empty_hashes + self.fold_hashes + self.wrapper_hashes }
    pub fn hashed_bytes(self) -> u128 {
        self.empty_hashes as u128 * (b"ats-counter/peak-empty/v1\0".len() + 32) as u128
            + self.fold_hashes as u128 * (b"ats-counter/peak-fold/v1\0".len() + 112) as u128
            + self.wrapper_hashes as u128 * (b"ats-counter/checkpoint/v2\0".len() + 72) as u128
    }
    pub fn sha256_compressions(self) -> u128 {
        self.empty_hashes as u128 * (b"ats-counter/peak-empty/v1\0".len() as u128 + 32 + 9).div_ceil(64)
            + self.fold_hashes as u128 * (b"ats-counter/peak-fold/v1\0".len() as u128 + 112 + 9).div_ceil(64)
            + self.wrapper_hashes as u128 * (b"ats-counter/checkpoint/v2\0".len() as u128 + 72 + 9).div_ceil(64)
    }
}
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct SetFoldQueryWork { pub record_reads: usize, pub suffix_records: usize }
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SetFoldMemory {
    pub active_entries: usize, pub active_capacity: usize, pub records: usize, pub tails: usize,
    pub active_heap_bytes: usize, pub historical_heap_bytes: usize, pub header_bytes: usize,
}
impl SetFoldMemory { pub fn heap_bytes(self) -> usize { self.active_heap_bytes + self.historical_heap_bytes } }

#[path = "set_chain_fold_store.rs"]
mod store;
pub use store::SetFoldPublisher;

#[cfg(test)]
#[path = "set_chain_folds_tests.rs"]
mod tests;
