//! One-row capture of an old ordered key/value map while the current map changes.
//! Generic copied values are source positions for a producer or current global
//! heads for an auditor. Canonical source/chain semantics belong to the caller.
//! Radix lookup/predecessor search is explicit; no caller sorting is assumed.
use std::mem::size_of;
use std::num::NonZeroUsize;
use crate::{Hash, SegmentWork};
use crate::segments::Segments;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HeadCaptureError { InvalidCut, Incomplete, InvalidValue, SizeOverflow, Invariant, Failed }
type Result<T> = std::result::Result<T, HeadCaptureError>;
type Link = Option<NonZeroUsize>;
fn link(index: usize) -> Result<Link> {
    Ok(Some(NonZeroUsize::new(index.checked_add(1).ok_or(HeadCaptureError::SizeOverflow)?).unwrap()))
}
fn index(link: Link) -> Option<usize> { link.map(|i| i.get() - 1) }
fn bit(key: &Hash, at: u16) -> usize { (key[at as usize / 8] >> (7 - at % 8) & 1) as usize }
fn leaf_ref(i: usize) -> Result<usize> { i.checked_mul(2).and_then(|r| r.checked_add(1)).ok_or(HeadCaptureError::SizeOverflow) }
fn branch_ref(i: usize) -> Result<usize> { i.checked_mul(2).ok_or(HeadCaptureError::SizeOverflow) }

#[derive(Clone, Copy, Debug)]
struct Branch { bit: u16, children: [usize; 2] }
#[derive(Clone, Copy, Debug)]
struct Row<T> { key: Hash, value: T, next: Link, captured_cut: usize, saved: Link }
#[derive(Clone, Copy, Debug)]
struct Saved<T> { value: T, next: Link }
#[derive(Clone, Copy, Debug)]
enum SavedSlot<T> { Live(Saved<T>), Free(Link) }
#[derive(Clone, Copy, Debug)]
struct Pending { cut: usize, limit: usize, seen: usize, cursor: Link, previous: Option<Hash> }

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct HeadCaptureLookupWork { pub branches: usize, pub key_comparisons: usize, pub key_bytes: usize }
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct HeadCaptureWork {
    pub upserts: usize, pub inserts: usize, pub updates: usize, pub value_calls: usize,
    pub search_branches: usize, pub insertion_branches: usize, pub predecessor_branches: usize,
    pub key_comparisons: usize, pub key_bytes: usize, pub differing_bytes: usize,
    pub row_writes: usize, pub branch_writes: usize, pub link_writes: usize,
    pub starts: usize, pub captures: usize, pub saves: usize, pub save_reuses: usize,
    pub saved_consumed: usize, pub peak_saved: usize,
    pub row_storage: SegmentWork, pub branch_storage: SegmentWork, pub saved_storage: SegmentWork,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HeadCaptureMemory {
    pub keys: usize, pub branches: usize, pub saved_slots: usize, pub saved_live: usize,
    pub row_heap_bytes: usize, pub branch_heap_bytes: usize, pub saved_heap_bytes: usize, pub header_bytes: usize,
}
impl HeadCaptureMemory { pub fn heap_bytes(self) -> usize { self.row_heap_bytes + self.branch_heap_bytes + self.saved_heap_bytes } }
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CapturedHead<T> {
    pub key: Hash, pub value: T, pub cut: usize, pub distinct: usize, pub rank: usize, pub finished: bool,
}

#[derive(Debug)]
pub struct HeadCapture<T> {
    rows: Segments<Row<T>>, branches: Segments<Branch>, root: Option<usize>, first: Link,
    saved: Segments<SavedSlot<T>>, free: Link, saved_live: usize,
    pending: Option<Pending>, previous_cut: Option<usize>, work: HeadCaptureWork, failed: bool,
}
impl<T: Copy> Default for HeadCapture<T> { fn default() -> Self { Self::new() } }
impl<T: Copy> HeadCapture<T> {
    pub fn new() -> Self {
        Self { rows: Segments::default(), branches: Segments::default(), root: None, first: None,
            saved: Segments::default(), free: None, saved_live: 0, pending: None, previous_cut: None,
            work: HeadCaptureWork::default(), failed: false }
    }
    pub fn len(&self) -> usize { self.rows.len() }
    pub fn is_empty(&self) -> bool { self.rows.len() == 0 }
    pub fn active(&self) -> bool { self.pending.is_some() }
    pub fn work(&self) -> HeadCaptureWork { self.work }
    /// Reporting walks segment directories, outside the update/capture ledger.
    pub fn memory(&self) -> HeadCaptureMemory {
        HeadCaptureMemory { keys: self.rows.len(), branches: self.branches.len(), saved_slots: self.saved.len(), saved_live: self.saved_live,
            row_heap_bytes: self.rows.heap_bytes(), branch_heap_bytes: self.branches.heap_bytes(),
            saved_heap_bytes: self.saved.heap_bytes(), header_bytes: size_of::<Self>() }
    }
    fn candidate(&self, key: &Hash) -> Option<(usize, usize)> {
        let mut node = self.root?; let mut steps = 0;
        while node & 1 == 0 {
            let b = self.branches[node / 2]; node = b.children[bit(key, b.bit)]; steps += 1;
        }
        Some((node / 2, steps))
    }
    /// Deterministic O(key bits) lookup, including adversarial digest keys.
    /// Exact-byte comparison is charged; no expected O(log D) claim is made.
    pub fn get(&self, key: &Hash) -> Result<(Option<(usize, T)>, HeadCaptureLookupWork)> {
        if self.failed { return Err(HeadCaptureError::Failed); }
        let mut work = HeadCaptureLookupWork::default();
        let Some((id, branches)) = self.candidate(key) else { return Ok((None, work)); };
        work.branches = branches;
        let equal = compare(&self.rows[id].key, key, &mut work.key_comparisons, &mut work.key_bytes).is_eq();
        Ok((equal.then_some((id, self.rows[id].value)), work))
    }
    fn maximum(&mut self, mut node: usize) -> usize {
        while node & 1 == 0 { self.work.predecessor_branches += 1; node = self.branches[node / 2].children[1]; }
        node / 2
    }
    fn save_before_change(&mut self, id: usize) -> Result<()> {
        let Some(p) = self.pending else { return Ok(()); };
        let row = self.rows[id];
        if id >= p.limit || row.captured_cut == p.cut || row.saved.is_some() { return Ok(()); }
        let old = Saved { value: row.value, next: row.next };
        let slot = if let Some(at) = index(self.free) {
            let SavedSlot::Free(next) = self.saved[at] else { return Err(HeadCaptureError::Invariant); };
            self.free = next; self.saved[at] = SavedSlot::Live(old); self.work.save_reuses += 1; at
        } else {
            let at = self.saved.len();
            self.work.saved_storage += self.saved.push(SavedSlot::Live(old)).map_err(|_| HeadCaptureError::SizeOverflow)?; at
        };
        self.rows[id].saved = link(slot)?; self.work.row_writes += 1;
        self.saved_live += 1; self.work.saves += 1; self.work.peak_saved = self.work.peak_saved.max(self.saved_live); Ok(())
    }
    /// Calls value exactly once with the old same-key value (or None for birth).
    /// There are <=256 branches in each radix walk, <=32 differing-byte reads,
    /// and at most one first-write save. Callback work, value width and storage
    /// allocation/directory growth remain separate. Errors/unwinds poison writes.
    pub fn upsert_with(&mut self, key: Hash, value: impl FnOnce(Option<T>) -> Option<T>) -> Result<(usize, T)> {
        if self.failed { return Err(HeadCaptureError::Failed); }
        self.failed = true; let result = self.upsert_inner(key, value);
        if result.is_ok() { self.failed = false; } result
    }
    fn upsert_inner(&mut self, key: Hash, value: impl FnOnce(Option<T>) -> Option<T>) -> Result<(usize, T)> {
        self.work.upserts += 1;
        let Some((existing, steps)) = self.candidate(&key) else {
            self.work.value_calls += 1; let value = value(None).ok_or(HeadCaptureError::InvalidValue)?;
            self.work.row_storage += self.rows.push(Row { key, value, next: None, captured_cut: 0, saved: None })
                .map_err(|_| HeadCaptureError::SizeOverflow)?;
            self.root = Some(leaf_ref(0)?); self.first = link(0)?; self.work.inserts += 1; self.work.row_writes += 1;
            return Ok((0, value));
        };
        self.work.search_branches += steps;
        if compare(&self.rows[existing].key, &key, &mut self.work.key_comparisons, &mut self.work.key_bytes).is_eq() {
            self.work.value_calls += 1; let value = value(Some(self.rows[existing].value)).ok_or(HeadCaptureError::InvalidValue)?;
            self.save_before_change(existing)?; self.rows[existing].value = value;
            self.work.updates += 1; self.work.row_writes += 1; return Ok((existing, value));
        }
        let differing = self.rows[existing].key.iter().zip(&key).enumerate().find_map(|(i, (&a, &b))| {
            self.work.differing_bytes += 1;
            (a != b).then(|| (8 * i) as u16 + (a ^ b).leading_zeros() as u16)
        }).ok_or(HeadCaptureError::Invariant)?;
        let mut at = self.root.unwrap(); let mut parent = None; let mut earlier = None;
        while at & 1 == 0 {
            self.work.insertion_branches += 1;
            let b = self.branches[at / 2]; if b.bit >= differing { break; }
            let direction = bit(&key, b.bit);
            if direction == 1 { earlier = Some(b.children[0]); }
            parent = Some((at / 2, direction)); at = b.children[direction];
        }
        let direction = bit(&key, differing);
        let predecessor = if direction == 1 { Some(self.maximum(at)) } else { earlier.map(|node| self.maximum(node)) };
        let successor = predecessor.map_or(self.first, |id| self.rows[id].next);
        if predecessor.is_some_and(|id| compare(&self.rows[id].key, &key,
            &mut self.work.key_comparisons, &mut self.work.key_bytes).is_ge())
            || index(successor).is_some_and(|id| compare(&key, &self.rows[id].key,
                &mut self.work.key_comparisons, &mut self.work.key_bytes).is_ge()) { return Err(HeadCaptureError::Invariant); }
        let id = self.rows.len(); let leaf = leaf_ref(id)?; let new_link = link(id)?; let branch = branch_ref(self.branches.len())?;
        self.work.value_calls += 1; let value = value(None).ok_or(HeadCaptureError::InvalidValue)?;
        let mut children = [at, at]; children[direction] = leaf;
        self.work.row_storage += self.rows.push(Row { key, value, next: successor, captured_cut: 0, saved: None })
            .map_err(|_| HeadCaptureError::SizeOverflow)?;
        self.work.branch_storage += self.branches.push(Branch { bit: differing, children }).map_err(|_| HeadCaptureError::SizeOverflow)?;
        if let Some(id) = predecessor { self.save_before_change(id)?; self.rows[id].next = new_link; self.work.row_writes += 1; }
        else { self.first = new_link; }
        if let Some((id, direction)) = parent { self.branches[id].children[direction] = branch; self.work.branch_writes += 1; }
        else { self.root = Some(branch); }
        self.work.inserts += 1; self.work.row_writes += 1; self.work.branch_writes += 1; self.work.link_writes += 1;
        Ok((id, value))
    }
    /// O(1) body: freeze first ID and current row count. No source sort, head
    /// copy, flag reset, saved-pool reset or per-row initialization occurs here.
    /// Returns the exact number of advance_one calls needed for completion.
    pub fn begin(&mut self, cut: usize) -> Result<usize> {
        if self.failed { return Err(HeadCaptureError::Failed); }
        if self.pending.is_some() { return Err(HeadCaptureError::Incomplete); }
        if (self.rows.len() == 0) != (cut == 0) || self.rows.len() > cut
            || self.previous_cut.is_some_and(|p| cut <= p) { return Err(HeadCaptureError::InvalidCut); }
        if self.saved_live != 0 || (self.rows.len() == 0) != self.first.is_none() { return Err(HeadCaptureError::Invariant); }
        self.pending = self.first.map(|cursor| Pending { cut, limit: self.rows.len(), seen: 0, cursor: Some(cursor), previous: None });
        self.previous_cut = Some(cut); self.work.starts += 1; Ok(self.rows.len())
    }
    pub fn advance_one(&mut self) -> Result<Option<CapturedHead<T>>> {
        if self.failed { return Err(HeadCaptureError::Failed); }
        self.failed = true; let result = self.advance_inner();
        if result.is_ok() { self.failed = false; } result
    }
    fn advance_inner(&mut self) -> Result<Option<CapturedHead<T>>> {
        let Some(mut p) = self.pending else { return Ok(None); };
        let id = index(p.cursor).ok_or(HeadCaptureError::Invariant)?;
        if id >= p.limit || p.seen >= p.limit { return Err(HeadCaptureError::Invariant); }
        let row = self.rows[id]; if row.captured_cut == p.cut { return Err(HeadCaptureError::Invariant); }
        if p.previous.is_some_and(|before| compare(&before, &row.key, &mut self.work.key_comparisons,
            &mut self.work.key_bytes).is_ge()) { return Err(HeadCaptureError::Invariant); }
        let old = if let Some(at) = index(row.saved) {
            let SavedSlot::Live(old) = self.saved[at] else { return Err(HeadCaptureError::Invariant); };
            self.saved[at] = SavedSlot::Free(self.free); self.free = link(at)?;
            self.saved_live = self.saved_live.checked_sub(1).ok_or(HeadCaptureError::Invariant)?;
            self.rows[id].saved = None; self.work.saved_consumed += 1; old
        } else { Saved { value: row.value, next: row.next } };
        let rank = p.seen; p.seen += 1; p.cursor = old.next; p.previous = Some(row.key);
        self.rows[id].captured_cut = p.cut; self.work.row_writes += 1; self.work.captures += 1;
        let finished = p.cursor.is_none();
        if (finished && (p.seen != p.limit || self.saved_live != 0)) || (!finished && p.seen == p.limit) { return Err(HeadCaptureError::Invariant); }
        self.pending = (!finished).then_some(p);
        Ok(Some(CapturedHead { key: row.key, value: old.value, cut: p.cut, distinct: p.limit, rank, finished }))
    }
}

fn compare(a: &Hash, b: &Hash, comparisons: &mut usize, bytes: &mut usize) -> std::cmp::Ordering {
    *comparisons += 1;
    for (&x, &y) in a.iter().zip(b) { *bytes += 1; if x != y { return x.cmp(&y); } }
    std::cmp::Ordering::Equal
}

#[cfg(test)]
#[path = "head_capture_tests.rs"]
mod tests;
