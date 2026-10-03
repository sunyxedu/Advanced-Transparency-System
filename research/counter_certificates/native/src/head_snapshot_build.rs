//! Streaming sorted rows with the final frontier fold explicitly charged.
use super::*;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HeadSnapshotMode { Table, Root }
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct HeadSnapshotBuildWork {
    pub rows: usize, pub key_comparisons: usize, pub key_bytes: usize,
    pub carries: usize, pub final_folds: usize, pub node_writes: usize,
    pub frontier_growths: usize, pub frontier_items_at_growth: usize, pub frontier_peak: usize,
    pub row_storage: SegmentWork, pub node_storage: SegmentWork, pub hashes: HeadSnapshotHashWork,
}
impl std::ops::AddAssign for HeadSnapshotBuildWork {
    fn add_assign(&mut self, other: Self) {
        macro_rules! add { ($($f:ident),*) => { $(self.$f += other.$f;)* }; }
        add!(rows, key_comparisons, key_bytes, carries, final_folds, node_writes,
            frontier_growths, frontier_items_at_growth);
        self.frontier_peak = self.frontier_peak.max(other.frontier_peak);
        self.row_storage += other.row_storage; self.node_storage += other.node_storage;
        self.hashes.global_leaves += other.hashes.global_leaves; self.hashes.branches += other.hashes.branches;
        self.hashes.empty += other.hashes.empty; self.hashes.descriptors += other.hashes.descriptors;
    }
}
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct HeadSnapshotMemory {
    pub rows: usize, pub perfect_nodes: usize, pub row_heap_bytes: usize, pub node_heap_bytes: usize,
    pub frontier_heap_bytes: usize, pub header_bytes: usize,
}
impl HeadSnapshotMemory {
    pub fn heap_bytes(self) -> usize { self.row_heap_bytes + self.node_heap_bytes + self.frontier_heap_bytes }
}
#[derive(Debug)]
pub enum HeadSnapshotProduct { Table(HeadSnapshot), Root(HeadSnapshotRoot) }
impl HeadSnapshotProduct {
    pub fn root(&self) -> HeadSnapshotRoot { match self { Self::Table(t) => t.root(), Self::Root(r) => *r } }
}
#[derive(Debug, Default)]
struct Storage { rows: Segments<SetChainLeaf>, nodes: NodeSlots<Hash> }

/// Each push consumes one already sorted head and O(log D) worst carry/storage
/// work; all D pushes plus finish use O(D) body work. Root mode retains O(log D)
/// hashes, table mode O(D) rows/hashes. Allocation/free latency is separate.
/// A failed push poisons the builder; no accepted root exists before finish.
#[derive(Debug)]
pub struct HeadSnapshotBuilder {
    context: SetChainContext, cut: usize, expected: usize, seen: usize, previous: Option<Hash>,
    frontier: Vec<(Interval, Hash)>, storage: Option<Storage>, work: HeadSnapshotBuildWork, failed: bool,
}
impl HeadSnapshotBuilder {
    pub fn new(context: SetChainContext, cut: usize, distinct: usize, mode: HeadSnapshotMode) -> Result<Self> {
        if !valid_shape(cut, distinct) { return Err(HeadSnapshotError::InvalidShape); }
        Ok(Self { context, cut, expected: distinct, seen: 0, previous: None, frontier: Vec::new(),
            storage: (mode == HeadSnapshotMode::Table).then(Storage::default),
            work: HeadSnapshotBuildWork::default(), failed: false })
    }
    pub fn len(&self) -> usize { self.seen }
    pub fn is_empty(&self) -> bool { self.seen == 0 }
    pub fn work(&self) -> HeadSnapshotBuildWork { self.work }
    /// Capacity reporting walks segment descriptors, outside the append ledger.
    pub fn memory(&self) -> HeadSnapshotMemory {
        let (rows, row_heap_bytes, node_heap_bytes) = self.storage.as_ref()
            .map_or((0, 0, 0), |s| (s.rows.len(), s.rows.heap_bytes(), s.nodes.heap_bytes()));
        HeadSnapshotMemory { rows, perfect_nodes: self.work.node_writes, row_heap_bytes, node_heap_bytes,
            frontier_heap_bytes: self.frontier.capacity() * size_of::<(Interval, Hash)>(), header_bytes: size_of::<Self>() }
    }
    pub fn push(&mut self, head: SetChainLeaf) -> Result<()> {
        if self.failed { return Err(HeadSnapshotError::Failed); }
        // Also protects a caller catching an allocation panic after partial work.
        self.failed = true;
        let result = self.push_inner(head);
        if result.is_ok() { self.failed = false; }
        result
    }
    fn push_inner(&mut self, head: SetChainLeaf) -> Result<()> {
        if self.seen >= self.expected { return Err(HeadSnapshotError::InvalidRow); }
        if let Some(previous) = self.previous {
            if compare(&previous, &head.event.key, &mut self.work.key_comparisons, &mut self.work.key_bytes) != Ordering::Less {
                return Err(HeadSnapshotError::Order);
            }
        }
        let mut hash = leaf(self.context, self.cut, head, &mut self.work.hashes).ok_or(HeadSnapshotError::InvalidRow)?;
        let count = self.seen.checked_add(1).ok_or(HeadSnapshotError::SizeOverflow)?;
        if let Some(storage) = &mut self.storage {
            self.work.row_storage += storage.rows.push(head).map_err(|_| HeadSnapshotError::SizeOverflow)?;
            self.work.node_storage += storage.nodes.reserve_next(count).map_err(|_| HeadSnapshotError::Invariant)?;
        }
        let mut interval = Interval { start: self.seen, height: 0 };
        while self.frontier.last().is_some_and(|(other, _)| other.height == interval.height) {
            let (left, left_hash) = self.frontier.pop().unwrap();
            let parent = Interval { start: left.start, height: left.height.checked_add(1).ok_or(HeadSnapshotError::SizeOverflow)? };
            if parent.children() != Some((left, interval)) { return Err(HeadSnapshotError::Invariant); }
            hash = branch(self.context, left_hash, hash, &mut self.work.hashes); interval = parent; self.work.carries += 1;
            if let Some(storage) = &mut self.storage {
                storage.nodes.publish(interval, hash).map_err(|_| HeadSnapshotError::Invariant)?; self.work.node_writes += 1;
            }
        }
        if self.frontier.len() == self.frontier.capacity() {
            let capacity = self.frontier.len().checked_mul(2).ok_or(HeadSnapshotError::SizeOverflow)?.max(1);
            capacity.checked_mul(size_of::<(Interval, Hash)>()).filter(|&n| n <= isize::MAX as usize)
                .ok_or(HeadSnapshotError::SizeOverflow)?;
            self.frontier.try_reserve_exact(capacity - self.frontier.len()).map_err(|_| HeadSnapshotError::Allocation)?;
            self.work.frontier_growths += 1; self.work.frontier_items_at_growth += self.frontier.len();
        }
        self.frontier.push((interval, hash)); self.work.frontier_peak = self.work.frontier_peak.max(self.frontier.len());
        self.seen = count; self.previous = Some(head.event.key); self.work.rows += 1;
        Ok(())
    }
    /// Returns final work including the right-to-left peak fold and descriptor.
    /// A separate call does not make this O(log D) finishing work disappear from
    /// the last capture tick's budget. Empty snapshots use exactly two hashes.
    fn finish_root(&mut self) -> Result<HeadSnapshotRoot> {
        if self.failed { return Err(HeadSnapshotError::Failed); }
        if self.seen != self.expected { return Err(HeadSnapshotError::Incomplete); }
        self.failed = true;
        let tree = if let Some((_, mut hash)) = self.frontier.pop() {
            while let Some((_, left)) = self.frontier.pop() {
                hash = branch(self.context, left, hash, &mut self.work.hashes); self.work.final_folds += 1;
            }
            hash
        } else { empty(self.context, &mut self.work.hashes) };
        Ok(descriptor(self.context, self.cut, self.expected, tree, &mut self.work.hashes))
    }
    pub fn finish(mut self) -> Result<(HeadSnapshotProduct, HeadSnapshotBuildWork)> {
        let root = self.finish_root()?;
        let product = match self.storage {
            Some(storage) => HeadSnapshotProduct::Table(HeadSnapshot { context: self.context, root, rows: storage.rows, nodes: storage.nodes }),
            None => HeadSnapshotProduct::Root(root),
        };
        Ok((product, self.work))
    }
    /// Current-only stage transition. Finalizes this complete root and reuses
    /// its now-empty frontier for the next increasing source cut. No root/table
    /// history or per-stage frontier allocation is introduced. Returned work
    /// belongs to the completed stage; the next stage starts a fresh ledger.
    pub fn finish_root_and_restart(mut self, cut: usize, distinct: usize)
        -> Result<(HeadSnapshotRoot, HeadSnapshotBuildWork, Self)>
    {
        if self.storage.is_some() || !valid_shape(cut, distinct) || cut <= self.cut || distinct < self.expected
            || distinct - self.expected > cut - self.cut { return Err(HeadSnapshotError::InvalidShape); }
        let root = self.finish_root()?; let work = self.work;
        self.cut = cut; self.expected = distinct; self.seen = 0; self.previous = None;
        self.work = HeadSnapshotBuildWork::default(); self.failed = false;
        Ok((root, work, self))
    }
}
