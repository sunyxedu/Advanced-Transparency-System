//! Original snapshot tables share append-only position/hash/descriptor pools.
//! A caller supplies already sorted canonical global heads, and later resolves
//! retained positions from that SAME immutable global source. No capture or
//! source audit is supplied here. Old descriptors remain usable after failure.
use super::*;

#[derive(Clone, Copy, Debug)]
struct Span { root: HeadSnapshotRoot, row_base: usize, node_base: usize }
#[derive(Clone, Copy, Debug)]
struct Pending {
    cut: usize, expected: usize, seen: usize, previous: Option<Hash>, row_base: usize, node_base: usize,
}
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct HeadSnapshotStoreWork {
    pub starts: usize, pub finishes: usize, pub build: HeadSnapshotBuildWork, pub descriptors: SegmentWork,
}
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct HeadSnapshotStoreMemory {
    pub snapshots: usize, pub rows: usize, pub perfect_nodes: usize, pub pending_rows: usize,
    pub row_heap_bytes: usize, pub node_heap_bytes: usize, pub descriptor_heap_bytes: usize,
    pub frontier_heap_bytes: usize, pub header_bytes: usize,
}
impl HeadSnapshotStoreMemory {
    pub fn heap_bytes(self) -> usize {
        self.row_heap_bytes + self.node_heap_bytes + self.descriptor_heap_bytes + self.frontier_heap_bytes
    }
}

#[derive(Debug)]
pub struct HeadSnapshotStore {
    context: SetChainContext, rows: Segments<usize>, nodes: Segments<Hash>, snapshots: Segments<Span>,
    pending: Option<Pending>, frontier: Vec<(Interval, Hash)>, work: HeadSnapshotStoreWork, failed: bool,
}
impl HeadSnapshotStore {
    pub fn new(context: SetChainContext) -> Self {
        Self { context, rows: Segments::default(), nodes: Segments::default(), snapshots: Segments::default(),
            pending: None, frontier: Vec::new(), work: HeadSnapshotStoreWork::default(), failed: false }
    }
    pub fn len(&self) -> usize { self.snapshots.len() }
    pub fn is_empty(&self) -> bool { self.snapshots.len() == 0 }
    pub fn root(&self, index: usize) -> Option<HeadSnapshotRoot> { self.snapshots.get(index).map(|s| s.root) }
    pub fn work(&self) -> HeadSnapshotStoreWork { self.work }
    /// Reporting walks segment descriptors; begin/push/finish do not call it.
    pub fn memory(&self) -> HeadSnapshotStoreMemory {
        HeadSnapshotStoreMemory { snapshots: self.snapshots.len(), rows: self.rows.len(), perfect_nodes: self.nodes.len(),
            pending_rows: self.pending.map_or(0, |p| p.seen), row_heap_bytes: self.rows.heap_bytes(),
            node_heap_bytes: self.nodes.heap_bytes(), descriptor_heap_bytes: self.snapshots.heap_bytes(),
            frontier_heap_bytes: self.frontier.capacity() * size_of::<(Interval, Hash)>(), header_bytes: size_of::<Self>() }
    }
    /// O(1) body, no per-snapshot vector or full-head allocation. Cuts increase
    /// and cardinalities obey at most one new key per global Event. Canonical
    /// heads and exact cardinalities still require independent source replay.
    pub fn begin(&mut self, cut: usize, distinct: usize) -> Result<()> {
        if self.failed { return Err(HeadSnapshotError::Failed); }
        if self.pending.is_some() { return Err(HeadSnapshotError::Incomplete); }
        if !valid_shape(cut, distinct) { return Err(HeadSnapshotError::InvalidShape); }
        if let Some(previous) = self.snapshots.len().checked_sub(1).and_then(|i| self.snapshots.get(i)) {
            if cut <= previous.root.cut || distinct < previous.root.distinct
                || distinct - previous.root.distinct > cut - previous.root.cut { return Err(HeadSnapshotError::InvalidShape); }
        }
        if !self.frontier.is_empty() { return Err(HeadSnapshotError::Invariant); }
        self.pending = Some(Pending { cut, expected: distinct, seen: 0, previous: None,
            row_base: self.rows.len(), node_base: self.nodes.len() });
        self.work.starts += 1; Ok(())
    }
    pub fn push(&mut self, head: SetChainLeaf) -> Result<()> {
        if self.failed { return Err(HeadSnapshotError::Failed); }
        self.failed = true;
        let result = self.push_inner(head);
        if result.is_ok() { self.failed = false; } result
    }
    fn push_inner(&mut self, head: SetChainLeaf) -> Result<()> {
        let p = self.pending.as_mut().ok_or(HeadSnapshotError::InvalidShape)?;
        if p.seen >= p.expected { return Err(HeadSnapshotError::InvalidRow); }
        if let Some(previous) = p.previous {
            if compare(&previous, &head.event.key, &mut self.work.build.key_comparisons,
                &mut self.work.build.key_bytes) != Ordering::Less { return Err(HeadSnapshotError::Order); }
        }
        let mut hash = leaf(self.context, p.cut, head, &mut self.work.build.hashes).ok_or(HeadSnapshotError::InvalidRow)?;
        self.work.build.row_storage += self.rows.push(head.position).map_err(|_| HeadSnapshotError::SizeOverflow)?;
        let mut interval = Interval { start: p.seen, height: 0 };
        while self.frontier.last().is_some_and(|(other, _)| other.height == interval.height) {
            let (left, left_hash) = self.frontier.pop().unwrap();
            let parent = Interval { start: left.start, height: left.height.checked_add(1).ok_or(HeadSnapshotError::SizeOverflow)? };
            if parent.children() != Some((left, interval)) { return Err(HeadSnapshotError::Invariant); }
            hash = branch(self.context, left_hash, hash, &mut self.work.build.hashes); interval = parent;
            self.work.build.carries += 1;
            self.work.build.node_storage += self.nodes.push(hash).map_err(|_| HeadSnapshotError::SizeOverflow)?;
            self.work.build.node_writes += 1;
        }
        if self.frontier.len() == self.frontier.capacity() {
            let capacity = self.frontier.len().checked_mul(2).ok_or(HeadSnapshotError::SizeOverflow)?.max(1);
            capacity.checked_mul(size_of::<(Interval, Hash)>()).filter(|&n| n <= isize::MAX as usize)
                .ok_or(HeadSnapshotError::SizeOverflow)?;
            self.frontier.try_reserve_exact(capacity - self.frontier.len()).map_err(|_| HeadSnapshotError::Allocation)?;
            self.work.build.frontier_growths += 1; self.work.build.frontier_items_at_growth += self.frontier.len();
        }
        self.frontier.push((interval, hash));
        self.work.build.frontier_peak = self.work.build.frontier_peak.max(self.frontier.len());
        p.seen += 1; p.previous = Some(head.event.key); self.work.build.rows += 1; Ok(())
    }
    /// O(log D) final hash fold, already part of the last capture tick's cost.
    /// Hash/position/descriptor pool growth is charged separately: a descriptor
    /// reallocation can copy O(log(total retained rows/snapshots)) words. No
    /// allocator/free latency or new whole-log append bound is asserted here.
    pub fn finish(&mut self) -> Result<usize> {
        if self.failed { return Err(HeadSnapshotError::Failed); }
        let p = self.pending.ok_or(HeadSnapshotError::InvalidShape)?;
        if p.seen != p.expected { return Err(HeadSnapshotError::Incomplete); }
        self.failed = true;
        let tree = if let Some((_, mut hash)) = self.frontier.pop() {
            while let Some((_, left)) = self.frontier.pop() {
                hash = branch(self.context, left, hash, &mut self.work.build.hashes); self.work.build.final_folds += 1;
            }
            hash
        } else { empty(self.context, &mut self.work.build.hashes) };
        let root = descriptor(self.context, p.cut, p.expected, tree, &mut self.work.build.hashes);
        let index = self.snapshots.len();
        self.work.descriptors += self.snapshots.push(Span { root, row_base: p.row_base, node_base: p.node_base })
            .map_err(|_| HeadSnapshotError::SizeOverflow)?;
        self.pending = None; self.work.finishes += 1; self.failed = false; Ok(index)
    }

    fn row(&self, span: Span, rank: usize, source: &mut impl FnMut(usize) -> Option<SetChainLeaf>,
        work: &mut HeadSnapshotQueryWork) -> Result<SetChainLeaf>
    {
        if rank >= span.root.distinct { return Err(HeadSnapshotError::OutsideRows); }
        let at = span.row_base.checked_add(rank).ok_or(HeadSnapshotError::SizeOverflow)?;
        let &position = self.rows.get(at).ok_or(HeadSnapshotError::Invariant)?; work.rows_read += 1;
        if position >= span.root.cut { return Err(HeadSnapshotError::Invariant); }
        work.source_reads += 1;
        let head = source(position).ok_or(HeadSnapshotError::Invariant)?;
        if head.position != position || head.count == 0 || head.count > position + 1 { return Err(HeadSnapshotError::Invariant); }
        Ok(head)
    }
    fn perfect(&self, span: Span, interval: Interval, source: &mut impl FnMut(usize) -> Option<SetChainLeaf>,
        work: &mut HeadSnapshotQueryWork) -> Result<Hash>
    {
        if interval.end().is_none_or(|e| e > span.root.distinct) { return Err(HeadSnapshotError::Invariant); }
        work.perfect_pieces += 1;
        if interval.height == 0 {
            let head = self.row(span, interval.start, source, work)?;
            leaf(self.context, span.root.cut, head, &mut work.hashes).ok_or(HeadSnapshotError::Invariant)
        } else {
            let offset = completed_node_offset(interval).ok_or(HeadSnapshotError::Invariant)?;
            let at = span.node_base.checked_add(offset).ok_or(HeadSnapshotError::SizeOverflow)?;
            work.nodes_read += 1; self.nodes.get(at).copied().ok_or(HeadSnapshotError::Invariant)
        }
    }
    fn subtree(&self, span: Span, start: usize, length: usize,
        source: &mut impl FnMut(usize) -> Option<SetChainLeaf>, work: &mut HeadSnapshotQueryWork) -> Result<Hash>
    {
        if length.is_power_of_two() { return self.perfect(span, Interval { start, height: length.trailing_zeros() }, source, work); }
        if length == 0 { return Err(HeadSnapshotError::Invariant); }
        let left_len = split(length);
        let left = self.perfect(span, Interval { start, height: left_len.trailing_zeros() }, source, work)?;
        let right = self.subtree(span, start.checked_add(left_len).ok_or(HeadSnapshotError::SizeOverflow)?, length - left_len, source, work)?;
        Ok(branch(self.context, left, right, &mut work.hashes))
    }
    fn opening(&self, span: Span, rank: usize, source: &mut impl FnMut(usize) -> Option<SetChainLeaf>,
        work: &mut HeadSnapshotQueryWork) -> Result<HeadSnapshotOpening>
    {
        let head = self.row(span, rank, source, work)?;
        let capacity = (usize::BITS - span.root.distinct.saturating_sub(1).leading_zeros()) as usize;
        let mut siblings = Vec::new(); siblings.try_reserve_exact(capacity).map_err(|_| HeadSnapshotError::Allocation)?;
        work.allocations += usize::from(capacity > 0); work.capacity_bytes += siblings.capacity() * size_of::<Hash>();
        let (mut start, mut length) = (0, span.root.distinct);
        while length > 1 {
            let left_len = split(length); let middle = start + left_len; work.path_steps += 1;
            if rank < middle { siblings.push(self.subtree(span, middle, length - left_len, source, work)?); length = left_len; }
            else { siblings.push(self.subtree(span, start, left_len, source, work)?); start = middle; length -= left_len; }
        }
        work.sibling_swaps += siblings.len() / 2; siblings.reverse(); work.openings += 1;
        Ok(HeadSnapshotOpening { rank, head, siblings })
    }
    fn locate(&self, span: Span, key: &Hash, source: &mut impl FnMut(usize) -> Option<SetChainLeaf>,
        work: &mut HeadSnapshotQueryWork) -> Result<(usize, Option<SetChainLeaf>)>
    {
        let (mut lo, mut hi) = (0, span.root.distinct);
        while lo < hi {
            let mid = lo + (hi - lo) / 2; let row = self.row(span, mid, source, work)?;
            if compare(&row.event.key, key, &mut work.key_comparisons, &mut work.key_bytes) == Ordering::Less { lo = mid + 1; }
            else { hi = mid; }
        }
        if lo < span.root.distinct {
            let row = self.row(span, lo, source, work)?;
            if compare(&row.event.key, key, &mut work.key_comparisons, &mut work.key_bytes) == Ordering::Equal {
                return Ok((lo, Some(row)));
            }
        }
        Ok((lo, None))
    }
    /// Unauthenticated producer lookup of the original snapshot row, with no
    /// proof allocation or hashing. Canonical immutable source access is required.
    /// An externally checked answer still needs query() and root authentication.
    pub fn get_head(&self, index: usize, key: &Hash, mut source: impl FnMut(usize) -> Option<SetChainLeaf>)
        -> Result<(Option<SetChainLeaf>, HeadSnapshotQueryWork)>
    {
        let span = *self.snapshots.get(index).ok_or(HeadSnapshotError::OutsideRows)?;
        let mut work = HeadSnapshotQueryWork::default(); let (_, answer) = self.locate(span, key, &mut source, &mut work)?;
        Ok((answer, work))
    }
    /// Original descriptor queries use only local rank bounds and immutable
    /// source positions. Future pool growth cannot enlarge the O(log D) search
    /// or opening. Each position read entails one separately counted source read.
    pub fn query(&self, index: usize, key: &Hash, mut source: impl FnMut(usize) -> Option<SetChainLeaf>)
        -> Result<(HeadSnapshotProof, HeadSnapshotQueryWork)>
    {
        let span = *self.snapshots.get(index).ok_or(HeadSnapshotError::OutsideRows)?;
        let mut work = HeadSnapshotQueryWork::default();
        if span.root.distinct == 0 { return Ok((HeadSnapshotProof::Empty, work)); }
        let (lo, found) = self.locate(span, key, &mut source, &mut work)?;
        if found.is_some() { return Ok((HeadSnapshotProof::Present(self.opening(span, lo, &mut source, &mut work)?), work)); }
        let before = if lo == 0 { None } else { Some(self.opening(span, lo - 1, &mut source, &mut work)?) };
        let after = if lo == span.root.distinct { None } else { Some(self.opening(span, lo, &mut source, &mut work)?) };
        Ok((HeadSnapshotProof::Absent { before, after }, work))
    }
}

// Internal nodes are appended in streaming carry order. Before row e there
// are (e-1)-popcount(e-1) completed branches; its height-h branch is carry h.
fn completed_node_offset(interval: Interval) -> Option<usize> {
    if interval.height == 0 { return None; }
    let before = interval.end()?.checked_sub(1)?;
    before.checked_sub(before.count_ones() as usize)?.checked_add(interval.height as usize - 1)
}

#[cfg(test)]
#[path = "head_snapshot_store_tests.rs"]
mod tests;
