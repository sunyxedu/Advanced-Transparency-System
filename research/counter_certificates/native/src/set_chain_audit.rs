//! Own-source eager replay. Current heads, live runs, four recent roots per
//! height and current folds; no source history, postings tails or old helpers.
use super::*;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct SetChainAuditWork {
    pub build: SetChainBuildWork, pub head_reads: usize, pub head_updates: usize, pub head_storage: SegmentWork,
    pub transcript_entries: usize, pub root_writes: usize, pub root_growths: usize, pub root_items_at_growth: usize,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SetChainAuditMemory {
    pub heads: usize, pub live_runs: usize, pub live_rows: usize, pub live_row_capacity: usize,
    pub root_heights: usize, pub cached_roots: usize, pub head_heap_bytes: usize, pub directory_heap_bytes: usize,
    pub frontier_heap_bytes: usize, pub root_heap_bytes: usize, pub publication: SetFoldMemory, pub header_bytes: usize,
}
impl SetChainAuditMemory { pub fn heap_bytes(self) -> usize {
    self.head_heap_bytes + self.directory_heap_bytes + self.frontier_heap_bytes + self.root_heap_bytes + self.publication.heap_bytes()
} }

type RootRow = [Option<(Interval, Hash)>; 4];
#[derive(Debug, Default)]
struct RootRing { rows: Vec<RootRow> }
impl RootRing {
    fn put(&mut self, interval: Interval, root: Hash, work: &mut SetChainAuditWork) -> Result<()> {
        interval.end().ok_or(SetChainArchiveError::Invariant)?;
        let height = interval.height as usize;
        if height > self.rows.len() { return Err(SetChainArchiveError::Invariant); }
        if height == self.rows.len() {
            if self.rows.len() == self.rows.capacity() {
                let cap = self.rows.len().checked_mul(2).ok_or(SetChainArchiveError::SizeOverflow)?.max(1);
                self.rows.try_reserve_exact(cap - self.rows.len()).map_err(|_| SetChainArchiveError::Allocation)?;
                work.root_growths += 1; work.root_items_at_growth += self.rows.len();
            }
            self.rows.push([None; 4]);
        }
        let slot = (interval.start >> height) & 3;
        if self.rows[height][slot].is_some_and(|(i, _)| i.start >= interval.start) { return Err(SetChainArchiveError::Invariant); }
        self.rows[height][slot] = Some((interval, root)); work.root_writes += 1; Ok(())
    }
    fn get(&self, interval: Interval) -> Option<Hash> {
        interval.end()?;
        let &(i, root) = self.rows.get(interval.height as usize)?.get((interval.start >> interval.height) & 3)?.as_ref()?;
        (i == interval).then_some(root)
    }
}

#[derive(Debug)]
pub struct SetChainAudit {
    context: SetChainContext, heads: Segments<SetChainHead>, directory: Directory,
    frontier: Frontier, roots: RootRing, publisher: SetFoldPublisher,
    pub(super) work: SetChainAuditWork, pub(super) failed: bool,
}
impl SetChainAudit {
    pub fn new(context: SetChainContext) -> Self {
        Self { context, heads: Segments::default(), directory: Directory::default(), frontier: Vec::new(),
            roots: RootRing::default(), publisher: SetFoldPublisher::new(context, SetFoldMode::Current),
            work: SetChainAuditWork::default(), failed: false }
    }
    pub fn current(&self) -> Result<Checkpoint> {
        if self.failed { Err(SetChainArchiveError::Failed) } else { Ok(self.publisher.current()?) }
    }
    pub fn work(&self) -> SetChainAuditWork {
        let build = SetChainBuildWork { directory_storage: self.directory.work(), directory_traversal: self.directory.traversal_work(),
            posting_tail_allocations: self.directory.tail_allocations(), publication: self.publisher.work(), ..self.work.build };
        SetChainAuditWork { build, ..self.work }
    }
    pub fn memory(&self) -> SetChainAuditMemory {
        SetChainAuditMemory { heads: self.heads.len(), live_runs: self.frontier.len(),
            live_rows: self.frontier.iter().map(|(r, _)| r.entries().len()).sum(),
            live_row_capacity: self.frontier.iter().map(|(r, _)| r.memory().entry_capacity).sum(),
            root_heights: self.roots.rows.len(), cached_roots: self.roots.rows.iter().flatten().filter(|r| r.is_some()).count(),
            head_heap_bytes: self.heads.heap_bytes(), directory_heap_bytes: self.directory.heap_bytes(),
            frontier_heap_bytes: self.frontier.capacity() * size_of::<(SetRun, Hash)>()
                + self.frontier.iter().map(|(r, _)| r.memory().heap_bytes).sum::<usize>(),
            root_heap_bytes: self.roots.rows.capacity() * size_of::<RootRow>(), publication: self.publisher.memory(), header_bytes: size_of::<Self>() }
    }
    pub(super) fn ingest(&mut self, event: Event) -> Result<(SetRun, Hash)> {
        let position = self.publisher.current()?.count;
        position.checked_add(1).ok_or(SetChainArchiveError::SizeOverflow)?;
        let (ids, branches) = self.directory.get(&event.key); let id = ids.last().copied();
        self.work.build.head_branches += branches;
        self.work.build.head_key_comparisons += usize::from(self.directory.distinct() > 0);
        let previous = id.map(|i| { self.work.head_reads += 1; self.heads[i] });
        let leaf = SetChainLeaf::next(self.context, position, event, previous).ok_or(SetChainArchiveError::Invariant)?;
        self.work.build.empty_head_hashes += usize::from(previous.is_none()); self.work.build.chain_hashes += 1;
        if let Some(i) = id { self.heads[i] = leaf.summary(); }
        else {
            let i = self.heads.len();
            if self.directory.append(event.key, i)? != i { return Err(SetChainArchiveError::Invariant); }
            self.work.head_storage += self.heads.push(leaf.summary())?;
        }
        self.work.head_updates += 1;
        let root = leaf.hash(self.context).ok_or(SetChainArchiveError::Invariant)?; self.work.build.leaf_hashes += 1;
        let run = SetRun::leaf(position, event.key)?; self.work.build.leaf_run_allocations += 1;
        self.roots.put(run.interval(), root, &mut self.work)?;
        Ok((run, root))
    }
    pub(super) fn accept(&mut self, product: SetIntervalProduct) -> Result<(SetRun, Hash)> {
        if product.table.is_some() { return Err(SetChainArchiveError::Invariant); }
        self.roots.put(product.interval, product.root, &mut self.work)?; Ok((product.run, product.root))
    }
    pub(super) fn publish(&mut self, expected: Checkpoint) -> Result<Checkpoint> {
        let checkpoint = self.publisher.advance(expected.count, |i| {
            self.work.build.publication_root_reads += 1; self.roots.get(i)
        })?;
        if checkpoint != expected { return Err(SetChainArchiveError::RootMismatch); }
        self.work.build.events += 1; self.failed = false; Ok(checkpoint)
    }
    /// The event comes from this auditor's source feed. Only selected seeds and
    /// the proposed checkpoint come from the producer. No certificate is issued
    /// here; external source authentication and a signing policy are separate.
    pub fn append(&mut self, event: Event, transcript: &SetChainAppend) -> Result<Checkpoint> {
        if self.failed { return Err(SetChainArchiveError::Failed); }
        self.failed = true;
        let count = self.publisher.current()?.count.checked_add(1).ok_or(SetChainArchiveError::SizeOverflow)?;
        if transcript.checkpoint.count != count || transcript.seeds.len() != count.trailing_zeros() as usize {
            return Err(SetChainArchiveError::InvalidTranscript);
        }
        for (j, seed) in transcript.seeds.iter().enumerate() {
            self.work.transcript_entries += 1;
            let height = (j + 1) as u32; let expected = Interval { start: count - (1usize << height), height };
            if seed.interval != expected { return Err(SetChainArchiveError::InvalidTranscript); }
        }
        let (run, root) = self.ingest(event)?;
        push_frontier(&mut self.frontier, (run, root), &mut self.work.build)?;
        let mut seeds = transcript.seeds.iter();
        while front_carries(&self.frontier) {
            let right = self.frontier.pop().unwrap(); let left = self.frontier.pop().unwrap();
            let seed = seeds.next().ok_or(SetChainArchiveError::InvalidTranscript)?;
            let product = build_interval(self.context, left, right, PackedSetMode::Root, 1,
                |i, t| (i == seed.interval && t == 0).then_some(seed.seed), &mut self.work.build.intervals)?;
            let ready = self.accept(product)?; push_frontier(&mut self.frontier, ready, &mut self.work.build)?;
        }
        if seeds.next().is_some() { return Err(SetChainArchiveError::InvalidTranscript); }
        self.publish(transcript.checkpoint)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    // Independent recursive readiness, rather than SetReadyRange or the
    // publication-start formula. Cover roots may be much older than a carry.
    fn cover(interval: Interval, count: usize, result: &mut Vec<Interval>) {
        if interval.start >= count { return; }
        let end = interval.end().unwrap(); let mass = end - interval.start;
        if end <= count && (interval.height == 0 || end.checked_add(mass).is_some_and(|at| at <= count)) {
            result.push(interval);
        } else if let Some((left, right)) = interval.children() { cover(left, count, result); cover(right, count, result); }
    }
    #[test]
    fn current_root_ring_retains_every_independent_ready_cover_without_history() {
        let mut ring = RootRing::default(); let mut work = SetChainAuditWork::default(); let mut checks = 0;
        for count in 1..=16387usize {
            for height in 0..=count.trailing_zeros() {
                let i = Interval { start: count - (1usize << height), height };
                let root = crate::set_chain_oracle::seed(i, 0); ring.put(i, root, &mut work).unwrap();
            }
            let mut expected = Vec::new();
            cover(Interval { start: 0, height: count.next_power_of_two().trailing_zeros() }, count, &mut expected);
            assert_eq!(expected, SetReadyRange::new(0, count, count).unwrap().collect::<Vec<_>>());
            for i in expected { assert_eq!(ring.get(i), Some(crate::set_chain_oracle::seed(i, 0))); checks += 1; }
            assert_eq!(ring.rows.len(), count.ilog2() as usize + 1);
            assert!(ring.rows.capacity() < 2 * ring.rows.len() + 1);
        }
        assert_eq!(work.root_writes, 2 * 16387 - 16387usize.count_ones() as usize);
        assert!(work.root_items_at_growth < 2 * ring.rows.len());
        assert!(ring.get(Interval { start: 0, height: 0 }).is_none());
        assert!(ring.get(Interval { start: 1, height: 1 }).is_none());
        assert!(ring.get(Interval { start: 0, height: usize::BITS }).is_none());
        println!("set-chain-root-ring: {checks} independent current-cover roots, 16387 appends");
    }
}
