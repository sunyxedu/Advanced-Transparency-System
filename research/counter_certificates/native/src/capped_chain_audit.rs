//! Current-only own-source replay of head epochs and mixed chronology. It
//! derives D_e and every branch type itself. Producer input contains only the
//! selected seeds of indexed intervals and the proposed wrapped checkpoint.
use super::*;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct CappedAuditWork {
    pub heads: HeadEpochAuditWork, pub chronology: CappedChronologyWork,
    pub transcript_entries: usize, pub root_writes: usize, pub root_growths: usize, pub root_items_at_growth: usize,
}
impl CappedAuditWork {
    pub fn hashes(self) -> usize { self.heads.hashes() + self.chronology.hashes() }
    pub fn hashed_bytes(self) -> u128 { self.heads.hashed_bytes() + self.chronology.hashed_bytes() }
    pub fn sha256_compressions(self) -> u128 { self.heads.sha256_compressions() + self.chronology.sha256_compressions() }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CappedAuditMemory {
    pub heads: HeadEpochAuditMemory, pub frontier_entries: usize, pub live_runs: usize,
    pub live_rows: usize, pub live_row_capacity: usize, pub frontier_heap_bytes: usize,
    pub root_heights: usize, pub cached_roots: usize, pub root_heap_bytes: usize,
    pub publication: SetFoldMemory, pub header_bytes: usize,
}
impl CappedAuditMemory { pub fn heap_bytes(self) -> usize {
    self.heads.heap_bytes() + self.frontier_heap_bytes + self.root_heap_bytes + self.publication.heap_bytes()
} }
type RootRow = [Option<(Interval, Hash)>; 4];
#[derive(Debug, Default)]
struct RootRing { rows: Vec<RootRow> }
impl RootRing {
    fn put(&mut self, interval: Interval, root: Hash, work: &mut CappedAuditWork) -> Result<()> {
        interval.end().ok_or(CappedArchiveError::Invariant)?; let height = interval.height as usize;
        if height > self.rows.len() { return Err(CappedArchiveError::Invariant); }
        if height == self.rows.len() {
            if self.rows.len() == self.rows.capacity() {
                let cap = self.rows.len().checked_mul(2).ok_or(CappedArchiveError::SizeOverflow)?.max(1);
                cap.checked_mul(size_of::<RootRow>()).filter(|&b| b <= isize::MAX as usize).ok_or(CappedArchiveError::SizeOverflow)?;
                self.rows.try_reserve_exact(cap - self.rows.len()).map_err(|_| CappedArchiveError::Allocation)?;
                work.root_growths += 1; work.root_items_at_growth += self.rows.len();
            }
            self.rows.push([None; 4]);
        }
        let slot = (interval.start >> height) & 3;
        if self.rows[height][slot].is_some_and(|(i, _)| i.start >= interval.start) { return Err(CappedArchiveError::Invariant); }
        self.rows[height][slot] = Some((interval, root)); work.root_writes += 1; Ok(())
    }
    fn get(&self, interval: Interval) -> Option<Hash> {
        interval.end()?;
        let &(i, root) = self.rows.get(interval.height as usize)?.get((interval.start >> interval.height) & 3)?.as_ref()?;
        (i == interval).then_some(root)
    }
}

#[derive(Debug)]
pub struct CappedChainAudit {
    context: CappedChainContext, heads: HeadEpochAudit, frontier: Frontier, roots: RootRing,
    publisher: SetFoldPublisher, current: Checkpoint, pub(super) work: CappedAuditWork, pub(super) failed: bool,
}
impl CappedChainAudit {
    pub fn new(context: CappedChainContext) -> Result<Self> {
        let heads = HeadEpochAudit::new(context.chain())?;
        let publisher = SetFoldPublisher::new(context.chain(), SetFoldMode::Current);
        let current = heads.current()?.endpoint(publisher.current()?).and_then(|e| e.checkpoint(context))
            .ok_or(CappedArchiveError::Invariant)?;
        Ok(Self { context, heads, frontier: Vec::new(), roots: RootRing::default(), publisher, current,
            work: CappedAuditWork { chronology: CappedChronologyWork { endpoint_hashes: 1, ..Default::default() }, ..Default::default() }, failed: false })
    }
    pub fn current(&self) -> Result<Checkpoint> { if self.failed { Err(CappedArchiveError::Failed) } else { Ok(self.current) } }
    pub fn context(&self) -> CappedChainContext { self.context }
    pub fn work(&self) -> CappedAuditWork {
        CappedAuditWork { heads: self.heads.work(), chronology: CappedChronologyWork {
            publication: self.publisher.work(), ..self.work.chronology }, ..self.work }
    }
    pub fn memory(&self) -> CappedAuditMemory {
        CappedAuditMemory { heads: self.heads.memory(), frontier_entries: self.frontier.len(),
            live_runs: self.frontier.iter().filter(|f| f.run.is_some()).count(),
            live_rows: self.frontier.iter().filter_map(|f| f.run.as_ref()).map(|r| r.entries().len()).sum(),
            live_row_capacity: self.frontier.iter().filter_map(|f| f.run.as_ref()).map(|r| r.memory().entry_capacity).sum(),
            frontier_heap_bytes: frontier_heap(&self.frontier), root_heights: self.roots.rows.len(),
            cached_roots: self.roots.rows.iter().flatten().filter(|r| r.is_some()).count(),
            root_heap_bytes: self.roots.rows.capacity() * size_of::<RootRow>(), publication: self.publisher.memory(), header_bytes: size_of::<Self>() }
    }
    pub(super) fn ingest(&mut self, event: Event) -> Result<(HeadEpochFrame, Front)> {
        let update = self.heads.append(event)?;
        let front = leaf_front(self.context, update.leaf, &mut self.work.chronology)?;
        self.roots.put(front.interval, front.root, &mut self.work)?; Ok((update.frame, front))
    }
    pub(super) fn accept(&mut self, front: Front, table: Option<SetIntervalTable>) -> Result<Front> {
        if table.is_some() { return Err(CappedArchiveError::Invariant); }
        self.roots.put(front.interval, front.root, &mut self.work)?; Ok(front)
    }
    pub(super) fn publish(&mut self, frame: HeadEpochFrame, expected: Checkpoint) -> Result<Checkpoint> {
        let chronology = self.publisher.advance(frame.count, |i| {
            self.work.chronology.publication_root_reads += 1; self.roots.get(i)
        })?;
        let checkpoint = frame.endpoint(chronology).and_then(|e| e.checkpoint(self.context)).ok_or(CappedArchiveError::Invariant)?;
        self.work.chronology.endpoint_hashes += 1;
        if checkpoint != expected { return Err(CappedArchiveError::RootMismatch); }
        self.current = checkpoint; self.work.chronology.events += 1; self.failed = false; Ok(checkpoint)
    }
    /// Full Event replay is required. This API provides neither signatures nor
    /// authenticated raw input; those belong to the enclosing certified log.
    pub fn append(&mut self, event: Event, transcript: &CappedArchiveAppend) -> Result<Checkpoint> {
        if self.failed { return Err(CappedArchiveError::Failed); }
        self.failed = true;
        let count = self.current.count.checked_add(1).ok_or(CappedArchiveError::SizeOverflow)?;
        if transcript.checkpoint.count != count || transcript.seeds.len() > count.trailing_zeros() as usize {
            return Err(CappedArchiveError::InvalidTranscript);
        }
        let (frame, front) = self.ingest(event)?;
        if frame.count != count { return Err(CappedArchiveError::Invariant); }
        let full = count.trailing_zeros().min(frame.distinct.ilog2()) as usize;
        if transcript.seeds.len() != full { return Err(CappedArchiveError::InvalidTranscript); }
        for (j, seed) in transcript.seeds.iter().enumerate() {
            self.work.transcript_entries += 1;
            let height = (j + 1) as u32;
            if seed.interval != (Interval { start: count - (1usize << height), height }) {
                return Err(CappedArchiveError::InvalidTranscript);
            }
        }
        push_frontier(&mut self.frontier, front, &mut self.work.chronology)?;
        let mut seeds = transcript.seeds.iter();
        while front_carries(&self.frontier) {
            let right = self.frontier.pop().unwrap(); let left = self.frontier.pop().unwrap();
            let (front, table, _) = combine(self.context, left, right, frame.distinct, PackedSetMode::Root, 1,
                |i, t| seeds.next().filter(|s| s.interval == i && t == 0).map(|s| s.seed), &mut self.work.chronology)?;
            let front = self.accept(front, table)?;
            push_frontier(&mut self.frontier, front, &mut self.work.chronology)?;
        }
        if seeds.next().is_some() { return Err(CappedArchiveError::InvalidTranscript); }
        self.publish(frame, transcript.checkpoint)
    }
}
