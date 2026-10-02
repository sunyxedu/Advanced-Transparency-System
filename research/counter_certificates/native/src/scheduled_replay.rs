use std::collections::VecDeque;
use crate::{ArchiveError, ArchiveWork, BatchEntry, BucketSeed, Checkpoint, CounterTree, Event,
    Hash, Header, Interval, Occurrence, ReadyCheckpointCache, ReplayError, ScheduledContext,
    branch_root, bucket_count, join_groups, singleton_group};
use crate::protocol::Batch;

#[derive(Debug)]
struct Run { interval: Interval, root: Hash, entries: Vec<BatchEntry> }
#[derive(Clone, Copy, Debug)]
struct RootAt { interval: Interval, root: Hash }
#[derive(Debug)]
struct Level { runs: VecDeque<Run>, recent: [Option<RootAt>; 4] }
impl Default for Level {
    fn default() -> Self { Self { runs: VecDeque::with_capacity(4), recent: [None; 4] } }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ScheduledReplayMemory {
    pub live_groups: usize,
    pub group_capacity: usize,
    pub recent_roots: usize,
    pub heap_bytes: usize,
}

/// Independent streaming reconstruction from source events and the ACTUAL
/// released-seed transcript. Only current child runs and four tagged recent
/// roots per height survive. No source archive, old checkpoints, counter trees
/// or birth batches are retained. Each released interval rebuild is synchronous:
/// cumulative O(L log L) word work/O(L) hashes, but a single audit tick can be
/// linear. This reference is not a bounded-latency auditor or a certificate.
#[derive(Debug)]
pub struct ScheduledSemanticReplay {
    context: ScheduledContext,
    count: usize,
    levels: Vec<Level>,
    publication: ReadyCheckpointCache,
    failed: bool,
    work: ArchiveWork,
}

fn recent_root(levels: &[Level], interval: Interval) -> Option<Hash> {
    interval.end()?;
    let slot = (interval.start >> interval.height) % 4;
    let item = levels.get(interval.height as usize)?.recent[slot]?;
    (item.interval == interval).then_some(item.root)
}

impl ScheduledSemanticReplay {
    pub fn new(context: ScheduledContext) -> Self {
        Self { context, count: 0, levels: Vec::new(), publication: ReadyCheckpointCache::new(context),
            failed: false, work: ArchiveWork { publication_hashes: 2, ..Default::default() } }
    }
    pub fn checkpoint(&self) -> Result<Checkpoint, ReplayError> {
        if self.failed { return Err(ReplayError::Failed); }
        self.publication.checkpoint().map_err(|_| ReplayError::Invariant)
    }
    pub fn work(&self) -> ArchiveWork { self.work }
    /// Includes the one initial delay-profile context hash.
    pub fn index_hashes(&self) -> usize { self.work.index_hashes() + 1 }
    pub fn memory(&self) -> ScheduledReplayMemory {
        let mut memory = ScheduledReplayMemory { heap_bytes: self.levels.capacity() * std::mem::size_of::<Level>()
            + self.publication.heap_bytes(), ..Default::default() };
        for level in &self.levels {
            memory.heap_bytes += level.runs.capacity() * std::mem::size_of::<Run>();
            memory.recent_roots += level.recent.iter().flatten().count();
            for run in &level.runs {
                memory.live_groups += run.entries.len();
                memory.group_capacity += run.entries.capacity();
                memory.heap_bytes += run.entries.capacity() * std::mem::size_of::<BatchEntry>();
            }
        }
        memory
    }

    fn enqueue(&mut self, run: Run) -> Result<(), ReplayError> {
        let height = run.interval.height as usize;
        let level = self.levels.get_mut(height).ok_or(ReplayError::Invariant)?;
        if level.runs.len() == 4 { return Err(ReplayError::Invariant); }
        if let Some(last) = level.runs.back() {
            if last.interval.end() != Some(run.interval.start) || last.interval.height != run.interval.height {
                return Err(ReplayError::Invariant);
            }
        }
        let slot = (run.interval.start >> run.interval.height) % 4;
        level.recent[slot] = Some(RootAt { interval: run.interval, root: run.root });
        level.runs.push_back(run);
        Ok(())
    }

    pub fn advance(&mut self, event: Event, seeds: &[BucketSeed], claimed: Checkpoint) -> Result<Checkpoint, ReplayError> {
        if self.failed { return Err(ReplayError::Failed); }
        self.failed = true;
        let count = self.count.checked_add(1).ok_or(ReplayError::SizeOverflow)?;
        if claimed.count != count { return Err(ReplayError::CountMismatch); }
        let releases: Vec<_> = (1..=count.ilog2()).filter_map(|height| self.context.released(count, height)).collect();
        if seeds.len() != releases.len() { return Err(ReplayError::SeedTranscriptMismatch); }
        let bound = self.publication.bound_context();
        let group = singleton_group(&bound, &event.key, Occurrence { position: self.count, record: event.record })?;
        self.work.source_hashes += 1;
        if self.levels.len() <= count.ilog2() as usize { self.levels.push(Level::default()); }
        self.enqueue(Run { interval: Interval { start: self.count, height: 0 }, root: group.hash,
            entries: vec![BatchEntry { key: event.key, group }] })?;
        self.count = count;
        for (interval, &seed) in releases.into_iter().zip(seeds) {
            let height = interval.height as usize;
            let left = self.levels[height - 1].runs.pop_front().ok_or(ReplayError::Invariant)?;
            let right = self.levels[height - 1].runs.pop_front().ok_or(ReplayError::Invariant)?;
            if interval.children() != Some((left.interval, right.interval)) { return Err(ReplayError::Invariant); }
            let run = self.join(interval, left, right, seed)?;
            self.enqueue(run)?;
        }
        let computed = self.publication.advance(count, |interval| recent_root(&self.levels, interval).ok_or(ArchiveError::Invariant))
            .map_err(|_| ReplayError::Invariant)?;
        let publication = self.publication.work();
        self.work.publication_hashes = publication.fold_hashes + publication.wrapper_hashes + publication.empty_hashes;
        if computed != claimed { return Err(ReplayError::IndexRootMismatch); }
        self.failed = false;
        Ok(computed)
    }

    // This synchronous iterator merge is independent of the producer's paused
    // merge, mutable birth references, node arena and query helpers.
    fn join(&mut self, interval: Interval, left: Run, right: Run, seed: BucketSeed) -> Result<Run, ReplayError> {
        let bound = self.publication.bound_context();
        let child_roots = [left.root, right.root];
        let mut a = left.entries.into_iter().peekable();
        let mut b = right.entries.into_iter().peekable();
        let mut entries = Vec::new();
        let mut births = Vec::new();
        while a.peek().is_some() || b.peek().is_some() {
            let ordering = match (a.peek(), b.peek()) {
                (Some(a), Some(b)) => a.key.cmp(&b.key),
                (Some(_), None) => std::cmp::Ordering::Less,
                (None, Some(_)) => std::cmp::Ordering::Greater,
                _ => unreachable!(),
            };
            let entry = match ordering {
                std::cmp::Ordering::Less => a.next().unwrap(),
                std::cmp::Ordering::Greater => b.next().unwrap(),
                std::cmp::Ordering::Equal => {
                    let a = a.next().unwrap(); let b = b.next().unwrap();
                    let group = join_groups(&bound, &a.key, a.group, b.group)?;
                    let entry = BatchEntry { key: a.key, group };
                    births.push(entry);
                    self.work.group_joins += 1;
                    entry
                }
            };
            entries.push(entry);
            self.work.merged_keys += 1;
        }
        let buckets = bucket_count(entries.len()).ok_or(ReplayError::SizeOverflow)?;
        let mut counts = vec![0usize; buckets];
        for entry in &entries {
            let slot = seed.bucket(&entry.key, buckets).ok_or(ReplayError::Invariant)?;
            counts[slot] = counts[slot].checked_add(entry.group.count).ok_or(ReplayError::SizeOverflow)?;
        }
        let end = interval.end().ok_or(ReplayError::Invariant)?;
        let counters = CounterTree::build(&counts, usize::BITS - end.leading_zeros())?;
        let batch = Batch::build(&bound, interval, births).ok_or(ReplayError::Invariant)?;
        let header = Header { distinct: entries.len(), seed, counters: counters.root(), births: batch.entries.len(), batch: batch.root };
        if !header.valid(interval) { return Err(ReplayError::Invariant); }
        let root = branch_root(&bound, interval, header.hash(&bound, interval), child_roots);
        let work = counters.work();
        self.work.intervals += 1;
        self.work.counter_buckets += work.counters;
        self.work.counter_words += work.initialized_words;
        self.work.counter_markers += work.marker_writes;
        self.work.counter_hashes += work.leaf_hashes + work.branch_hashes;
        self.work.batch_hashes += batch.hashes.len();
        Ok(Run { interval, root, entries })
    }
}

#[cfg(test)]
#[path = "scheduled_replay_tests.rs"]
mod tests;
