//! Synchronous complete compact archive over mapped digests. Retains every
//! original checkpoint. Delayed updates and raw/auditor integration are separate.
use std::num::NonZeroUsize;
use crate::{ArchiveError, BatchProof, BucketSeed, Checkpoint, Event, Group, Hash, Interval,
    Occurrence, SegmentWork, SharedLabel, SmallCatalogEntry, WideCounterTree, join_groups,
    shared_branch, singleton_group, small_catalog_digest};
use crate::compact_protocol::{CompactContext, CompactHeader, CompactLargeOpening,
    compact_batch_branch, compact_batch_leaf, large_root};
use crate::directory::Directory;
use crate::node_slots::NodeSlots;
use crate::protocol::{checkpoint_from_fold, empty_fold, fold_peak};
use crate::segments::Segments;

const SINGLE: usize = 0;
const PAIR: usize = 1;
const SMALL: usize = 2;
const LARGE: usize = 3;
#[derive(Clone, Copy, Debug)]
#[repr(transparent)]
struct NodeRef(NonZeroUsize);
impl NodeRef {
    fn new(index: usize, kind: usize) -> Result<Self, ArchiveError> {
        if kind > LARGE { return Err(ArchiveError::Invariant); }
        let value = index.checked_mul(4).and_then(|index| index.checked_add(kind)).and_then(|value| value.checked_add(1))
            .and_then(NonZeroUsize::new).ok_or(ArchiveError::SizeOverflow)?;
        Ok(Self(value))
    }
    fn index(self) -> usize { (self.0.get() - 1) >> 2 }
    fn kind(self) -> usize { (self.0.get() - 1) & 3 }
}
#[derive(Clone, Copy, Debug)]
struct SmallEntry { posting: usize, hash: Hash }
#[derive(Clone, Copy, Debug)]
struct SmallNode { root: Hash, header: Hash, start: usize, count: usize }
#[derive(Debug)]
struct LargeNode { root: Hash, distinct: usize, seed: BucketSeed, counters: WideCounterTree, batch: Batch }
#[derive(Clone, Copy, Debug)]
struct RunEntry { group: Group, posting: usize }
#[derive(Debug)]
struct Run { interval: Interval, entries: Vec<RunEntry>, root: Hash, before: Hash }

fn capacity<T>(count: usize) -> Result<(), ArchiveError> {
    count.checked_mul(std::mem::size_of::<T>()).filter(|&bytes| bytes <= isize::MAX as usize)
        .ok_or(ArchiveError::SizeOverflow).map(|_| ())
}
fn source_entry(events: &Segments<Event>, group: Group) -> Result<(SmallCatalogEntry, usize), ArchiveError> {
    let first = *events.get(group.first).ok_or(ArchiveError::Invariant)?;
    let last = if group.first == group.last { first } else { *events.get(group.last).ok_or(ArchiveError::Invariant)? };
    if first.key != last.key { return Err(ArchiveError::Invariant); }
    Ok((SmallCatalogEntry { key: first.key, group, last_record: last.record }, 1 + usize::from(group.first != group.last)))
}
#[derive(Debug)]
struct Batch { entries: Vec<Group>, hashes: Vec<Hash> }
impl Batch {
    fn build(context: CompactContext, interval: Interval, entries: Vec<Group>, events: &Segments<Event>, work: &mut CompactWork) -> Result<(Self, Hash), ArchiveError> {
        let internals = entries.len().saturating_sub(1); capacity::<Hash>(internals)?;
        let mut batch = Self { entries, hashes: Vec::with_capacity(internals) };
        let root = if batch.entries.is_empty() { [0; 32] } else { batch.build_range(context, interval, events, 0, batch.entries.len(), work)? };
        Ok((batch, root))
    }
    fn build_range(&mut self, context: CompactContext, interval: Interval, events: &Segments<Event>, lo: usize, hi: usize, work: &mut CompactWork) -> Result<Hash, ArchiveError> {
        if hi - lo == 1 {
            let (entry, reads) = source_entry(events, self.entries[lo])?;
            if entry.group.birth() != Some(interval) { return Err(ArchiveError::Invariant); }
            work.source_event_reads += reads; work.batch_hashes += 1;
            Ok(compact_batch_leaf(context, interval, entry))
        } else {
            let mid = lo + (hi - lo) / 2;
            let left = self.build_range(context, interval, events, lo, mid, work)?;
            let right = self.build_range(context, interval, events, mid, hi, work)?;
            let root = compact_batch_branch(context, interval, [left, right]);
            self.hashes.push(root); work.batch_hashes += 1; Ok(root)
        }
    }
    fn heap_bytes(&self) -> usize { self.entries.capacity() * std::mem::size_of::<Group>() + self.hashes.capacity() * std::mem::size_of::<Hash>() }
    fn entry(&self, events: &Segments<Event>, index: usize, work: &mut CompactQueryWork) -> Result<SmallCatalogEntry, ArchiveError> {
        let (entry, reads) = source_entry(events, *self.entries.get(index).ok_or(ArchiveError::Invariant)?)?;
        work.source_event_reads += reads; Ok(entry)
    }
    fn root(&self, context: CompactContext, interval: Interval, events: &Segments<Event>, work: &mut CompactQueryWork) -> Result<Hash, ArchiveError> {
        match self.entries.len() {
            0 => Ok([0; 32]),
            1 => { let entry = self.entry(events, 0, work)?; work.outer_recomputed_hashes += 1; Ok(compact_batch_leaf(context, interval, entry)) }
            _ => self.hashes.last().copied().ok_or(ArchiveError::Invariant),
        }
    }
    fn range_root(&self, context: CompactContext, interval: Interval, events: &Segments<Event>, lo: usize, hi: usize, node: Option<usize>, work: &mut CompactQueryWork) -> Result<Hash, ArchiveError> {
        if hi - lo == 1 {
            let entry = self.entry(events, lo, work)?; work.outer_recomputed_hashes += 1;
            Ok(compact_batch_leaf(context, interval, entry))
        } else { self.hashes.get(node.ok_or(ArchiveError::Invariant)?).copied().ok_or(ArchiveError::Invariant) }
    }
    fn find(&self, events: &Segments<Event>, key: &Hash, work: &mut CompactQueryWork) -> Result<usize, ArchiveError> {
        work.maximum_batch_search = work.maximum_batch_search.max(self.entries.len());
        let (mut lo, mut hi) = (0, self.entries.len());
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            let stored = events.get(self.entries[mid].first).ok_or(ArchiveError::Invariant)?.key;
            work.source_event_reads += 1; work.batch_comparisons += 1;
            match stored.cmp(key) { std::cmp::Ordering::Less => lo = mid + 1,
                std::cmp::Ordering::Greater => hi = mid, std::cmp::Ordering::Equal => return Ok(mid) }
        }
        Err(ArchiveError::Invariant)
    }
    fn prove(&self, context: CompactContext, interval: Interval, events: &Segments<Event>, index: usize, work: &mut CompactQueryWork) -> Result<BatchProof, ArchiveError> {
        if index >= self.entries.len() { return Err(ArchiveError::Invariant); }
        let (mut lo, mut hi, mut node) = (0, self.entries.len(), self.hashes.len().checked_sub(1));
        let mut siblings = Vec::new();
        while hi - lo > 1 {
            let mid = lo + (hi - lo) / 2; let parent = node.ok_or(ArchiveError::Invariant)?;
            let left = if mid - lo > 1 { Some(parent.checked_sub(hi - mid).ok_or(ArchiveError::Invariant)?) } else { None };
            let right = if hi - mid > 1 { Some(parent.checked_sub(1).ok_or(ArchiveError::Invariant)?) } else { None };
            if index < mid {
                siblings.push(self.range_root(context, interval, events, mid, hi, right, work)?); hi = mid; node = left;
            } else {
                siblings.push(self.range_root(context, interval, events, lo, mid, left, work)?); lo = mid; node = right;
            }
        }
        siblings.reverse(); Ok(BatchProof { index, siblings })
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct CompactWork {
    pub source_hashes: usize, pub merged_keys: usize, pub group_joins: usize, pub run_key_reads: usize,
    pub source_event_reads: usize, pub single_nodes: usize, pub pair_nodes: usize, pub small_nodes: usize,
    pub large_nodes: usize, pub seed_requests: usize, pub buckets: usize, pub bucket_additions: usize,
    pub counter_words: usize, pub counter_markers: usize, pub counter_hashes: usize,
    pub counter_hashed_bytes: u128, pub counter_sha256_compressions: u128,
    pub large_birth_entries: usize, pub batch_hashes: usize, pub header_hashes: usize,
    pub chronology_hashes: usize, pub publication_hashes: usize, pub storage: SegmentWork,
    pub frontier_items_at_growth: usize,
}
impl CompactWork {
    /// Actual successful-construction index calls; excludes caller context/seed
    /// derivation, subsequent queries, raw processing, signatures and allocation.
    pub fn index_hashes(self) -> usize {
        self.source_hashes + self.group_joins + self.counter_hashes + self.batch_hashes
            + self.header_hashes + self.chronology_hashes + self.publication_hashes
    }
}
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct CompactQueryWork {
    pub directory_bits: usize, pub visited: usize, pub splits: usize, pub counter_openings: usize,
    pub groups: usize, pub small_catalogs: usize, pub output: usize, pub source_event_reads: usize,
    /// Archive-level recomputation only; WideCounterTree can additionally
    /// reconstruct omitted leaf siblings inside each charged counter opening.
    pub outer_recomputed_hashes: usize,
    pub position_comparisons: usize, pub maximum_position_search: usize,
    pub batch_comparisons: usize, pub maximum_batch_search: usize,
}
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct CompactMemory {
    pub events: usize, pub checkpoints: usize, pub directory: usize, pub slots: usize,
    pub terminal_roots: usize, pub small_nodes: usize, pub small_entries: usize, pub large_nodes: usize,
    pub counter_buffers: usize, pub batch_buffers: usize, pub frontier: usize,
    pub intervals: usize, pub small_entry_count: usize, pub large_birth_entries: usize,
    pub frontier_entries: usize, pub position_entries: usize, pub posting_tail_allocations: usize,
}
impl CompactMemory {
    pub fn heap_bytes(self) -> usize {
        self.events + self.checkpoints + self.directory + self.slots + self.terminal_roots + self.small_nodes
            + self.small_entries + self.large_nodes + self.counter_buffers + self.batch_buffers + self.frontier
    }
}

#[derive(Debug)]
pub struct CompactArchive {
    context: CompactContext, events: Segments<Event>, nodes: NodeSlots<NodeRef>,
    terminals: Segments<Hash>, small: Segments<SmallNode>, small_entries: Segments<SmallEntry>,
    large: Segments<LargeNode>, directory: Directory, frontier: Vec<Option<Run>>,
    checkpoints: Segments<Hash>, folded: Hash, empty: Checkpoint, work: CompactWork, failed: bool,
}
impl CompactArchive {
    pub fn new(context: CompactContext) -> Self {
        let binding = context.chronology().binding(); let folded = empty_fold(&binding);
        Self { context, events: Segments::default(), nodes: NodeSlots::default(), terminals: Segments::default(),
            small: Segments::default(), small_entries: Segments::default(), large: Segments::default(),
            directory: Directory::default(), frontier: Vec::new(), checkpoints: Segments::default(), folded,
            empty: checkpoint_from_fold(&binding, 0, folded), work: CompactWork { publication_hashes: 2, ..Default::default() }, failed: false }
    }
    pub fn context(&self) -> CompactContext { self.context }
    pub fn len(&self) -> usize { self.events.len() }
    pub fn is_empty(&self) -> bool { self.len() == 0 }
    pub fn distinct(&self) -> usize { self.directory.distinct() }
    pub fn work(&self) -> CompactWork { self.work }
    pub fn directory_work(&self) -> SegmentWork { self.directory.work() }
    pub fn checkpoint(&self, count: usize) -> Result<Checkpoint, ArchiveError> {
        if self.failed { return Err(ArchiveError::Failed); }
        if count == 0 { return Ok(self.empty); }
        Ok(Checkpoint { count, root: *self.checkpoints.get(count - 1).ok_or(ArchiveError::OutsideHistory)? })
    }
    pub fn memory(&self) -> CompactMemory {
        CompactMemory { events: self.events.heap_bytes(), checkpoints: self.checkpoints.heap_bytes(),
            directory: self.directory.heap_bytes(), slots: self.nodes.heap_bytes(), terminal_roots: self.terminals.heap_bytes(),
            small_nodes: self.small.heap_bytes(), small_entries: self.small_entries.heap_bytes(), large_nodes: self.large.heap_bytes(),
            counter_buffers: self.large.iter().map(|node| node.counters.heap_bytes()).sum(),
            batch_buffers: self.large.iter().map(|node| node.batch.heap_bytes()).sum(),
            frontier: self.frontier.capacity() * std::mem::size_of::<Option<Run>>()
                + self.frontier.iter().flatten().map(|run| run.entries.capacity() * std::mem::size_of::<RunEntry>()).sum::<usize>(),
            intervals: self.terminals.len() + self.small.len() + self.large.len(), small_entry_count: self.small_entries.len(),
            large_birth_entries: self.large.iter().map(|node| node.batch.entries.len()).sum(),
            frontier_entries: self.frontier.iter().flatten().map(|run| run.entries.len()).sum(),
            position_entries: self.directory.retained_positions(), posting_tail_allocations: self.directory.tail_allocations() }
    }
    fn node(&self, interval: Interval) -> Result<NodeRef, ArchiveError> {
        if interval.height == 0 || interval.end().is_none_or(|end| end > self.len()) { return Err(ArchiveError::InvalidInterval); }
        self.nodes.get(interval).copied().ok_or(ArchiveError::InvalidInterval)
    }
    fn run_key(&mut self, entry: RunEntry) -> Result<Hash, ArchiveError> {
        self.work.run_key_reads += 1;
        self.directory.at(entry.posting).map(|(key, _)| key).ok_or(ArchiveError::Invariant)
    }
    /// Synchronous carry construction can be linear at one append. The seed
    /// callback is invoked only for fully fixed Large interval inputs.
    pub fn append(&mut self, event: Event, mut seed: impl FnMut(Interval) -> BucketSeed) -> Result<(), ArchiveError> {
        if self.failed { return Err(ArchiveError::Failed); }
        self.failed = true;
        let position = self.len(); let count = position.checked_add(1).ok_or(ArchiveError::SizeOverflow)?;
        let group = singleton_group(&self.context.chronology().binding(), &event.key, Occurrence { position, record: event.record })?;
        self.work.source_hashes += 1; self.work.storage += self.events.push(event)?;
        self.work.storage += self.nodes.reserve_next(count)?;
        let posting = self.directory.append(event.key, position)?;
        let mut run = Run { interval: Interval { start: position, height: 0 }, entries: vec![RunEntry { group, posting }], root: group.hash, before: self.folded };
        loop {
            let height = run.interval.height as usize;
            if height == self.frontier.len() {
                if self.frontier.len() == self.frontier.capacity() { self.work.frontier_items_at_growth += self.frontier.len(); }
                self.frontier.push(None);
            }
            if let Some(left) = self.frontier[height].take() { run = self.combine(left, run, &mut seed)?; }
            else {
                let binding = self.context.chronology().binding();
                self.folded = fold_peak(&binding, run.interval, run.before, run.root);
                let cp = checkpoint_from_fold(&binding, count, self.folded);
                self.work.storage += self.checkpoints.push(cp.root)?; self.work.publication_hashes += 2;
                self.frontier[height] = Some(run); self.failed = false; return Ok(());
            }
        }
    }
    fn combine(&mut self, left: Run, right: Run, seed: &mut impl FnMut(Interval) -> BucketSeed) -> Result<Run, ArchiveError> {
        let interval = crate::chronology::parent(left.interval, right.interval).ok_or(ArchiveError::Invariant)?;
        let count = left.entries.len().checked_add(right.entries.len()).ok_or(ArchiveError::SizeOverflow)?;
        capacity::<RunEntry>(count)?; let mut entries = Vec::with_capacity(count); let (mut a, mut b) = (0, 0);
        while a < left.entries.len() || b < right.entries.len() {
            let entry = if a == left.entries.len() { let entry = right.entries[b]; b += 1; entry }
            else if b == right.entries.len() { let entry = left.entries[a]; a += 1; entry }
            else {
                let x = left.entries[a]; let y = right.entries[b];
                let key = self.run_key(x)?; let other = self.run_key(y)?;
                match key.cmp(&other) {
                    std::cmp::Ordering::Less => { a += 1; x },
                    std::cmp::Ordering::Greater => { b += 1; y },
                    std::cmp::Ordering::Equal => {
                        if x.posting != y.posting { return Err(ArchiveError::Invariant); }
                        let group = join_groups(&self.context.chronology().binding(), &key, x.group, y.group)?;
                        if group.birth() != Some(interval) { return Err(ArchiveError::Invariant); }
                        a += 1; b += 1; self.work.group_joins += 1; RunEntry { group, posting: x.posting }
                    }
                }
            };
            entries.push(entry); self.work.merged_keys += 1;
        }
        let children = [left.root, right.root];
        let (reference, root) = self.make_node(interval, &entries, children, seed)?;
        self.nodes.publish(interval, reference)?;
        Ok(Run { interval, entries, root, before: left.before })
    }
    fn make_node(&mut self, interval: Interval, entries: &[RunEntry], children: [Hash; 2], seed: &mut impl FnMut(Interval) -> BucketSeed) -> Result<(NodeRef, Hash), ArchiveError> {
        let end = interval.end().ok_or(ArchiveError::Invariant)?;
        if entries.len() == 1 {
            let group = entries[0].group;
            if group.count != end - interval.start || group.first != interval.start || group.last != end - 1 { return Err(ArchiveError::Invariant); }
            let reference = NodeRef::new(self.terminals.len(), SINGLE)?;
            self.work.storage += self.terminals.push(group.hash)?; self.work.single_nodes += 1;
            return Ok((reference, group.hash));
        }
        if interval.height == 1 {
            if entries.len() != 2 { return Err(ArchiveError::Invariant); }
            let root = shared_branch(self.context.chronology(), interval, SharedLabel::Indexed([0; 32]), children).ok_or(ArchiveError::Invariant)?;
            let reference = NodeRef::new(self.terminals.len(), PAIR)?;
            self.work.storage += self.terminals.push(root)?; self.work.pair_nodes += 1; self.work.chronology_hashes += 1;
            return Ok((reference, root));
        }
        if entries.len() <= usize::from(self.context.small().max_keys()) {
            let start = self.small_entries.len(); let mut full = Vec::with_capacity(entries.len());
            for &entry in entries {
                let key = self.run_key(entry)?;
                let last_record = self.events.get(entry.group.last).ok_or(ArchiveError::Invariant)?.record;
                self.work.source_event_reads += 1;
                full.push(SmallCatalogEntry { key, group: entry.group, last_record });
                self.work.storage += self.small_entries.push(SmallEntry { posting: entry.posting, hash: entry.group.hash })?;
            }
            let header = small_catalog_digest(self.context.small(), interval, &full).ok_or(ArchiveError::Invariant)?;
            let root = shared_branch(self.context.chronology(), interval, SharedLabel::Indexed(header), children).ok_or(ArchiveError::Invariant)?;
            let reference = NodeRef::new(self.small.len(), SMALL)?;
            self.work.storage += self.small.push(SmallNode { root, header, start, count: entries.len() })?;
            self.work.small_nodes += 1; self.work.header_hashes += 1; self.work.chronology_hashes += 1;
            return Ok((reference, root));
        }
        self.work.seed_requests += 1; let seed = seed(interval);
        let buckets = self.context.buckets(entries.len()).ok_or(ArchiveError::SizeOverflow)?;
        capacity::<usize>(buckets)?; let mut counts = vec![0usize; buckets];
        let births = entries.iter().filter(|entry| entry.group.birth() == Some(interval)).count();
        capacity::<Group>(births)?; let mut born = Vec::with_capacity(births);
        for &entry in entries {
            let key = self.run_key(entry)?; let bucket = seed.bucket(&key, buckets).ok_or(ArchiveError::Invariant)?;
            counts[bucket] = counts[bucket].checked_add(entry.group.count).ok_or(ArchiveError::SizeOverflow)?;
            if entry.group.birth() == Some(interval) { born.push(entry.group); }
        }
        let (counters, counter_work) = WideCounterTree::build(&counts, 256)?;
        self.work.buckets += buckets; self.work.bucket_additions += entries.len(); self.work.counter_words += counter_work.packed_words;
        self.work.counter_markers += counter_work.marker_writes; self.work.counter_hashes += counter_work.hashes();
        self.work.counter_hashed_bytes += counter_work.hashed_bytes; self.work.counter_sha256_compressions += counter_work.sha256_compressions;
        self.work.large_birth_entries += births;
        let (batch, batch_root) = Batch::build(self.context, interval, born, &self.events, &mut self.work)?;
        let header = CompactHeader { distinct: entries.len(), seed, counters: counters.root(), births, batch: batch_root };
        let root = large_root(self.context, interval, CompactLargeOpening { header, children }).ok_or(ArchiveError::Invariant)?;
        let reference = NodeRef::new(self.large.len(), LARGE)?;
        self.work.storage += self.large.push(LargeNode { root, distinct: entries.len(), seed, counters, batch })?;
        self.work.large_nodes += 1; self.work.header_hashes += 1; self.work.chronology_hashes += 1;
        Ok((reference, root))
    }
}

#[path = "compact_query.rs"]
mod query;
#[cfg(test)]
#[path = "compact_archive_tests.rs"]
mod tests;
