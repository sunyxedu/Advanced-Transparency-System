use crate::{BatchEntry, BirthProof, BucketSeed, Checkpoint, ChronicleStep, CounterTree, Event,
    Group, GroupCertificate, Hash, Header, HistoryProof, Interval, Occurrence, QueryProof, SummaryProof,
    branch_root, bucket_count, cover, join_groups, singleton_group};
use crate::directory::Directory;
use crate::protocol::{Batch, checkpoint_from_fold, empty_fold, fold_peak};
use crate::segments::{Positions, Segments};
use crate::node_slots::NodeSlots;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ArchiveError { Failed, OutsideHistory, InvalidInterval, NotAbsent, SizeOverflow, Invariant,
    Counter(crate::Error), Group(crate::GroupError) }
impl From<crate::Error> for ArchiveError { fn from(value: crate::Error) -> Self { Self::Counter(value) } }
impl From<crate::GroupError> for ArchiveError { fn from(value: crate::GroupError) -> Self { Self::Group(value) } }

#[derive(Clone, Copy, Debug)]
struct BornAt { height: u32, index: usize }
#[derive(Debug)]
struct Record { event: Event, singleton: Hash, born: Vec<BornAt> }
#[derive(Debug)]
struct Run { interval: Interval, entries: Vec<BatchEntry>, before: Hash }
#[derive(Debug)]
pub(crate) struct Node {
    pub header: Header,
    pub header_hash: Hash,
    pub root: Hash,
    pub counters: CounterTree,
    pub batch: Batch,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ArchiveWork {
    pub source_hashes: usize,
    pub intervals: usize,
    pub merged_keys: usize,
    pub group_joins: usize,
    pub counter_buckets: usize,
    pub counter_words: usize,
    pub counter_markers: usize,
    pub counter_hashes: usize,
    pub batch_hashes: usize,
    pub publication_hashes: usize,
}

impl ArchiveWork {
    /// Fixed-width INDEX hash calls only. Raw source hashing, random seed
    /// generation, canonical CT roots and signatures are outside this component.
    pub fn index_hashes(self) -> usize {
        self.source_hashes + self.group_joins + self.counter_hashes + self.batch_hashes
            + 3 * self.intervals + self.publication_hashes
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct QueryWork {
    pub directory_bits: usize,
    pub visited: usize,
    pub splits: usize,
    pub counters: usize,
    pub groups: usize,
    pub output: usize,
    pub searched_position_entries: usize,
    pub maximum_searched_birth_entries: usize,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ArchiveMemory {
    pub checkpoints: usize,
    pub records_and_birth_refs: usize,
    pub directory: usize,
    pub nodes_and_levels: usize,
    pub counters: usize,
    pub batches: usize,
    pub frontier: usize,
    pub intervals: usize,
    pub branch_groups: usize,
    pub counter_words: usize,
    pub counter_hashes: usize,
    pub position_entries: usize,
}

impl ArchiveMemory {
    pub fn heap_bytes(self) -> usize {
        self.checkpoints + self.records_and_birth_refs + self.directory + self.nodes_and_levels
            + self.counters + self.batches + self.frontier
    }
}

/// Eager research archive over already-mapped fixed-size event digests. All
/// original checkpoints remain queryable. No bounded append scheduler, raw CT
/// mapper, seed RNG, checkpoint signatures or production auditor is supplied.
#[derive(Debug)]
pub struct EagerArchive {
    context: Hash,
    records: Segments<Record>,
    nodes: NodeSlots<Node>,
    frontier: Vec<Option<Run>>,
    directory: Directory,
    folded: Hash,
    checkpoints: Segments<Hash>,
    storage_work: crate::SegmentWork,
    work: ArchiveWork,
    failed: bool,
}

impl EagerArchive {
    pub fn new(context: Hash) -> Self {
        let folded = empty_fold(&context);
        let mut checkpoints = Segments::default();
        let storage_work = checkpoints.push(checkpoint_from_fold(&context, 0, folded).root).expect("one checkpoint allocation fits");
        Self { context, records: Segments::default(), nodes: NodeSlots::default(), frontier: Vec::new(),
            directory: Directory::default(), folded, checkpoints,
            storage_work, work: ArchiveWork { publication_hashes: 2, ..Default::default() }, failed: false }
    }
    pub fn len(&self) -> usize { self.records.len() }
    pub fn is_empty(&self) -> bool { self.records.len() == 0 }
    pub fn context(&self) -> Hash { self.context }
    pub fn work(&self) -> ArchiveWork { self.work }
    pub fn directory_work(&self) -> crate::SegmentWork { self.directory.work() }
    /// Global source, checkpoint and closed-node storage only. Birth-reference
    /// growth and eager interval construction remain separate costs.
    pub fn storage_work(&self) -> crate::SegmentWork { self.storage_work }
    pub fn distinct(&self) -> usize { self.directory.distinct() }
    pub(crate) fn source_event(&self, position: usize) -> Option<Event> { self.records.get(position).map(|record| record.event) }

    pub(crate) fn node(&self, interval: Interval) -> Result<&Node, ArchiveError> {
        let end = interval.end().ok_or(ArchiveError::InvalidInterval)?;
        if interval.height == 0 || end > self.len() { return Err(ArchiveError::InvalidInterval); }
        self.nodes.get(interval).ok_or(ArchiveError::InvalidInterval)
    }

    pub(crate) fn root(&self, interval: Interval) -> Result<Hash, ArchiveError> {
        interval.end().ok_or(ArchiveError::InvalidInterval)?;
        if interval.height == 0 {
            Ok(self.records.get(interval.start).ok_or(ArchiveError::InvalidInterval)?.singleton)
        } else { Ok(self.node(interval)?.root) }
    }

    fn children(&self, interval: Interval) -> Result<[Hash; 2], ArchiveError> {
        let (left, right) = interval.children().ok_or(ArchiveError::InvalidInterval)?;
        Ok([self.root(left)?, self.root(right)?])
    }

    pub fn checkpoint(&self, count: usize) -> Result<Checkpoint, ArchiveError> {
        if self.failed { return Err(ArchiveError::Failed); }
        if count > self.len() { return Err(ArchiveError::OutsideHistory); }
        let root = self.checkpoints.get(count).copied().ok_or(ArchiveError::Invariant)?;
        Ok(Checkpoint { count, root })
    }

    /// Called only after an interval's complete input is fixed. The caller must
    /// provide fresh independent uniform parameters for the probability bounds;
    /// any parameters, including all-zero ones, preserve exact query semantics.
    pub fn append(&mut self, event: Event, mut seed: impl FnMut(Interval) -> BucketSeed) -> Result<(), ArchiveError> {
        if self.failed { return Err(ArchiveError::Failed); }
        self.failed = true;
        self.append_inner(event, &mut seed)?;
        self.failed = false;
        Ok(())
    }

    fn append_inner(&mut self, event: Event, seed: &mut impl FnMut(Interval) -> BucketSeed) -> Result<(), ArchiveError> {
        let position = self.len();
        let next = position.checked_add(1).ok_or(ArchiveError::SizeOverflow)?;
        let group = singleton_group(&self.context, &event.key, Occurrence { position, record: event.record })?;
        self.work.source_hashes += 1;
        self.storage_work += self.records.push(Record { event, singleton: group.hash, born: Vec::new() })?;
        self.storage_work += self.nodes.reserve_next(next)?;
        self.directory.append(event.key, position)?;
        let mut run = Run { interval: Interval { start: position, height: 0 }, entries: vec![BatchEntry { key: event.key, group }], before: self.folded };
        loop {
            let height = run.interval.height as usize;
            if self.frontier.len() <= height { self.frontier.push(None); }
            let Some(left) = self.frontier[height].take() else {
                if self.checkpoints.len() != self.len() { return Err(ArchiveError::Invariant); }
                self.folded = fold_peak(&self.context, run.interval, run.before, self.root(run.interval)?);
                self.storage_work += self.checkpoints.push(checkpoint_from_fold(&self.context, self.len(), self.folded).root)?;
                self.work.publication_hashes += 2;
                self.frontier[height] = Some(run);
                return Ok(());
            };
            let interval = Interval { start: left.interval.start, height: run.interval.height + 1 };
            if interval.children() != Some((left.interval, run.interval)) { return Err(ArchiveError::Invariant); }
            run = self.combine(interval, left.entries, run.entries, seed(interval), left.before)?;
        }
    }

    fn combine(&mut self, interval: Interval, left: Vec<BatchEntry>, right: Vec<BatchEntry>, seed: BucketSeed, before: Hash) -> Result<Run, ArchiveError> {
        let mut entries = Vec::with_capacity(left.len().checked_add(right.len()).ok_or(ArchiveError::SizeOverflow)?);
        // Capacity must follow actual births, not interval size: allocating m/2
        // here even when no keys repeat would retain Theta(L log L) words.
        let mut born = Vec::new();
        let (mut a, mut b) = (0, 0);
        while a < left.len() || b < right.len() {
            let entry = if b == right.len() || (a < left.len() && left[a].key < right[b].key) {
                let value = left[a]; a += 1; value
            } else if a == left.len() || right[b].key < left[a].key {
                let value = right[b]; b += 1; value
            } else {
                let value = BatchEntry { key: left[a].key, group: join_groups(&self.context, &left[a].key, left[a].group, right[b].group)? };
                if value.group.birth() != Some(interval) { return Err(ArchiveError::Invariant); }
                let refs = &mut self.records[value.group.first].born;
                if refs.last().is_some_and(|item| item.height >= interval.height) { return Err(ArchiveError::Invariant); }
                refs.push(BornAt { height: interval.height, index: born.len() });
                born.push(value);
                self.work.group_joins += 1;
                a += 1; b += 1; value
            };
            entries.push(entry);
            self.work.merged_keys += 1;
        }
        let buckets = bucket_count(entries.len()).ok_or(ArchiveError::SizeOverflow)?;
        let mut counts = vec![0usize; buckets];
        for entry in &entries {
            let bucket = seed.bucket(&entry.key, buckets).ok_or(ArchiveError::Invariant)?;
            counts[bucket] = counts[bucket].checked_add(entry.group.count).ok_or(ArchiveError::SizeOverflow)?;
        }
        let end = interval.end().ok_or(ArchiveError::InvalidInterval)?;
        let counters = CounterTree::build(&counts, usize::BITS - end.leading_zeros())?;
        let batch = Batch::build(&self.context, interval, born).ok_or(ArchiveError::Invariant)?;
        let header = Header { distinct: entries.len(), seed, counters: counters.root(), births: batch.entries.len(), batch: batch.root };
        if !header.valid(interval) { return Err(ArchiveError::Invariant); }
        let header_hash = header.hash(&self.context, interval);
        let root = branch_root(&self.context, interval, header_hash, self.children(interval)?);
        let work = counters.work();
        self.work.counter_buckets += work.counters;
        self.work.counter_words += work.initialized_words;
        self.work.counter_markers += work.marker_writes;
        self.work.counter_hashes += work.leaf_hashes + work.branch_hashes;
        self.work.batch_hashes += batch.hashes.len();
        self.work.intervals += 1;
        self.nodes.publish(interval, Node { header, header_hash, root, counters, batch })?;
        Ok(Run { interval, entries, before })
    }

    pub(crate) fn chronicle_path(&self, mut from: Interval, to: Interval) -> Result<Vec<ChronicleStep>, ArchiveError> {
        if !to.contains(from) { return Err(ArchiveError::InvalidInterval); }
        let mut path = Vec::new();
        while from != to {
            let height = from.height + 1;
            let size = 1usize.checked_shl(height).ok_or(ArchiveError::SizeOverflow)?;
            let parent = Interval { start: from.start & !(size - 1), height };
            let (a, b) = parent.children().ok_or(ArchiveError::Invariant)?;
            let sibling = self.root(if from == a { b } else { a })?;
            path.push(ChronicleStep { header: self.node(parent)?.header_hash, sibling });
            from = parent;
        }
        Ok(path)
    }

    fn group_certificate(&self, interval: Interval, positions: Positions<'_>, work: &mut QueryWork) -> Result<(Group, GroupCertificate), ArchiveError> {
        if positions.is_empty() { return Err(ArchiveError::Invariant); }
        let first = positions[0];
        let (group, birth, witness) = if positions.len() == 1 {
            (Group { count: 1, first, last: first, hash: self.records[first].singleton }, Interval { start: first, height: 0 }, None)
        } else {
            let refs = &self.records[first].born;
            let refs = &refs[..refs.len().min(interval.height as usize)];
            work.maximum_searched_birth_entries = work.maximum_searched_birth_entries.max(refs.len());
            let index = refs.partition_point(|reference| reference.height <= interval.height).checked_sub(1).ok_or(ArchiveError::Invariant)?;
            let reference = refs[index];
            let size = 1usize << reference.height;
            let birth = Interval { start: first & !(size - 1), height: reference.height };
            let node = self.node(birth)?;
            let group = node.batch.entries.get(reference.index).ok_or(ArchiveError::Invariant)?.group;
            if group.count != positions.len() || group.first != first || group.last != *positions.last().unwrap()
                || !interval.contains(birth) { return Err(ArchiveError::Invariant); }
            let witness = BirthProof { header: node.header, children: self.children(birth)?,
                batch: node.batch.prove(reference.index).ok_or(ArchiveError::Invariant)? };
            (group, birth, Some(witness))
        };
        Ok((group, GroupCertificate { birth: witness, path: self.chronicle_path(birth, interval)? }))
    }

    fn query(&self, interval: Interval, key: &Hash, postings: Positions<'_>, summary_only: bool, work: &mut QueryWork) -> Result<QueryProof, ArchiveError> {
        work.visited += 1;
        if interval.height == 0 {
            let event = self.records[interval.start].event;
            work.output += usize::from(!summary_only && event.key == *key);
            return Ok(QueryProof::Leaf(event));
        }
        let node = self.node(interval)?;
        let end = interval.end().ok_or(ArchiveError::InvalidInterval)?;
        let lo = postings.partition_point(|&p| p < interval.start);
        let hi = postings.partition_point(|&p| p < end);
        let matching = postings.range(lo, hi);
        let bucket = node.header.seed.bucket(key, node.header.counters.counters().unwrap()).ok_or(ArchiveError::Invariant)?;
        let (count, counter) = node.counters.open_counter(bucket)?;
        work.counters += 1;
        if count < matching.len() { return Err(ArchiveError::Invariant); }
        if count == 0 { return Ok(QueryProof::Zero { header: node.header, children: self.children(interval)?, counter }); }
        if count == matching.len() {
            let (group, certificate) = self.group_certificate(interval, matching, work)?;
            work.groups += 1;
            if summary_only {
                let singleton_record = (group.count == 1).then(|| self.records[group.first].event.record);
                return Ok(QueryProof::Claim { header: node.header, children: self.children(interval)?, counter, group, certificate, singleton_record });
            }
            let occurrences = matching.iter().map(|&position| Occurrence { position, record: self.records[position].event.record }).collect();
            work.output += matching.len();
            return Ok(QueryProof::Group { header: node.header, children: self.children(interval)?, counter, occurrences, certificate });
        }
        let (a, b) = interval.children().ok_or(ArchiveError::Invariant)?;
        work.splits += 1;
        Ok(QueryProof::Split { header: node.header_hash, left: Box::new(self.query(a, key, postings, summary_only, work)?),
            right: Box::new(self.query(b, key, postings, summary_only, work)?) })
    }

    pub fn prove_history(&self, count: usize, key: &Hash) -> Result<(HistoryProof, QueryWork), ArchiveError> {
        if self.failed { return Err(ArchiveError::Failed); }
        if count > self.len() { return Err(ArchiveError::OutsideHistory); }
        let (postings, steps) = self.directory.get(key);
        let postings = postings.prefix(count);
        let mut work = QueryWork { directory_bits: steps, searched_position_entries: postings.len(), ..Default::default() };
        let roots: Result<Vec<_>, _> = cover(count).into_iter().map(|interval| self.query(interval, key, postings, false, &mut work)).collect();
        Ok((HistoryProof { roots: roots? }, work))
    }

    pub fn prove_summary(&self, count: usize, key: &Hash) -> Result<(SummaryProof, QueryWork), ArchiveError> {
        if self.failed { return Err(ArchiveError::Failed); }
        if count > self.len() { return Err(ArchiveError::OutsideHistory); }
        let (postings, steps) = self.directory.get(key);
        let postings = postings.prefix(count);
        let mut work = QueryWork { directory_bits: steps, searched_position_entries: postings.len(), ..Default::default() };
        let roots: Result<Vec<_>, _> = cover(count).into_iter().map(|interval| self.query(interval, key, postings, true, &mut work)).collect();
        Ok((SummaryProof { roots: roots? }, work))
    }

    pub(crate) fn last_position(&self, count: usize, key: &Hash) -> (Option<usize>, usize) {
        let (positions, steps) = self.directory.get(key);
        let positions = positions.prefix(count);
        let index = positions.partition_point(|&p| p < count).checked_sub(1);
        (index.map(|i| positions[i]), steps)
    }

    pub fn memory(&self) -> ArchiveMemory {
        let mut memory = ArchiveMemory {
            checkpoints: self.checkpoints.heap_bytes(),
            records_and_birth_refs: self.records.heap_bytes()
                + self.records.iter().map(|record| record.born.capacity() * std::mem::size_of::<BornAt>()).sum::<usize>(),
            directory: self.directory.heap_bytes(),
            nodes_and_levels: self.nodes.heap_bytes(),
            frontier: self.frontier.capacity() * std::mem::size_of::<Option<Run>>()
                + self.frontier.iter().filter_map(Option::as_ref).map(|run| run.entries.capacity() * std::mem::size_of::<BatchEntry>()).sum::<usize>(),
            position_entries: self.directory.retained_positions(), ..Default::default() };
        for node in self.nodes.iter() {
            memory.intervals += 1;
            memory.branch_groups += node.batch.entries.len();
            memory.counter_words += node.counters.packed_words();
            memory.counter_hashes += node.counters.retained_nodes();
            memory.counters += node.counters.heap_bytes();
            memory.batches += node.batch.entries.capacity() * std::mem::size_of::<BatchEntry>()
                + node.batch.hashes.capacity() * std::mem::size_of::<Hash>();
        }
        memory
    }
}
