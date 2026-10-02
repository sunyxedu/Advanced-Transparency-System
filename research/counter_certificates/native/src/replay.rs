use crate::{ArchiveError, ArchiveWork, BatchEntry, BucketSeed, Checkpoint, CounterTree, EagerArchive,
    Event, Hash, Header, Interval, Occurrence, branch_root, bucket_count, join_groups, singleton_group};
use crate::protocol::{Batch, checkpoint_from_fold, empty_fold, fold_peak};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReplayError { Failed, CountMismatch, SeedTranscriptMismatch, IndexRootMismatch, SizeOverflow,
    Invariant, Counter(crate::Error), Group(crate::GroupError) }
impl From<crate::Error> for ReplayError { fn from(error: crate::Error) -> Self { Self::Counter(error) } }
impl From<crate::GroupError> for ReplayError { fn from(error: crate::GroupError) -> Self { Self::Group(error) } }

#[derive(Debug)]
struct Run { interval: Interval, root: Hash, entries: Vec<BatchEntry>, before: Hash }

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ReplayMemory { pub live_groups: usize, pub group_capacity: usize, pub heap_bytes: usize }

/// Full semantic replay of mapped events and public interval seeds. This
/// component serves no queries and retains no historical counter/batch trees.
/// It does not validate a raw CT source, sign certificates, or provide durable
/// auditor recovery. Any rejected advancement permanently poisons this instance.
#[derive(Debug)]
pub struct SemanticReplay {
    context: Hash,
    count: usize,
    frontier: Vec<Option<Run>>,
    folded: Hash,
    current: Checkpoint,
    failed: bool,
    work: ArchiveWork,
}

impl SemanticReplay {
    pub fn new(context: Hash) -> Self {
        let folded = empty_fold(&context);
        Self { context, count: 0, frontier: Vec::new(), folded,
            current: checkpoint_from_fold(&context, 0, folded), failed: false,
            work: ArchiveWork { publication_hashes: 2, ..Default::default() } }
    }

    pub fn checkpoint(&self) -> Result<Checkpoint, ReplayError> {
        if self.failed { Err(ReplayError::Failed) } else { Ok(self.current) }
    }
    pub fn work(&self) -> ArchiveWork { self.work }
    pub fn memory(&self) -> ReplayMemory {
        let mut memory = ReplayMemory { heap_bytes: self.frontier.capacity() * std::mem::size_of::<Option<Run>>(), ..Default::default() };
        for run in self.frontier.iter().filter_map(Option::as_ref) {
            memory.live_groups += run.entries.len();
            memory.group_capacity += run.entries.capacity();
            memory.heap_bytes += run.entries.capacity() * std::mem::size_of::<BatchEntry>();
        }
        memory
    }

    pub fn advance(&mut self, event: Event, seeds: &[BucketSeed], claimed: Checkpoint) -> Result<Checkpoint, ReplayError> {
        if self.failed { return Err(ReplayError::Failed); }
        self.failed = true;
        let expected_count = self.count.checked_add(1).ok_or(ReplayError::SizeOverflow)?;
        if claimed.count != expected_count { return Err(ReplayError::CountMismatch); }
        if seeds.len() != expected_count.trailing_zeros() as usize { return Err(ReplayError::SeedTranscriptMismatch); }
        let occurrence = Occurrence { position: self.count, record: event.record };
        let group = singleton_group(&self.context, &event.key, occurrence)?;
        self.work.source_hashes += 1;
        let mut run = Run { interval: Interval { start: self.count, height: 0 }, root: group.hash,
            entries: vec![BatchEntry { key: event.key, group }], before: self.folded };
        self.count = expected_count;
        for &seed in seeds {
            let height = run.interval.height as usize;
            let left = self.frontier.get_mut(height).and_then(Option::take).ok_or(ReplayError::Invariant)?;
            run = self.join(left, run, seed)?;
        }
        let height = run.interval.height as usize;
        if self.frontier.len() <= height { self.frontier.push(None); }
        if self.frontier[height].is_some() { return Err(ReplayError::Invariant); }
        self.folded = fold_peak(&self.context, run.interval, run.before, run.root);
        self.work.publication_hashes += 2;
        let expected = checkpoint_from_fold(&self.context, self.count, self.folded);
        if expected != claimed { return Err(ReplayError::IndexRootMismatch); }
        self.current = expected;
        self.frontier[height] = Some(run);
        self.failed = false;
        Ok(expected)
    }

    fn join(&mut self, left: Run, right: Run, seed: BucketSeed) -> Result<Run, ReplayError> {
        let interval = Interval { start: left.interval.start, height: left.interval.height + 1 };
        if interval.children() != Some((left.interval, right.interval)) { return Err(ReplayError::Invariant); }
        // Separate replay merge; no indexed archive state or helper is read.
        let mut a = left.entries.into_iter().peekable();
        let mut b = right.entries.into_iter().peekable();
        let mut merged = Vec::new();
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
                    let a = a.next().unwrap();
                    let b = b.next().unwrap();
                    let group = join_groups(&self.context, &a.key, a.group, b.group)?;
                    let entry = BatchEntry { key: a.key, group };
                    births.push(entry);
                    self.work.group_joins += 1;
                    entry
                }
            };
            merged.push(entry);
            self.work.merged_keys += 1;
        }
        let buckets = bucket_count(merged.len()).ok_or(ReplayError::SizeOverflow)?;
        let mut counts = vec![0usize; buckets];
        for entry in &merged {
            let slot = seed.bucket(&entry.key, buckets).ok_or(ReplayError::Invariant)?;
            counts[slot] = counts[slot].checked_add(entry.group.count).ok_or(ReplayError::SizeOverflow)?;
        }
        let end = interval.end().ok_or(ReplayError::SizeOverflow)?;
        let counters = CounterTree::build(&counts, usize::BITS - end.leading_zeros())?;
        let batch = Batch::build(&self.context, interval, births).ok_or(ReplayError::Invariant)?;
        let header = Header { distinct: merged.len(), seed, counters: counters.root(), births: batch.entries.len(), batch: batch.root };
        if !header.valid(interval) { return Err(ReplayError::Invariant); }
        let root = branch_root(&self.context, interval, header.hash(&self.context, interval), [left.root, right.root]);
        let work = counters.work();
        self.work.intervals += 1;
        self.work.counter_buckets += work.counters;
        self.work.counter_words += work.initialized_words;
        self.work.counter_markers += work.marker_writes;
        self.work.counter_hashes += work.leaf_hashes + work.branch_hashes;
        self.work.batch_hashes += batch.hashes.len();
        // CounterTree, Batch and raw counts drop here; only the live run remains.
        Ok(Run { interval, root, entries: merged, before: left.before })
    }
}

impl EagerArchive {
    /// Chronological seeds in increasing closing height; cumulative transcript
    /// length through L is L-popcount(L), not L log L.
    pub fn seed_transcript(&self, count: usize) -> Result<Vec<BucketSeed>, ArchiveError> {
        self.checkpoint(count)?;
        if count == 0 { return Ok(Vec::new()); }
        (1..=count.trailing_zeros()).map(|height| {
            let interval = Interval { start: count - (1usize << height), height };
            Ok(self.node(interval)?.header.seed)
        }).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{CounterProof, ExtensionProof, HistoryProof, QueryProof, checkpoint, verify_extension, verify_history};
    use sha2::{Digest, Sha256};

    fn event(position: usize, label: usize) -> Event {
        Event { key: Sha256::digest(label.to_be_bytes()).into(), record: Sha256::digest(position.to_be_bytes()).into() }
    }
    fn parameters(interval: Interval) -> BucketSeed {
        let mut encoded = Vec::new();
        for block in 0..3 { encoded.extend_from_slice(&Sha256::digest(format!("replay/{}/{}/{block}", interval.start, interval.height).as_bytes())); }
        BucketSeed::decode(encoded[..80].try_into().unwrap())
    }

    #[test]
    fn streaming_replay_matches_all_checkpoints_without_retaining_query_structures() {
        let context = [173; 32];
        for pattern in 0..4 {
            let mut archive = EagerArchive::new(context);
            let mut replay = SemanticReplay::new(context);
            assert_eq!(archive.checkpoint(0).unwrap(), replay.checkpoint().unwrap());
            let mut seed_count = 0;
            for i in 0..257 {
                let source = event(i, match pattern { 0 => i, 1 => 0, 2 => i % 11, _ => (i / 7) ^ (i % 5) });
                archive.append(source, parameters).unwrap();
                let cp = archive.checkpoint(i + 1).unwrap();
                let seeds = archive.seed_transcript(i + 1).unwrap();
                seed_count += seeds.len();
                assert_eq!(seed_count, i + 1 - (i + 1).count_ones() as usize);
                assert_eq!(replay.advance(source, &seeds, cp), Ok(cp));
                assert_eq!(replay.checkpoint(), Ok(cp));
                assert_eq!(archive.work(), replay.work());
                let memory = replay.memory();
                assert!(memory.live_groups <= i + 1);
                // Vec's minimum allocation is four entries, including small
                // runs; charge that fixed per-run capacity explicitly.
                assert!(memory.group_capacity <= 4 * (i + 1));
                if pattern == 1 { assert_eq!(memory.live_groups, (i + 1).count_ones() as usize); }
            }
            assert!(replay.memory().heap_bytes < archive.memory().heap_bytes());
        }
    }

    #[test]
    fn replay_rejects_changed_source_seed_order_context_count_and_commitment() {
        let context = [184; 32];
        let mut archive = EagerArchive::new(context);
        let events: Vec<_> = (0..8).map(|i| event(i, i % 3)).collect();
        for &source in &events { archive.append(source, parameters).unwrap(); }
        for mutation in 0..8 {
            let replay_context = if mutation == 7 { [185; 32] } else { context };
            let mut replay = SemanticReplay::new(replay_context);
            let last = if mutation == 7 { 1 } else { 8 };
            for count in 1..last {
                replay.advance(events[count - 1], &archive.seed_transcript(count).unwrap(), archive.checkpoint(count).unwrap()).unwrap();
            }
            let mut source = events[last - 1];
            let mut seeds = archive.seed_transcript(last).unwrap();
            let mut cp = archive.checkpoint(last).unwrap();
            match mutation {
                0 => source.key[0] ^= 1,
                1 => source.record[0] ^= 1,
                2 => seeds[0].offset ^= 1,
                3 => { seeds.swap(0, 1); }
                4 => { seeds.pop(); }
                5 => cp.count -= 1,
                6 => cp.root[0] ^= 1,
                7 => {},
                _ => unreachable!(),
            }
            assert!(replay.advance(source, &seeds, cp).is_err());
            assert_eq!(replay.checkpoint(), Err(ReplayError::Failed));
            assert_eq!(replay.advance(events[0], &[], archive.checkpoint(1).unwrap()), Err(ReplayError::Failed));
        }
        let mut replay = SemanticReplay::new(context);
        assert_eq!(replay.advance(events[0], &[parameters(Interval { start: 0, height: 1 })], archive.checkpoint(1).unwrap()), Err(ReplayError::SeedTranscriptMismatch));
    }

    #[test]
    fn short_chronological_extension_cannot_replace_full_counter_semantic_replay() {
        let context = [195; 32];
        let events = [event(0, 0), event(1, 1)];
        let mut archive = EagerArchive::new(context);
        for &source in &events { archive.append(source, parameters).unwrap(); }
        let interval = Interval { start: 0, height: 1 };
        let node = archive.node(interval).unwrap();
        let mut header = node.header;
        let q = events[0].key;
        let buckets = header.counters.counters().unwrap();
        let slot = header.seed.bucket(&q, buckets).unwrap();
        let mut false_counts = vec![0; buckets];
        false_counts[(slot + 1) % buckets] = 2;
        let counters = CounterTree::build(&false_counts, header.counters.block_bits).unwrap();
        header.counters = counters.root();
        let children = [archive.root(Interval { start: 0, height: 0 }).unwrap(), archive.root(Interval { start: 1, height: 0 }).unwrap()];
        let header_hash = header.hash(&context, interval);
        let false_root = branch_root(&context, interval, header_hash, children);
        let false_cp = checkpoint(&context, 2, &[false_root]).unwrap();
        let cp1 = archive.checkpoint(1).unwrap();
        let extension = ExtensionProof { old_roots: vec![children[0]], suffix_roots: vec![children[1]], merge_headers: vec![header_hash] };
        assert!(verify_extension(&context, cp1, false_cp, &extension));
        let counter: CounterProof = counters.open_counter(slot).unwrap().1;
        let zero = HistoryProof { roots: vec![QueryProof::Zero { header, children, counter }] };
        assert_eq!(verify_history(&context, false_cp, &q, &zero), Some(vec![]));
        let mut replay = SemanticReplay::new(context);
        replay.advance(events[0], &[], cp1).unwrap();
        assert_eq!(replay.advance(events[1], &archive.seed_transcript(2).unwrap(), false_cp), Err(ReplayError::IndexRootMismatch));
        assert_eq!(replay.checkpoint(), Err(ReplayError::Failed));
    }
}
