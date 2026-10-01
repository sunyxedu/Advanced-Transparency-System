use crate::{CatalogEntry, CatalogKey, Checkpoint, ChronicleBody, ChronicleError,
    ChronicleExtension, ChronicleOpening, ChronicleStep, CommittedValue, DigestBytes,
    GeneratedHistoryProof, GeometryError, HistoryProof, HistoryWork, Interval,
    IntervalHistory, IntervalProof, LogContext, PositionedRecord, ReplayAppendWork,
    SourceRecord, checkpoint_digest, chronicle_hash, extension_plan, ready_cover, record_digest};
use crate::chronicle::pipeline::scheduled::released;
use crate::full_catalog::{FullCatalog, FullCatalogBuilder};
use crate::object_arena::ObjectArena;
use sha2::{Digest, Sha256};
use std::num::NonZeroUsize;

const STEP_FACTOR: usize = 16;

struct Record { source: SourceRecord, digest: DigestBytes, next: Option<NonZeroUsize> }
struct Run { interval: Interval, sorted: Vec<usize> }
struct Node { opening: ChronicleOpening, digest: DigestBytes, catalog: FullCatalog }

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct MaterializedWork {
    pub records: usize,
    pub record_bytes: usize,
    pub height_visits: usize,
    pub intervals: usize,
    pub steps: usize,
    pub merged_positions: usize,
    pub scanned_positions: usize,
    pub hashed_references: usize,
    pub link_checks: usize,
    pub link_assignments: usize,
    pub catalog_hashes: usize,
    pub peak_queue_len: usize,
    pub descriptor_bytes_bound: usize,
}

impl MaterializedWork {
    fn add_job(&mut self, other: Self) {
        self.intervals += other.intervals;
        self.steps += other.steps;
        self.merged_positions += other.merged_positions;
        self.scanned_positions += other.scanned_positions;
        self.hashed_references += other.hashed_references;
        self.link_checks += other.link_checks;
        self.link_assignments += other.link_assignments;
        self.catalog_hashes += other.catalog_hashes;
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Stage {
    ReserveRun, Merge, ReserveEntries, ScanGroup, StartHash, HashGroup,
    FinishValue, BeginCatalog, Catalog, FinishCatalog, Publish, Complete,
}

struct Job {
    interval: Interval,
    body: ChronicleBody,
    left: Vec<usize>,
    right: Vec<usize>,
    left_at: usize,
    right_at: usize,
    sorted: Vec<usize>,
    distinct: usize,
    entries: Vec<CatalogEntry>,
    lo: usize,
    hi: usize,
    hashed: usize,
    hash: Option<Sha256>,
    builder: Option<FullCatalogBuilder>,
    catalog: Option<FullCatalog>,
    stage: Stage,
    work: MaterializedWork,
}

impl Job {
    fn empty(interval: Interval, body: ChronicleBody, stage: Stage) -> Self {
        Self { interval, body, left: Vec::new(), right: Vec::new(), left_at: 0, right_at: 0,
            sorted: Vec::new(), distinct: 0, entries: Vec::new(), lo: 0, hi: 0, hashed: 0,
            hash: None, builder: None, catalog: None, stage, work: MaterializedWork::default() }
    }

    fn leaf(position: usize, digest: DigestBytes) -> Self {
        let interval = Interval::new(position, 0).expect("representable source position");
        let mut job = Self::empty(interval, ChronicleBody::Leaf { source: digest }, Stage::ReserveEntries);
        job.sorted = vec![position];
        job.distinct = 1;
        job
    }

    fn parent(left: Run, right: Run, left_root: DigestBytes, right_root: DigestBytes) -> Self {
        let interval = left.interval.parent().expect("representable released parent");
        assert_eq!(interval.children().unwrap(), [left.interval, right.interval]);
        let mut job = Self::empty(interval, ChronicleBody::Branch { left: left_root, right: right_root }, Stage::ReserveRun);
        job.left = left.sorted;
        job.right = right.sorted;
        job
    }

    fn complete(&self) -> bool { self.stage == Stage::Complete }

    fn heap_bytes(&self) -> usize {
        (self.left.capacity() + self.right.capacity() + self.sorted.capacity()) * std::mem::size_of::<usize>()
            + self.entries.capacity() * std::mem::size_of::<CatalogEntry>()
            + self.builder.as_ref().map_or(0, FullCatalogBuilder::heap_bytes)
            + self.catalog.as_ref().map_or(0, FullCatalog::heap_bytes)
    }

    fn step(&mut self, records: &mut ObjectArena<Record>, nodes: &mut ObjectArena<Node>) {
        self.stage = match self.stage {
            Stage::ReserveRun => {
                self.sorted = Vec::with_capacity(self.interval.size());
                Stage::Merge
            }
            Stage::Merge => {
                let take_left = self.right_at == self.right.len() || (self.left_at < self.left.len()
                    && (records[self.left[self.left_at]].source.key, self.left[self.left_at])
                        < (records[self.right[self.right_at]].source.key, self.right[self.right_at]));
                let position = if take_left { let value = self.left[self.left_at]; self.left_at += 1; value }
                    else { let value = self.right[self.right_at]; self.right_at += 1; value };
                if self.sorted.last().is_none_or(|&last| records[last].source.key != records[position].source.key) {
                    self.distinct += 1;
                }
                self.sorted.push(position);
                self.work.merged_positions += 1;
                if self.sorted.len() == self.interval.size() {
                    self.left = Vec::new();
                    self.right = Vec::new();
                    Stage::ReserveEntries
                } else { Stage::Merge }
            }
            Stage::ReserveEntries => {
                self.entries = Vec::with_capacity(self.distinct);
                Stage::ScanGroup
            }
            Stage::ScanGroup => {
                self.hi += 1;
                self.work.scanned_positions += 1;
                if self.hi == self.sorted.len()
                    || records[self.sorted[self.hi]].source.key != records[self.sorted[self.lo]].source.key {
                    Stage::StartHash
                } else { Stage::ScanGroup }
            }
            Stage::StartHash => {
                let mut hash = Sha256::new();
                hash.update(b"values\0");
                hash.update(((self.hi - self.lo) as u64).to_be_bytes());
                self.hash = Some(hash);
                self.hashed = self.lo;
                Stage::HashGroup
            }
            Stage::HashGroup => {
                let position = self.sorted[self.hashed];
                self.hash.as_mut().unwrap().update(records[position].digest);
                if self.hashed != self.lo {
                    let previous = self.sorted[self.hashed - 1];
                    assert!(previous < position);
                    let next = NonZeroUsize::new(position).expect("successor is positive");
                    self.work.link_checks += 1;
                    match records[previous].next {
                        Some(saved) => assert_eq!(saved, next, "immutable established successor"),
                        None => { records[previous].next = Some(next); self.work.link_assignments += 1; }
                    }
                }
                self.hashed += 1;
                self.work.hashed_references += 1;
                if self.hashed == self.hi { Stage::FinishValue } else { Stage::HashGroup }
            }
            Stage::FinishValue => {
                let first = self.sorted[self.lo];
                let last = self.sorted[self.hi - 1];
                let digest = self.hash.take().unwrap().finalize().into();
                assert!(self.entries.len() < self.entries.capacity());
                self.entries.push(CatalogEntry { key: records[first].source.key, value: CommittedValue {
                    count: self.hi - self.lo, digest, first, first_digest: records[first].digest,
                    last, last_digest: records[last].digest } });
                self.lo = self.hi;
                if self.hi == self.sorted.len() { Stage::BeginCatalog } else { Stage::ScanGroup }
            }
            Stage::BeginCatalog => {
                assert_eq!(self.entries.len(), self.distinct);
                self.builder = Some(FullCatalogBuilder::new(std::mem::take(&mut self.entries)));
                Stage::Catalog
            }
            Stage::Catalog => {
                let builder = self.builder.as_mut().unwrap();
                assert_eq!(builder.advance(1), 1);
                if builder.complete() { Stage::FinishCatalog } else { Stage::Catalog }
            }
            Stage::FinishCatalog => {
                let builder = self.builder.take().unwrap();
                assert_eq!(builder.steps(), 3 * self.distinct - 2);
                self.work.catalog_hashes += builder.hash_count();
                self.catalog = Some(builder.finish());
                Stage::Publish
            }
            Stage::Publish => {
                let catalog = self.catalog.take().unwrap();
                let opening = ChronicleOpening { catalog: catalog.root(), body: self.body };
                let digest = chronicle_hash(self.interval, &opening).expect("matching interval kind");
                assert_eq!(nodes.len(), self.interval.index());
                nodes.push(Node { opening, digest, catalog });
                self.work.intervals += 1;
                Stage::Complete
            }
            Stage::Complete => unreachable!("completed materialized job"),
        };
    }

    fn advance(&mut self, records: &mut ObjectArena<Record>, nodes: &mut ObjectArena<Node>, budget: usize) -> usize {
        let mut used = 0;
        while used < budget && !self.complete() {
            self.step(records, nodes);
            self.work.steps += 1;
            used += 1;
        }
        if self.complete() { assert!(self.work.steps as u128 <= STEP_FACTOR as u128 * self.interval.size() as u128); }
        used
    }

    fn finish(self) -> (Run, MaterializedWork) {
        assert!(self.complete());
        (Run { interval: self.interval, sorted: self.sorted }, self.work)
    }
}

#[derive(Default)]
struct Level {
    nodes: ObjectArena<Node>,
    ready: [Option<Run>; 4],
    head: usize,
    len: usize,
    job: Option<Job>,
}

impl Level {
    fn push(&mut self, run: Run) {
        assert!(self.len < 4, "four-slot ready queue");
        if self.len != 0 {
            let last = self.ready[(self.head + self.len - 1) % 4].as_ref().unwrap();
            assert_eq!(last.interval.end(), run.interval.start());
        }
        self.ready[(self.head + self.len) % 4] = Some(run);
        self.len += 1;
    }

    fn pop(&mut self) -> Run {
        assert!(self.len != 0);
        let run = self.ready[self.head].take().unwrap();
        self.head = (self.head + 1) % 4;
        self.len -= 1;
        run
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct MaterializedMemory {
    pub source_heap_bytes: usize,
    /// Includes completed node objects, owned entry arrays and hash arrays.
    pub catalog_heap_bytes: usize,
    pub queued_heap_bytes: usize,
    pub active_heap_bytes: usize,
    pub descriptor_heap_bytes: usize,
}

impl MaterializedMemory {
    pub fn total_heap_bytes(self) -> usize {
        self.source_heap_bytes + self.catalog_heap_bytes + self.queued_heap_bytes
            + self.active_heap_bytes + self.descriptor_heap_bytes
    }
}

/// Full-directory experimental control with the same native roots, proof
/// format, release deadlines and semantic replay obligation as ScheduledArchive.
/// No compressed routing is built. Worst retained auxiliaries are O(n log n);
/// fixed-base append is O(log n) bounded work under the same allocation model.
pub struct MaterializedArchive {
    context: LogContext,
    records: ObjectArena<Record>,
    levels: Vec<Level>,
    work: MaterializedWork,
}

impl MaterializedArchive {
    pub fn new(context: LogContext) -> Result<Self, GeometryError> {
        if !context.valid() { return Err(GeometryError::InvalidBaseHeight); }
        Ok(Self { context, records: ObjectArena::default(), levels: Vec::new(), work: MaterializedWork::default() })
    }

    pub fn len(&self) -> usize { self.records.len() }
    pub fn is_empty(&self) -> bool { self.len() == 0 }
    pub fn context(&self) -> LogContext { self.context }

    pub fn work(&self) -> MaterializedWork {
        let mut work = self.work;
        for job in self.levels.iter().filter_map(|level| level.job.as_ref()) { work.add_job(job.work); }
        work
    }

    pub fn memory(&self) -> MaterializedMemory {
        MaterializedMemory {
            source_heap_bytes: self.records.allocated_heap_bytes()
                + self.records.iter().map(|record| record.source.payload.capacity()).sum::<usize>(),
            catalog_heap_bytes: self.levels.iter().map(|level| level.nodes.allocated_heap_bytes()
                + level.nodes.iter().map(|node| node.catalog.heap_bytes()).sum::<usize>()).sum(),
            queued_heap_bytes: self.levels.iter().flat_map(|level| level.ready.iter().flatten())
                .map(|run| run.sorted.capacity() * std::mem::size_of::<usize>()).sum(),
            active_heap_bytes: self.levels.iter().filter_map(|level| level.job.as_ref()).map(Job::heap_bytes).sum(),
            descriptor_heap_bytes: self.levels.capacity() * std::mem::size_of::<Level>(),
        }
    }

    pub fn retained_entries(&self) -> usize {
        self.levels.iter().flat_map(|level| level.nodes.iter()).map(|node| node.catalog.len()).sum()
    }

    pub fn pending_jobs(&self) -> usize { self.levels.iter().filter(|level| level.job.is_some()).count() }

    fn node(&self, interval: Interval) -> Result<&Node, ChronicleError> {
        self.levels.get(interval.height() as usize).and_then(|level| level.nodes.get(interval.index()))
            .ok_or(ChronicleError::UnknownInterval)
    }

    fn checked_cover(&self, count: usize) -> Result<Vec<Interval>, ChronicleError> {
        if count > self.len() { return Err(ChronicleError::UnknownCheckpoint); }
        Ok(ready_cover(count, self.context.base_height)?)
    }

    pub fn root_vector(&self, count: usize) -> Result<Vec<DigestBytes>, ChronicleError> {
        self.checked_cover(count)?.into_iter().map(|interval| Ok(self.node(interval)?.digest)).collect()
    }

    pub fn checkpoint(&self, count: usize) -> Result<Checkpoint, ChronicleError> {
        let roots = self.root_vector(count)?;
        Ok(Checkpoint { count, digest: checkpoint_digest(&self.context, count, &roots).expect("exact cover roots") })
    }

    pub fn prove_history(&self, count: usize, key: &CatalogKey) -> Result<GeneratedHistoryProof, ChronicleError> {
        let cover = self.checked_cover(count)?;
        let mut result = GeneratedHistoryProof { proof: HistoryProof { parts: Vec::with_capacity(cover.len()) },
            work: HistoryWork::default() };
        for interval in cover {
            let node = self.node(interval)?;
            let catalog = node.catalog.prove(key);
            let mut records = Vec::new();
            if let Some(value) = catalog.answer(key) {
                records = Vec::with_capacity(value.count);
                let mut position = value.first;
                for at in 0..value.count {
                    assert!(position >= interval.start() && position < interval.end());
                    let record = &self.records[position];
                    assert_eq!(record.source.key, *key);
                    records.push(PositionedRecord { position, record: record.source.clone() });
                    if at + 1 == value.count { assert_eq!(position, value.last); }
                    else {
                        let next = record.next.expect("published full list has its successors").get();
                        assert!(next > position);
                        position = next;
                    }
                }
            }
            result.work.catalogs += 1;
            result.work.catalog_path_steps += catalog.path.len();
            result.work.output_records += records.len();
            result.proof.parts.push(IntervalHistory { opening: node.opening, catalog, records });
        }
        Ok(result)
    }

    pub fn prove_extension(&self, old_count: usize, new_count: usize) -> Result<ChronicleExtension, ChronicleError> {
        if new_count > self.len() { return Err(ChronicleError::UnknownCheckpoint); }
        let plan = extension_plan(old_count, new_count, self.context.base_height)?;
        Ok(ChronicleExtension {
            old_roots: plan.old.into_iter().map(|interval| Ok(self.node(interval)?.digest)).collect::<Result<_, ChronicleError>>()?,
            suffix_roots: plan.suffix.into_iter().map(|interval| Ok(self.node(interval)?.digest)).collect::<Result<_, ChronicleError>>()?,
            merge_catalogs: plan.merges.into_iter().map(|interval| Ok(self.node(interval)?.opening.catalog)).collect::<Result<_, ChronicleError>>()?,
        })
    }

    pub fn prove_interval(&self, count: usize, target: Interval) -> Result<IntervalProof, ChronicleError> {
        let cover = self.checked_cover(count)?;
        if !target.ready(count, self.context.base_height) { return Err(ChronicleError::UnreadyInterval); }
        let root = cover.iter().copied().find(|root| root.contains(target)).ok_or(ChronicleError::UnknownInterval)?;
        let roots = cover.into_iter().map(|interval| Ok(self.node(interval)?.digest)).collect::<Result<_, ChronicleError>>()?;
        let mut proof = IntervalProof { roots, opening: self.node(target)?.opening, path: Vec::new() };
        let mut interval = target;
        while interval != root {
            let parent = interval.parent().expect("containing cover root");
            let [left, right] = parent.children().unwrap();
            let sibling = if interval == left { right } else { left };
            proof.path.push(ChronicleStep { parent_catalog: self.node(parent)?.opening.catalog,
                sibling: self.node(sibling)?.digest });
            interval = parent;
        }
        Ok(proof)
    }

    /// Errors are checked before the first source mutation. All subsequent
    /// jobs consume internal valid data; allocator failure is outside this API.
    pub fn append(&mut self, record: SourceRecord) -> Result<ReplayAppendWork, ChronicleError> {
        let position = self.len();
        let count = position.checked_add(1).ok_or(GeometryError::InvalidRange)?;
        let record_bytes = 55usize.checked_add(record.payload.len()).ok_or(GeometryError::InvalidRange)?;
        let digest = record_digest(position, &record);
        let top = count.ilog2() as usize;
        let mut descriptor_bytes = 0;
        if self.levels.len() <= top {
            let moved = if self.levels.capacity() <= top { self.levels.len() } else { 0 };
            descriptor_bytes = (moved + top + 1 - self.levels.len()) * std::mem::size_of::<Level>();
            self.levels.resize_with(top + 1, Level::default);
        }
        self.records.push(Record { source: record, digest, next: None });
        assert!(self.levels[0].job.is_none());
        self.levels[0].job = Some(Job::leaf(position, digest));
        let base = self.context.base_height;
        let raw_quota = ((2 * STEP_FACTOR) as u128) << base;
        let quota = raw_quota.min(usize::MAX as u128) as usize;
        let mut used = 0;
        for height in 0..=top {
            if let Some(interval) = released(count, base, height as u32) {
                assert!(self.levels[height].job.is_none());
                let child = &mut self.levels[height - 1];
                let left = child.pop();
                let right = child.pop();
                assert_eq!([left.interval, right.interval], interval.children().unwrap());
                let left_root = child.nodes[left.interval.index()].digest;
                let right_root = child.nodes[right.interval.index()].digest;
                self.levels[height].job = Some(Job::parent(left, right, left_root, right_root));
            }
            let level = &mut self.levels[height];
            if let Some(job) = level.job.as_mut() {
                used += job.advance(&mut self.records, &mut level.nodes, quota);
                assert!(job.complete() || count < job.interval.ready_at(base).unwrap(), "materialized deadline");
                if job.complete() {
                    let (run, work) = level.job.take().unwrap().finish();
                    self.work.add_job(work);
                    level.push(run);
                    self.work.peak_queue_len = self.work.peak_queue_len.max(level.len);
                }
            }
        }
        self.work.records += 1;
        self.work.record_bytes += record_bytes;
        self.work.height_visits += top + 1;
        self.work.descriptor_bytes_bound += descriptor_bytes;
        let steps_bound = raw_quota * (top as u128 + 1);
        assert!(used as u128 <= steps_bound);
        Ok(ReplayAppendWork { record_bytes, height_visits: top + 1, steps: used, steps_bound,
            descriptor_bytes_bound: descriptor_bytes })
    }
}

#[cfg(test)]
#[path = "materialized_tests.rs"]
mod tests;
