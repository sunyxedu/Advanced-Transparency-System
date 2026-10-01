use crate::{CatalogBuilder, CatalogEntry, CatalogError, CatalogKey, Checkpoint, ChronicleBody,
    ChronicleError, ChronicleOpening, CommittedValue, DigestBytes, GeometryError, Interval,
    LogContext, SourceRecord, checkpoint_digest, chronicle_hash, ready_cover, record_digest};
use crate::chronicle::pipeline::scheduled::released;
use crate::object_arena::ObjectArena;
use sha2::{Digest, Sha256};

const REPLAY_STEP_FACTOR: usize = 16;

#[derive(Clone, Copy, Debug)]
struct Tuple { key: CatalogKey, position: usize, digest: DigestBytes }

struct Run { interval: Interval, sorted: Vec<Tuple> }

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Stage {
    ReserveRun, Merge, ReserveEntries, ScanGroup, StartHash, HashGroup,
    FinishValue, BeginCatalog, Catalog, FinishCatalog, Publish, Complete,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ReplayWork {
    pub records: usize,
    pub record_bytes: usize,
    pub height_visits: usize,
    pub intervals: usize,
    pub steps: usize,
    pub transitions: usize,
    pub merged_tuples: usize,
    pub scanned_tuples: usize,
    pub hashed_references: usize,
    pub list_hashes: usize,
    pub catalog_steps: usize,
    pub catalog_hashes: usize,
    pub chronicle_hashes: usize,
    pub queue_pushes: usize,
    pub queue_pops: usize,
    pub peak_queue_len: usize,
    pub descriptor_bytes_bound: usize,
}

impl ReplayWork {
    fn add_body(&mut self, other: Self) {
        self.intervals += other.intervals;
        self.steps += other.steps;
        self.transitions += other.transitions;
        self.merged_tuples += other.merged_tuples;
        self.scanned_tuples += other.scanned_tuples;
        self.hashed_references += other.hashed_references;
        self.list_hashes += other.list_hashes;
        self.catalog_steps += other.catalog_steps;
        self.catalog_hashes += other.catalog_hashes;
        self.chronicle_hashes += other.chronicle_hashes;
    }
}

struct Job {
    interval: Interval,
    body: ChronicleBody,
    left: Vec<Tuple>,
    right: Vec<Tuple>,
    left_at: usize,
    right_at: usize,
    sorted: Vec<Tuple>,
    entries: Vec<CatalogEntry>,
    lo: usize,
    hi: usize,
    hashed: usize,
    hash: Option<Sha256>,
    catalog: Option<CatalogBuilder>,
    catalog_root: DigestBytes,
    stage: Stage,
    work: ReplayWork,
}

impl Job {
    fn empty(interval: Interval, body: ChronicleBody, stage: Stage) -> Self {
        Self { interval, body, left: Vec::new(), right: Vec::new(), left_at: 0, right_at: 0,
            sorted: Vec::new(), entries: Vec::new(), lo: 0, hi: 0, hashed: 0, hash: None,
            catalog: None, catalog_root: [0; 32], stage, work: ReplayWork::default() }
    }

    fn leaf(position: usize, key: CatalogKey, digest: DigestBytes) -> Self {
        let interval = Interval::new(position, 0).expect("prechecked source count");
        let mut job = Self::empty(interval, ChronicleBody::Leaf { source: digest }, Stage::ReserveEntries);
        job.sorted = vec![Tuple { key, position, digest }];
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
        (self.left.capacity() + self.right.capacity() + self.sorted.capacity()) * std::mem::size_of::<Tuple>()
            + self.entries.capacity() * std::mem::size_of::<CatalogEntry>()
            + self.catalog.as_ref().map_or(0, CatalogBuilder::reserved_heap_bytes)
    }

    fn step(&mut self, roots: &mut ObjectArena<DigestBytes>) -> Result<(), CatalogError> {
        let next = match self.stage {
            Stage::ReserveRun => {
                self.work.transitions += 1;
                self.sorted = Vec::with_capacity(self.interval.size());
                Stage::Merge
            }
            Stage::Merge => {
                let take_left = self.right_at == self.right.len() || (self.left_at < self.left.len()
                    && (self.left[self.left_at].key, self.left[self.left_at].position)
                        < (self.right[self.right_at].key, self.right[self.right_at].position));
                let next = if take_left { let entry = self.left[self.left_at]; self.left_at += 1; entry }
                    else { let entry = self.right[self.right_at]; self.right_at += 1; entry };
                self.sorted.push(next);
                self.work.merged_tuples += 1;
                if self.sorted.len() == self.interval.size() {
                    self.left = Vec::new();
                    self.right = Vec::new();
                    Stage::ReserveEntries
                } else { Stage::Merge }
            }
            Stage::ReserveEntries => {
                self.work.transitions += 1;
                self.entries = Vec::with_capacity(self.sorted.len());
                Stage::ScanGroup
            }
            Stage::ScanGroup => {
                self.hi += 1;
                self.work.scanned_tuples += 1;
                if self.hi == self.sorted.len() || self.sorted[self.hi].key != self.sorted[self.lo].key {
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
                self.hash.as_mut().unwrap().update(self.sorted[self.hashed].digest);
                self.hashed += 1;
                self.work.hashed_references += 1;
                if self.hashed == self.hi { Stage::FinishValue } else { Stage::HashGroup }
            }
            Stage::FinishValue => {
                let first = self.sorted[self.lo];
                let last = self.sorted[self.hi - 1];
                let digest = self.hash.take().unwrap().finalize().into();
                self.entries.push(CatalogEntry { key: first.key, value: CommittedValue {
                    count: self.hi - self.lo, digest, first: first.position, first_digest: first.digest,
                    last: last.position, last_digest: last.digest } });
                self.work.list_hashes += 1;
                self.lo = self.hi;
                if self.hi == self.sorted.len() { Stage::BeginCatalog } else { Stage::ScanGroup }
            }
            Stage::BeginCatalog => {
                self.work.transitions += 1;
                self.catalog = Some(CatalogBuilder::new(std::mem::take(&mut self.entries), usize::MAX)?);
                Stage::Catalog
            }
            Stage::Catalog => {
                let catalog = self.catalog.as_mut().unwrap();
                assert_eq!(catalog.advance(1)?, 1);
                self.work.catalog_steps += 1;
                if catalog.is_complete() { Stage::FinishCatalog } else { Stage::Catalog }
            }
            Stage::FinishCatalog => {
                self.work.transitions += 1;
                let catalog = self.catalog.take().unwrap().finish()?;
                self.catalog_root = catalog.root();
                let work = catalog.work();
                self.work.catalog_hashes += work.leaf_hashes + work.branch_hashes + work.empty_hashes;
                Stage::Publish
            }
            Stage::Publish => {
                self.work.transitions += 1;
                let opening = ChronicleOpening { catalog: self.catalog_root, body: self.body };
                let root = chronicle_hash(self.interval, &opening).expect("matching replay node type");
                assert_eq!(roots.len(), self.interval.index());
                roots.push(root);
                self.work.chronicle_hashes += 1;
                self.work.intervals += 1;
                Stage::Complete
            }
            Stage::Complete => unreachable!("completed replay job"),
        };
        self.stage = next;
        Ok(())
    }

    fn advance(&mut self, roots: &mut ObjectArena<DigestBytes>, budget: usize) -> Result<usize, CatalogError> {
        let mut used = 0;
        while used < budget && !self.complete() {
            self.step(roots)?;
            self.work.steps += 1;
            used += 1;
        }
        if self.complete() { assert!(self.work.steps as u128 <= REPLAY_STEP_FACTOR as u128 * self.interval.size() as u128); }
        Ok(used)
    }

    fn finish(self) -> (Run, ReplayWork) {
        assert!(self.complete());
        (Run { interval: self.interval, sorted: self.sorted }, self.work)
    }
}

#[derive(Default)]
struct Level {
    roots: ObjectArena<DigestBytes>,
    ready: [Option<Run>; 4],
    head: usize,
    len: usize,
    job: Option<Job>,
}

impl Level {
    fn push(&mut self, run: Run) {
        assert!(self.len < 4, "four-slot replay queue bound");
        if self.len != 0 {
            let previous = self.ready[(self.head + self.len - 1) % 4].as_ref().unwrap();
            assert_eq!(previous.interval.end(), run.interval.start());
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
pub struct ReplayAppendWork {
    pub record_bytes: usize,
    pub height_visits: usize,
    pub steps: usize,
    pub steps_bound: u128,
    pub descriptor_bytes_bound: usize,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ReplayMemory {
    pub digest_heap_bytes: usize,
    pub queued_heap_bytes: usize,
    pub active_heap_bytes: usize,
    pub descriptor_heap_bytes: usize,
}

impl ReplayMemory {
    pub fn total_heap_bytes(self) -> usize {
        self.digest_heap_bytes + self.queued_heap_bytes + self.active_heap_bytes + self.descriptor_heap_bytes
    }
}

/// Independently computes event-index roots from all input events, retaining
/// no raw payloads or historical query helpers. This is not a CT parser, source
/// authenticator, or signed semantic-audit statement. Fixed base height and
/// constant-cost allocation/free are premises of the native append bound.
pub struct RootReplay {
    context: LogContext,
    count: usize,
    levels: Vec<Level>,
    work: ReplayWork,
    failed: Option<ChronicleError>,
}

impl RootReplay {
    pub fn new(context: LogContext) -> Result<Self, GeometryError> {
        if !context.valid() { return Err(GeometryError::InvalidBaseHeight); }
        Ok(Self { context, count: 0, levels: Vec::new(), work: ReplayWork::default(), failed: None })
    }

    pub fn len(&self) -> usize { self.count }
    pub fn is_empty(&self) -> bool { self.count == 0 }
    pub fn context(&self) -> LogContext { self.context }

    /// Includes partially executed jobs; scanning O(log n) levels is read-only.
    pub fn work(&self) -> ReplayWork {
        let mut result = self.work;
        for job in self.levels.iter().filter_map(|level| level.job.as_ref()) { result.add_body(job.work); }
        result
    }

    pub fn memory(&self) -> ReplayMemory {
        ReplayMemory {
            digest_heap_bytes: self.levels.iter().map(|level| level.roots.allocated_heap_bytes()).sum(),
            queued_heap_bytes: self.levels.iter().flat_map(|level| level.ready.iter().flatten())
                .map(|run| run.sorted.capacity() * std::mem::size_of::<Tuple>()).sum(),
            active_heap_bytes: self.levels.iter().filter_map(|level| level.job.as_ref()).map(Job::heap_bytes).sum(),
            descriptor_heap_bytes: self.levels.capacity() * std::mem::size_of::<Level>(),
        }
    }

    pub fn root_vector(&self, count: usize) -> Result<Vec<DigestBytes>, ChronicleError> {
        if let Some(error) = self.failed { return Err(error); }
        if count > self.count { return Err(ChronicleError::UnknownCheckpoint); }
        ready_cover(count, self.context.base_height)?.into_iter().map(|interval| {
            self.levels.get(interval.height() as usize).and_then(|level| level.roots.get(interval.index()))
                .copied().ok_or(ChronicleError::UnknownInterval)
        }).collect()
    }

    pub fn checkpoint(&self, count: usize) -> Result<Checkpoint, ChronicleError> {
        let roots = self.root_vector(count)?;
        Ok(Checkpoint { count, digest: checkpoint_digest(&self.context, count, &roots).unwrap() })
    }

    pub fn matches(&self, context: &LogContext, checkpoint: &Checkpoint) -> bool {
        *context == self.context && self.checkpoint(checkpoint.count).ok().as_ref() == Some(checkpoint)
    }

    pub fn append(&mut self, record: &SourceRecord) -> Result<ReplayAppendWork, ChronicleError> {
        if let Some(error) = self.failed { return Err(error); }
        let result = self.append_inner(record);
        if let Err(error) = result { self.failed = Some(error); }
        result
    }

    fn append_inner(&mut self, record: &SourceRecord) -> Result<ReplayAppendWork, ChronicleError> {
        let position = self.count;
        let count = position.checked_add(1).ok_or(GeometryError::InvalidRange)?;
        let record_bytes = 55usize.checked_add(record.payload.len()).ok_or(GeometryError::InvalidRange)?;
        let digest = record_digest(position, record);
        let top = count.ilog2() as usize;
        let mut descriptor_bytes = 0;
        if self.levels.len() <= top {
            let moved = if self.levels.capacity() <= top { self.levels.len() } else { 0 };
            descriptor_bytes = (moved + top + 1 - self.levels.len()) * std::mem::size_of::<Level>();
            self.levels.resize_with(top + 1, Level::default);
        }
        assert!(self.levels[0].job.is_none());
        self.levels[0].job = Some(Job::leaf(position, record.key, digest));
        let base = self.context.base_height;
        let raw_quota = ((2 * REPLAY_STEP_FACTOR) as u128) << base;
        let quota = raw_quota.min(usize::MAX as u128) as usize;
        let mut used = 0;
        for height in 0..=top {
            if let Some(interval) = released(count, base, height as u32) {
                assert!(self.levels[height].job.is_none());
                let child = &mut self.levels[height - 1];
                let left = child.pop();
                let right = child.pop();
                assert_eq!([left.interval, right.interval], interval.children().unwrap());
                let left_root = child.roots[left.interval.index()];
                let right_root = child.roots[right.interval.index()];
                self.work.queue_pops += 2;
                self.levels[height].job = Some(Job::parent(left, right, left_root, right_root));
            }
            let level = &mut self.levels[height];
            if let Some(job) = level.job.as_mut() {
                used += job.advance(&mut level.roots, quota)?;
                assert!(job.complete() || count < job.interval.ready_at(base).unwrap(), "replay deadline");
                if job.complete() {
                    let (run, work) = level.job.take().unwrap().finish();
                    self.work.add_body(work);
                    level.push(run);
                    self.work.queue_pushes += 1;
                    self.work.peak_queue_len = self.work.peak_queue_len.max(level.len);
                }
            }
        }
        self.count = count;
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
#[path = "replay_tests.rs"]
mod tests;
