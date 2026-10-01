use super::{INTERVAL_STEP_FACTOR, IntervalJob, RunPair, ingest};
use crate::{ArchiveLayout, CatalogKey, Checkpoint, ChronicleArchive, ChronicleError, ChronicleExtension, DigestBytes,
    GeneratedHistoryProof, GeometryError, Interval, IntervalProof, LogContext, SetupWork, SourceRecord};

#[derive(Default)]
struct RunQueue {
    slots: [Option<RunPair>; 4],
    head: usize,
    len: usize,
}

impl RunQueue {
    fn push(&mut self, run: RunPair) {
        assert!(self.len < 4, "proved four-slot ready-run bound");
        if self.len != 0 {
            let last = self.slots[(self.head + self.len - 1) % 4].as_ref().unwrap();
            assert_eq!(last.interval.height(), run.interval.height());
            assert_eq!(last.interval.end(), run.interval.start());
        }
        let slot = (self.head + self.len) % 4;
        assert!(self.slots[slot].is_none());
        self.slots[slot] = Some(run);
        self.len += 1;
    }

    fn pop(&mut self) -> Option<RunPair> {
        if self.len == 0 { return None; }
        let run = self.slots[self.head].take().expect("occupied queue head");
        self.head = (self.head + 1) % 4;
        self.len -= 1;
        Some(run)
    }

    fn heap_bytes(&self) -> usize { self.slots.iter().flatten().map(RunPair::heap_bytes).sum() }
}

#[derive(Default)]
struct Level {
    ready: RunQueue,
    active: Option<IntervalJob>,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct SchedulerWork {
    pub source_appends: usize,
    pub source_record_bytes: usize,
    pub height_visits: usize,
    pub jobs_started: usize,
    pub jobs_completed: usize,
    pub job_steps: usize,
    pub queue_pushes: usize,
    pub queue_pops: usize,
    pub level_growths: usize,
    pub level_descriptor_bytes_bound: usize,
    pub peak_queue_len: usize,
    pub peak_live_jobs: usize,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct AppendWork {
    pub count: usize,
    pub source_record_bytes: usize,
    pub height_visits: usize,
    pub jobs_started: usize,
    pub jobs_completed: usize,
    pub job_steps: usize,
    pub job_steps_bound: u128,
    pub setup: SetupWork,
    pub level_descriptor_bytes_bound: usize,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ScheduledMemory {
    /// Includes pending rank-plane workspace owned by archive containers.
    pub archive_heap_bytes: usize,
    pub queued_run_heap_bytes: usize,
    pub active_job_heap_bytes: usize,
    pub level_heap_bytes: usize,
}

impl ScheduledMemory {
    pub fn total_heap_bytes(self) -> usize {
        self.archive_heap_bytes + self.queued_run_heap_bytes + self.active_job_heap_bytes + self.level_heap_bytes
    }
}

fn quota(base: u32, height: u32, layout: ArchiveLayout) -> usize {
    let amount = (((2 * INTERVAL_STEP_FACTOR) as u128) << base) * layout.weight(height) as u128;
    amount.min(usize::MAX as u128) as usize
}

/// Returns an interval exactly on its first service tick. A deadline beyond
/// the source-count range is never a required published node.
pub(crate) fn released(count: usize, base: u32, height: u32) -> Option<Interval> {
    if height == 0 { return None; }
    let size = 1usize.checked_shl(height)?;
    let end = if height <= base { count }
        else { count.checked_sub((size >> (base + 1)).checked_add(1)?)? };
    if end < size || end % size != 0 { return None; }
    let interval = Interval::new(end - size, height).ok()?;
    interval.ready_at(base)?;
    Some(interval)
}

/// Logical append-clock scheduling of the complete interval controller.
/// Checkpoints still need external authentication and full semantic auditing.
/// Allocation/free operations use the documented model, not an OS latency bound.
/// For a fixed base height, append uses O(log n) bounded native work plus
/// hashing the input bytes. Read-only proof and memory reports are separate.
pub struct ScheduledArchive {
    core: ChronicleArchive,
    levels: Vec<Level>,
    live_jobs: usize,
    work: SchedulerWork,
}

impl ScheduledArchive {
    pub fn new(context: LogContext) -> Result<Self, GeometryError> {
        Self::with_layout(context, ArchiveLayout::default())
    }

    pub fn with_layout(context: LogContext, layout: ArchiveLayout) -> Result<Self, GeometryError> {
        Ok(Self { core: ChronicleArchive::with_layout(context, layout)?, levels: Vec::new(), live_jobs: 0, work: SchedulerWork::default() })
    }

    pub fn layout(&self) -> ArchiveLayout { self.core.layout() }
    pub fn len(&self) -> usize { self.core.len() }
    pub fn is_empty(&self) -> bool { self.core.is_empty() }
    pub fn context(&self) -> LogContext { self.core.context() }
    pub fn work(&self) -> SchedulerWork { self.work }
    pub fn pending_jobs(&self) -> usize { self.live_jobs }
    pub fn pending_steps(&self) -> usize {
        self.levels.iter().filter_map(|level| level.active.as_ref()).map(|job| job.work().steps).sum()
    }

    pub fn root_vector(&self, count: usize) -> Result<Vec<DigestBytes>, ChronicleError> {
        self.core.root_vector(count)
    }

    pub fn checkpoint(&self, count: usize) -> Result<Checkpoint, ChronicleError> {
        self.core.checkpoint(count)
    }

    pub fn prove_extension(&self, old_count: usize, new_count: usize) -> Result<ChronicleExtension, ChronicleError> {
        self.core.prove_extension(old_count, new_count)
    }

    pub fn prove_interval(&self, count: usize, target: Interval) -> Result<IntervalProof, ChronicleError> {
        self.core.prove_interval(count, target)
    }

    pub fn prove_history(&self, count: usize, key: &CatalogKey) -> Result<GeneratedHistoryProof, ChronicleError> {
        self.core.prove_history(count, key)
    }

    /// A read-only capacity report; walking retained objects is not append work.
    pub fn memory(&self) -> ScheduledMemory {
        let values = &self.core.catalogs.values;
        let groups = &values.groups;
        let routing = &groups.routing;
        let eager_cover_bytes = routing.cover.capacity() * std::mem::size_of::<Option<Vec<usize>>>()
            + routing.cover.iter().flatten().map(|run| run.capacity() * std::mem::size_of::<usize>()).sum::<usize>();
        ScheduledMemory {
            archive_heap_bytes: values.source_heap_bytes() + values.cached_value_heap_bytes()
                + groups.helper_heap_bytes() + routing.routing_heap_bytes() + eager_cover_bytes
                + self.core.catalogs.catalog_heap_bytes() + self.core.chronicle_heap_bytes(),
            queued_run_heap_bytes: self.levels.iter().map(|level| level.ready.heap_bytes()).sum(),
            active_job_heap_bytes: self.levels.iter().filter_map(|level| level.active.as_ref()).map(IntervalJob::heap_bytes).sum(),
            level_heap_bytes: self.levels.capacity() * std::mem::size_of::<Level>(),
        }
    }

    fn start(&mut self, height: usize, job: IntervalJob) {
        assert_eq!(job.interval().height() as usize, height);
        assert!(self.levels[height].active.is_none(), "nonoverlapping service windows");
        self.levels[height].active = Some(job);
        self.live_jobs += 1;
        self.work.jobs_started += 1;
        self.work.peak_live_jobs = self.work.peak_live_jobs.max(self.live_jobs);
    }

    pub fn append(&mut self, record: SourceRecord) -> Result<AppendWork, ChronicleError> {
        let layout = self.layout();
        let before = self.work;
        let setup_before = self.core.setup_work();
        let bytes_before = self.core.catalogs.values.work.record_bytes;
        let leaf = ingest(&mut self.core, record)?;
        let count = self.len();
        let top = count.ilog2();
        let wanted = top as usize + 1;
        if self.levels.len() < wanted {
            let moved = if self.levels.capacity() < wanted {
                self.work.level_growths += 1;
                self.levels.len()
            } else { 0 };
            self.work.level_descriptor_bytes_bound += (moved + wanted - self.levels.len()) * std::mem::size_of::<Level>();
            self.levels.resize_with(wanted, Level::default);
        }
        self.work.source_appends += 1;
        self.work.source_record_bytes += self.core.catalogs.values.work.record_bytes - bytes_before;
        self.start(0, IntervalJob::leaf(leaf, layout)?);
        let base = self.context().base_height;
        let mut weight_sum = 0usize;
        for height in 0..=top {
            weight_sum += layout.weight(height);
            self.work.height_visits += 1;
            let level = height as usize;
            if let Some(interval) = released(count, base, height) {
                let children = interval.children().expect("nonleaf release");
                let available_at = if height <= base { count } else { count - 1 };
                assert!(children.iter().all(|child| child.ready(available_at, base)));
                let left = self.levels[level - 1].ready.pop().expect("completed left child by release");
                let right = self.levels[level - 1].ready.pop().expect("completed right child by release");
                self.work.queue_pops += 2;
                assert_eq!([left.interval, right.interval], children);
                self.start(level, IntervalJob::parent(left, right, layout)?);
            }
            if let Some(job) = self.levels[level].active.as_mut() {
                let granted = quota(base, height, layout);
                let consumed = job.advance(&mut self.core, granted)?;
                assert!(consumed <= granted);
                self.work.job_steps += consumed;
                let deadline = job.interval().ready_at(base).expect("finite service deadline");
                assert!(job.is_complete() || count < deadline, "complete interval missed its deadline");
                if job.is_complete() {
                    let run = self.levels[level].active.take().unwrap().finish()?;
                    self.live_jobs -= 1;
                    self.work.jobs_completed += 1;
                    self.levels[level].ready.push(run);
                    self.work.queue_pushes += 1;
                    self.work.peak_queue_len = self.work.peak_queue_len.max(self.levels[level].ready.len);
                }
            }
        }
        let setup = self.core.setup_work();
        let job_steps_bound = (((2 * INTERVAL_STEP_FACTOR) as u128) << base)
            * weight_sum as u128;
        let job_steps = self.work.job_steps - before.job_steps;
        assert!(job_steps as u128 <= job_steps_bound);
        Ok(AppendWork { count, source_record_bytes: self.work.source_record_bytes - before.source_record_bytes,
            height_visits: self.work.height_visits - before.height_visits,
            jobs_started: self.work.jobs_started - before.jobs_started,
            jobs_completed: self.work.jobs_completed - before.jobs_completed, job_steps, job_steps_bound,
            setup: SetupWork { heights: setup.heights - setup_before.heights, rank_layouts: setup.rank_layouts - setup_before.rank_layouts,
                backing_growths: setup.backing_growths - setup_before.backing_growths,
                descriptor_bytes_bound: setup.descriptor_bytes_bound - setup_before.descriptor_bytes_bound },
            level_descriptor_bytes_bound: self.work.level_descriptor_bytes_bound - before.level_descriptor_bytes_bound })
    }
}

#[cfg(test)]
#[path = "scheduled_tests.rs"]
mod tests;
