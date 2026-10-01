use super::{ChronicleArchive, ChronicleBody, ChronicleError, ChronicleNode, ChronicleOpening, chronicle_hash};
use crate::{ArchiveError, ArchiveLayout, BuildError, CatalogBuilder, CatalogEntry, GeometryError, GroupRef,
    Interval, RankLayout, RankPlane, SourceRecord};
use crate::groups::group_build::GroupBuilder;
use crate::object_arena::ObjectArena;
use crate::route_build::RoutingBuilder;
use crate::values::value_build::{ValueBuilder, ValueInputs};

pub(crate) const INTERVAL_STEP_FACTOR: usize = 64;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct SetupWork {
    pub heights: usize,
    pub rank_layouts: usize,
    pub backing_growths: usize,
    /// Conservative initialized/moved descriptor bytes, not allocator latency.
    pub descriptor_bytes_bound: usize,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct IntervalWork {
    pub intervals: usize,
    pub steps: usize,
    pub transitions: usize,
    pub routing_steps: usize,
    pub group_steps: usize,
    pub value_steps: usize,
    pub catalog_steps: usize,
    pub header_publications: usize,
    pub chronicle_hashes: usize,
    pub peak_job_heap_bytes: usize,
}

impl IntervalWork {
    fn add(&mut self, work: Self) {
        self.intervals += work.intervals;
        self.steps += work.steps;
        self.transitions += work.transitions;
        self.routing_steps += work.routing_steps;
        self.group_steps += work.group_steps;
        self.value_steps += work.value_steps;
        self.catalog_steps += work.catalog_steps;
        self.header_publications += work.header_publications;
        self.chronicle_hashes += work.chronicle_hashes;
        self.peak_job_heap_bytes = self.peak_job_heap_bytes.max(work.peak_job_heap_bytes);
    }
}

fn extend_descriptors<T>(rows: &mut Vec<T>, length: usize, create: impl FnMut() -> T, work: &mut SetupWork) {
    if rows.len() >= length { return; }
    let new = length - rows.len();
    let moved = if rows.capacity() < length {
        work.backing_growths += 1;
        rows.len()
    } else { 0 };
    work.descriptor_bytes_bound += (new + moved) * std::mem::size_of::<T>();
    rows.resize_with(length, create);
}

/// Called once per newly reachable height, outside interval body quotas.
/// Array descriptor growth is charged by an explicit O(log n) upper bound.
pub(crate) fn prepare_through(core: &mut ChronicleArchive, top: u32) -> Result<(), ChronicleError> {
    while core.nodes.len() <= top as usize {
        let height = core.nodes.len();
        let length = height + 1;
        let work = &mut core.setup_work;
        let values = &mut core.catalogs.values;
        let grouped = &mut values.groups;
        let routing = &mut grouped.routing;
        extend_descriptors(&mut routing.cover, length, || None, work);
        extend_descriptors(&mut routing.planes, length, Vec::new, work);
        extend_descriptors(&mut routing.groups, length, ObjectArena::default, work);
        extend_descriptors(&mut grouped.state.cover, length, Vec::new, work);
        extend_descriptors(&mut grouped.state.branches, length, ObjectArena::default, work);
        extend_descriptors(&mut grouped.state.directories, length, ObjectArena::default, work);
        extend_descriptors(&mut values.branch_hashes, length, ObjectArena::default, work);
        extend_descriptors(&mut core.catalogs.catalogs, length, ObjectArena::default, work);
        extend_descriptors(&mut core.nodes, length, ObjectArena::default, work);
        if height != 0 && routing.planes[height].is_empty() {
            let sequences = routing.layout.rows(height as u32) as usize;
            let mut planes = Vec::with_capacity(sequences);
            work.backing_growths += 1;
            for level in 0..sequences {
                let bits = routing.layout.jump_bits(height as u32, level as u32).unwrap();
                let layout = RankLayout::new(1usize << height, bits).map_err(ArchiveError::from)?;
                planes.push(RankPlane::new(layout));
                work.rank_layouts += 1;
                work.descriptor_bytes_bound += std::mem::size_of::<RankPlane>();
            }
            routing.planes[height] = planes;
        }
        work.heights += 1;
    }
    Ok(())
}

#[derive(Clone, Debug)]
pub(crate) struct RunPair {
    pub(crate) interval: Interval,
    pub(crate) sorted: Vec<usize>,
    pub(crate) groups: Vec<GroupRef>,
}

impl RunPair {
    fn heap_bytes(&self) -> usize {
        self.sorted.capacity() * std::mem::size_of::<usize>()
            + self.groups.capacity() * std::mem::size_of::<GroupRef>()
    }
}

/// Source byte hashing is charged separately from the fixed-format interval jobs.
pub(crate) fn ingest(core: &mut ChronicleArchive, record: SourceRecord) -> Result<RunPair, ChronicleError> {
    core.catalogs.values.groups.routing.check_append().map_err(ArchiveError::from)?;
    let next = core.len().checked_add(1).ok_or(ArchiveError::Routing(BuildError::SizeOverflow))?;
    prepare_through(core, next.ilog2())?;
    let (position, key) = core.catalogs.values.ingest_record(record).map_err(ArchiveError::from)?;
    let grouped = &mut core.catalogs.values.groups;
    assert_eq!(grouped.routing.keys.len(), position);
    assert_eq!(grouped.state.masks.len(), position);
    grouped.routing.keys.push(key);
    grouped.state.masks.push(0);
    Ok(RunPair { interval: Interval::new(position, 0)?, sorted: vec![position], groups: vec![GroupRef::Leaf(position)] })
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum IntervalStage {
    BeginRouting, Routing, FinishRouting,
    BeginGroups, Groups, FinishGroups,
    BeginValues, Values, FinishValues,
    BeginCatalog, Catalog, FinishCatalog,
    Chronicle, Return, Complete, Failed,
}

#[derive(Clone, Copy, Debug)]
enum Phase {
    Active(IntervalStage),
    Failed(ChronicleError),
}

pub(crate) struct IntervalJob {
    layout: ArchiveLayout,
    interval: Interval,
    left_sorted: Vec<usize>,
    right_sorted: Vec<usize>,
    left_groups: Vec<GroupRef>,
    right_groups: Vec<GroupRef>,
    sorted: Vec<usize>,
    groups: Vec<GroupRef>,
    entries: Vec<CatalogEntry>,
    routing: Option<RoutingBuilder>,
    grouping: Option<GroupBuilder>,
    values: Option<ValueBuilder>,
    catalog: Option<CatalogBuilder>,
    result: Option<RunPair>,
    phase: Phase,
    work: IntervalWork,
}

impl IntervalJob {
    fn empty(interval: Interval, stage: IntervalStage, layout: ArchiveLayout) -> Self {
        Self { layout, interval, left_sorted: Vec::new(), right_sorted: Vec::new(), left_groups: Vec::new(), right_groups: Vec::new(),
            sorted: Vec::new(), groups: Vec::new(), entries: Vec::new(), routing: None, grouping: None,
            values: None, catalog: None, result: None, phase: Phase::Active(stage), work: IntervalWork::default() }
    }

    pub(crate) fn leaf(run: RunPair, layout: ArchiveLayout) -> Result<Self, ChronicleError> {
        if run.interval.height() != 0 || run.sorted != [run.interval.start()]
            || run.groups != [GroupRef::Leaf(run.interval.start())] {
            return Err(GeometryError::InvalidInterval.into());
        }
        let mut job = Self::empty(run.interval, IntervalStage::BeginValues, layout);
        job.sorted = run.sorted;
        job.groups = run.groups;
        Ok(job)
    }

    pub(crate) fn parent(left: RunPair, right: RunPair, layout: ArchiveLayout) -> Result<Self, ChronicleError> {
        let parent = left.interval.parent().ok_or(GeometryError::InvalidInterval)?;
        if parent.children() != Some([left.interval, right.interval])
            || left.sorted.len() != left.interval.size() || right.sorted.len() != right.interval.size()
            || left.groups.is_empty() || right.groups.is_empty()
            || left.groups.len() > left.sorted.len() || right.groups.len() > right.sorted.len() {
            return Err(GeometryError::InvalidInterval.into());
        }
        let mut job = Self::empty(parent, IntervalStage::BeginRouting, layout);
        job.left_sorted = left.sorted;
        job.right_sorted = right.sorted;
        job.left_groups = left.groups;
        job.right_groups = right.groups;
        Ok(job)
    }

    pub(crate) fn interval(&self) -> Interval { self.interval }
    pub(crate) fn work(&self) -> IntervalWork { self.work }
    pub(crate) fn stage(&self) -> IntervalStage {
        match self.phase { Phase::Active(stage) => stage, Phase::Failed(_) => IntervalStage::Failed }
    }
    pub(crate) fn is_complete(&self) -> bool { self.stage() == IntervalStage::Complete }
    pub(crate) fn weight(&self) -> usize {
        self.layout.weight(self.interval.height())
    }

    pub(crate) fn heap_bytes(&self) -> usize {
        (self.left_sorted.capacity() + self.right_sorted.capacity() + self.sorted.capacity()) * std::mem::size_of::<usize>()
            + (self.left_groups.capacity() + self.right_groups.capacity() + self.groups.capacity()) * std::mem::size_of::<GroupRef>()
            + self.entries.capacity() * std::mem::size_of::<CatalogEntry>()
            + self.routing.as_ref().map_or(0, RoutingBuilder::allocated_heap_bytes)
            + self.grouping.as_ref().map_or(0, GroupBuilder::allocated_heap_bytes)
            + self.values.as_ref().map_or(0, ValueBuilder::allocated_heap_bytes)
            + self.catalog.as_ref().map_or(0, CatalogBuilder::reserved_heap_bytes)
            + self.result.as_ref().map_or(0, RunPair::heap_bytes)
    }

    fn step(&mut self, core: &mut ChronicleArchive) -> Result<(), ChronicleError> {
        let height = self.interval.height() as usize;
        let index = self.interval.index();
        let stage = self.stage();
        if !matches!(stage, IntervalStage::Routing | IntervalStage::Groups | IntervalStage::Values | IntervalStage::Catalog) {
            self.work.transitions += 1;
        }
        let next = match stage {
            IntervalStage::BeginRouting => {
                let [left, right] = self.interval.children().expect("nonleaf routing job");
                core.node(left)?;
                core.node(right)?;
                self.routing = Some(RoutingBuilder::new(height as u32, index,
                    std::mem::take(&mut self.left_sorted), std::mem::take(&mut self.right_sorted)).map_err(ArchiveError::from)?);
                IntervalStage::Routing
            }
            IntervalStage::Routing => {
                let routing = &mut core.catalogs.values.groups.routing;
                let builder = self.routing.as_mut().unwrap();
                assert_eq!(builder.advance(&routing.keys, &mut routing.planes[height], 1).map_err(ArchiveError::from)?, 1);
                self.work.routing_steps += 1;
                if builder.is_complete() { IntervalStage::FinishRouting } else { IntervalStage::Routing }
            }
            IntervalStage::FinishRouting => {
                let product = self.routing.take().unwrap().finish().map_err(ArchiveError::from)?;
                let routing = &mut core.catalogs.values.groups.routing;
                assert_eq!(routing.groups[height].len(), index);
                routing.groups[height].push(product.groups);
                routing.work.add_interval(product.work);
                self.sorted = product.sorted;
                self.work.header_publications += 1;
                IntervalStage::BeginGroups
            }
            IntervalStage::BeginGroups => {
                let state = &core.catalogs.values.groups.state;
                self.grouping = Some(GroupBuilder::new(height as u32, index, self.interval.size(), state.branches[height].len(),
                    std::mem::take(&mut self.left_groups), std::mem::take(&mut self.right_groups)).map_err(ArchiveError::from)?);
                IntervalStage::Groups
            }
            IntervalStage::Groups => {
                let grouped = &mut core.catalogs.values.groups;
                let builder = self.grouping.as_mut().unwrap();
                assert_eq!(builder.advance(&mut grouped.state, &self.sorted, &grouped.routing.keys, 1).map_err(ArchiveError::from)?, 1);
                self.work.group_steps += 1;
                if builder.is_complete() { IntervalStage::FinishGroups } else { IntervalStage::Groups }
            }
            IntervalStage::FinishGroups => {
                let product = self.grouping.take().unwrap().finish().map_err(ArchiveError::from)?;
                let state = &mut core.catalogs.values.groups.state;
                assert_eq!(state.directories[height].len(), index);
                state.directories[height].push(product.directory);
                state.work.add_interval(product.work);
                self.groups = product.groups;
                self.work.header_publications += 1;
                IntervalStage::BeginValues
            }
            IntervalStage::BeginValues => {
                self.values = Some(ValueBuilder::new(height as u32, self.interval.size(), self.groups.len(), true)
                    .map_err(ArchiveError::from)?);
                IntervalStage::Values
            }
            IntervalStage::Values => {
                let values = &mut core.catalogs.values;
                let inputs = ValueInputs { sorted: &self.sorted, groups: &self.groups, view: values.groups.view(),
                    records: &values.records, references: &values.references, leaves: &values.leaf_hashes };
                let builder = self.values.as_mut().unwrap();
                assert_eq!(builder.advance(&inputs, &mut values.branch_hashes, 1).map_err(ArchiveError::from)?, 1);
                self.work.value_steps += 1;
                if builder.is_complete() { IntervalStage::FinishValues } else { IntervalStage::Values }
            }
            IntervalStage::FinishValues => {
                let product = self.values.take().unwrap().finish().map_err(ArchiveError::from)?;
                core.catalogs.values.work.add_interval(product.work);
                self.entries = product.entries;
                IntervalStage::BeginCatalog
            }
            IntervalStage::BeginCatalog => {
                let cutoff = core.catalogs.cutoff_for(self.interval.end());
                core.catalogs.work.transferred_entries += self.entries.len();
                self.catalog = Some(CatalogBuilder::new(std::mem::take(&mut self.entries), cutoff).map_err(ArchiveError::from)?);
                IntervalStage::Catalog
            }
            IntervalStage::Catalog => {
                let builder = self.catalog.as_mut().unwrap();
                assert_eq!(builder.advance(1).map_err(ArchiveError::from)?, 1);
                self.work.catalog_steps += 1;
                if builder.is_complete() { IntervalStage::FinishCatalog } else { IntervalStage::Catalog }
            }
            IntervalStage::FinishCatalog => {
                let builder = self.catalog.take().unwrap();
                core.catalogs.work.build_body_steps += builder.steps();
                let catalog = builder.finish().map_err(ArchiveError::from)?;
                let counts = catalog.work();
                let work = &mut core.catalogs.work;
                work.build.planned_nodes += counts.planned_nodes;
                work.build.entries_checked += counts.entries_checked;
                work.build.leaf_hashes += counts.leaf_hashes;
                work.build.branch_hashes += counts.branch_hashes;
                work.build.empty_hashes += counts.empty_hashes;
                work.catalogs += 1;
                assert_eq!(core.catalogs.catalogs[height].len(), index);
                core.catalogs.catalogs[height].push(catalog);
                self.work.header_publications += 1;
                IntervalStage::Chronicle
            }
            IntervalStage::Chronicle => {
                let catalog = core.catalogs.catalog(height as u32, index).expect("completed catalog").root();
                let body = if height == 0 {
                    ChronicleBody::Leaf { source: core.catalogs.values.reference(self.interval.start()).expect("source digest") }
                } else {
                    let [left, right] = self.interval.children().unwrap();
                    ChronicleBody::Branch { left: core.node(left)?.digest, right: core.node(right)?.digest }
                };
                let opening = ChronicleOpening { catalog, body };
                let digest = chronicle_hash(self.interval, &opening).expect("matching interval kind");
                assert_eq!(core.nodes[height].len(), index);
                core.nodes[height].push(ChronicleNode { opening, digest });
                self.work.header_publications += 1;
                self.work.chronicle_hashes += 1;
                IntervalStage::Return
            }
            IntervalStage::Return => {
                self.result = Some(RunPair { interval: self.interval, sorted: std::mem::take(&mut self.sorted),
                    groups: std::mem::take(&mut self.groups) });
                self.work.intervals = 1;
                IntervalStage::Complete
            }
            IntervalStage::Complete | IntervalStage::Failed => unreachable!("terminal interval job"),
        };
        self.phase = Phase::Active(next);
        Ok(())
    }

    pub(crate) fn advance(&mut self, core: &mut ChronicleArchive, budget: usize) -> Result<usize, ChronicleError> {
        assert_eq!(self.layout, core.layout(), "immutable helper layout during interval construction");
        if let Phase::Failed(error) = self.phase { return Err(error); }
        let mut consumed = 0;
        while consumed < budget && !self.is_complete() {
            let Some(next) = self.work.steps.checked_add(1) else {
                let error = ChronicleError::Archive(ArchiveError::Routing(BuildError::SizeOverflow));
                self.phase = Phase::Failed(error);
                return Err(error);
            };
            self.work.steps = next;
            if let Err(error) = self.step(core) {
                self.phase = Phase::Failed(error);
                return Err(error);
            }
            self.work.peak_job_heap_bytes = self.work.peak_job_heap_bytes.max(self.heap_bytes());
            if self.is_complete() {
                assert!(self.work.steps as u128 <= INTERVAL_STEP_FACTOR as u128 * self.interval.size() as u128 * self.weight() as u128);
                core.interval_work.add(self.work);
            }
            consumed += 1;
        }
        Ok(consumed)
    }

    pub(crate) fn finish(self) -> Result<RunPair, ChronicleError> {
        match self.phase {
            Phase::Active(IntervalStage::Complete) => Ok(self.result.expect("completed run pair")),
            Phase::Failed(error) => Err(error),
            _ => Err(ArchiveError::Routing(BuildError::IncompleteBuild).into()),
        }
    }
}

pub(crate) fn append_eager(core: &mut ChronicleArchive, record: SourceRecord) -> Result<(), ChronicleError> {
    let layout = core.layout();
    let leaf = ingest(core, record)?;
    let mut job = IntervalJob::leaf(leaf, layout)?;
    loop {
        job.advance(core, usize::MAX)?;
        let run = job.finish()?;
        let height = run.interval.height() as usize;
        let grouped = &mut core.catalogs.values.groups;
        let Some(left_sorted) = grouped.routing.cover[height].take() else {
            assert!(grouped.state.cover[height].is_empty());
            grouped.routing.cover[height] = Some(run.sorted);
            grouped.state.cover[height] = run.groups;
            return Ok(());
        };
        let left = RunPair { interval: Interval::new(run.interval.start() - run.interval.size(), height as u32)?,
            sorted: left_sorted, groups: std::mem::take(&mut grouped.state.cover[height]) };
        job = IntervalJob::parent(left, run, layout)?;
    }
}

#[cfg(test)]
#[path = "pipeline_tests.rs"]
mod pipeline_tests;

#[path = "scheduled.rs"]
pub(crate) mod scheduled;
