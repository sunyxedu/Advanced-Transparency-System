use crate::{BuildError, RankAppendWork, RankPlane, RoutingWork, SelectBuilder, SelectIndex};
use crate::object_arena::ObjectArena;

#[cfg(test)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum RoutingBuildStage {
    ReserveMerged,
    ReserveStarts,
    Merge,
    ReserveLabels,
    Project,
    BeginRank,
    Rank,
    FinishRank,
    BeginSelect,
    Select,
    FinishSelect,
    Complete,
    Failed,
}

#[derive(Clone, Copy, Debug)]
enum Phase {
    ReserveMerged,
    ReserveStarts,
    Merge,
    ReserveLabels(u32),
    Project { level: u32, index: usize },
    BeginRank(u32),
    Rank(u32),
    FinishRank(u32),
    BeginSelect,
    Select,
    FinishSelect,
    Complete,
    Failed(BuildError),
}

impl Phase {
    #[cfg(test)]
    fn stage(self) -> RoutingBuildStage {
        match self {
            Self::ReserveMerged => RoutingBuildStage::ReserveMerged,
            Self::ReserveStarts => RoutingBuildStage::ReserveStarts,
            Self::Merge => RoutingBuildStage::Merge,
            Self::ReserveLabels(_) => RoutingBuildStage::ReserveLabels,
            Self::Project { .. } => RoutingBuildStage::Project,
            Self::BeginRank(_) => RoutingBuildStage::BeginRank,
            Self::Rank(_) => RoutingBuildStage::Rank,
            Self::FinishRank(_) => RoutingBuildStage::FinishRank,
            Self::BeginSelect => RoutingBuildStage::BeginSelect,
            Self::Select => RoutingBuildStage::Select,
            Self::FinishSelect => RoutingBuildStage::FinishSelect,
            Self::Complete => RoutingBuildStage::Complete,
            Self::Failed(_) => RoutingBuildStage::Failed,
        }
    }
}

pub(crate) struct RoutingProduct {
    pub(crate) sorted: Vec<usize>,
    pub(crate) groups: SelectIndex,
    pub(crate) work: RoutingWork,
}

/// The complete routing body for two already sorted, adjacent child runs.
/// Layout/arena setup and publishing the returned header belong to the caller.
/// Source keys and the selected rank planes must remain the same across advances.
#[derive(Debug)]
pub(crate) struct RoutingBuilder {
    height: u32,
    interval: usize,
    start: usize,
    length: usize,
    left: Vec<usize>,
    right: Vec<usize>,
    left_index: usize,
    right_index: usize,
    sorted: Vec<usize>,
    starts: Vec<usize>,
    labels: Vec<u64>,
    select: Option<SelectBuilder>,
    groups: Option<SelectIndex>,
    phase: Phase,
    work: RoutingWork,
}

impl RoutingBuilder {
    pub(crate) fn new(height: u32, interval: usize, left: Vec<usize>, right: Vec<usize>)
        -> Result<Self, BuildError> {
        if height == 0 { return Err(BuildError::InvalidLength); }
        let length = 1usize.checked_shl(height).ok_or(BuildError::SizeOverflow)?;
        if left.len() != length / 2 || right.len() != length / 2 {
            return Err(BuildError::InvalidLength);
        }
        let start = interval.checked_mul(length).ok_or(BuildError::SizeOverflow)?;
        start.checked_add(length).ok_or(BuildError::SizeOverflow)?;
        Ok(Self { height, interval, start, length, left, right, left_index: 0, right_index: 0,
            sorted: Vec::new(), starts: Vec::new(), labels: Vec::new(), select: None,
            groups: None, phase: Phase::ReserveMerged, work: RoutingWork::default() })
    }

    pub(crate) fn is_complete(&self) -> bool { matches!(self.phase, Phase::Complete) }

    #[cfg(test)]
    pub(crate) fn stage(&self) -> RoutingBuildStage { self.phase.stage() }

    #[cfg(test)]
    pub(crate) fn work(&self) -> RoutingWork { self.work }

    #[cfg(test)]
    pub(crate) fn allocated_heap_bytes(&self) -> usize {
        (self.left.capacity() + self.right.capacity() + self.sorted.capacity() + self.starts.capacity())
            * std::mem::size_of::<usize>() + self.labels.capacity() * 8
            + self.select.as_ref().map_or(0, SelectBuilder::allocated_heap_bytes)
            + self.groups.as_ref().map_or(0, SelectIndex::allocated_heap_bytes)
    }

    fn add_rank_delta(&mut self, before: RankAppendWork, after: RankAppendWork) {
        self.work.rank_body_steps += after.steps - before.steps;
        self.work.rank_zeroed_words += after.zeroed_words - before.zeroed_words;
        self.work.rank.symbol_visits += after.stats.symbol_visits - before.stats.symbol_visits;
        self.work.rank.histogram_cells_written += after.stats.histogram_cells_written - before.stats.histogram_cells_written;
        self.work.rank.counter_reset_cells += after.stats.counter_reset_cells - before.stats.counter_reset_cells;
        self.work.rank.packed_fields_written += after.stats.packed_fields_written - before.stats.packed_fields_written;
    }

    fn step<K: Ord>(&mut self, keys: &ObjectArena<K>, planes: &mut [RankPlane]) -> Result<(), BuildError> {
        match self.phase {
            Phase::ReserveMerged => {
                self.sorted = Vec::with_capacity(self.length);
                self.work.run_allocations += 1;
                self.phase = Phase::ReserveStarts;
            }
            Phase::ReserveStarts => {
                self.starts = Vec::with_capacity(self.length);
                self.work.run_allocations += 1;
                self.phase = Phase::Merge;
            }
            Phase::Merge => {
                let use_left = if self.left_index == self.left.len() { false }
                    else if self.right_index == self.right.len() { true }
                    else {
                        self.work.key_comparisons += 1;
                        keys[self.left[self.left_index]] <= keys[self.right[self.right_index]]
                    };
                let position = if use_left {
                    let position = self.left[self.left_index];
                    self.left_index += 1;
                    position
                } else {
                    let position = self.right[self.right_index];
                    self.right_index += 1;
                    position
                };
                let begins = if let Some(&previous) = self.sorted.last() {
                    self.work.group_key_comparisons += 1;
                    keys[previous] != keys[position]
                } else { true };
                if begins {
                    assert!(self.starts.len() < self.starts.capacity());
                    self.starts.push(self.sorted.len());
                    self.work.group_boundaries += 1;
                }
                assert!(self.sorted.len() < self.sorted.capacity());
                self.sorted.push(position);
                self.work.merged_records += 1;
                if self.sorted.len() == self.length {
                    // Two explicit frees of vectors with destructor-free elements.
                    self.left = Vec::new();
                    self.right = Vec::new();
                    self.phase = Phase::ReserveLabels(0);
                }
            }
            Phase::ReserveLabels(level) => {
                self.labels = Vec::with_capacity(self.length);
                self.work.label_allocations += 1;
                self.phase = Phase::Project { level, index: 0 };
            }
            Phase::Project { level, index } => {
                let target = self.height - (1u32 << level);
                let position = self.sorted[index];
                assert!((self.start..self.start + self.length).contains(&position));
                assert!(self.labels.len() < self.labels.capacity());
                self.labels.push(((position - self.start) >> target) as u64);
                self.work.projected_labels += 1;
                self.phase = if index + 1 == self.length { Phase::BeginRank(level) }
                    else { Phase::Project { level, index: index + 1 } };
            }
            Phase::BeginRank(level) => {
                let plane = &mut planes[level as usize];
                assert_eq!(plane.intervals(), self.interval);
                plane.begin_push(std::mem::take(&mut self.labels))?;
                self.work.rank.scratch_words = self.work.rank.scratch_words.max(plane.pending_work().unwrap().stats.scratch_words);
                self.phase = Phase::Rank(level);
            }
            Phase::Rank(level) => {
                let plane = &mut planes[level as usize];
                let before = plane.pending_work().expect("started rank slot");
                assert_eq!(plane.advance_push(1)?, 1);
                self.add_rank_delta(before, plane.pending_work().unwrap());
                if plane.pending_is_complete() { self.phase = Phase::FinishRank(level); }
            }
            Phase::FinishRank(level) => {
                planes[level as usize].finish_push()?;
                self.phase = if level == self.height.trailing_zeros() { Phase::BeginSelect }
                    else { Phase::ReserveLabels(level + 1) };
            }
            Phase::BeginSelect => {
                self.select = Some(SelectBuilder::new(self.length, std::mem::take(&mut self.starts))
                    .expect("internally generated increasing group starts"));
                self.phase = Phase::Select;
            }
            Phase::Select => {
                let select = self.select.as_mut().expect("started select builder");
                let before = select.work();
                assert_eq!(select.advance(1).expect("valid in-memory group starts"), 1);
                let after = select.work();
                self.work.select_body_steps += after.steps - before.steps;
                self.work.select_zeroed_words += after.zeroed_words - before.zeroed_words;
                if select.is_complete() { self.phase = Phase::FinishSelect; }
            }
            Phase::FinishSelect => {
                self.groups = Some(self.select.take().unwrap().finish().expect("completed group starts"));
                self.phase = Phase::Complete;
            }
            Phase::Complete | Phase::Failed(_) => unreachable!("terminal build state"),
        }
        Ok(())
    }

    pub(crate) fn advance<K: Ord>(&mut self, keys: &ObjectArena<K>, planes: &mut [RankPlane], budget: usize)
        -> Result<usize, BuildError> {
        if let Phase::Failed(error) = self.phase { return Err(error); }
        assert!(keys.len() >= self.start + self.length);
        assert_eq!(planes.len(), 1 + self.height.trailing_zeros() as usize);
        let mut consumed = 0;
        while consumed < budget && !self.is_complete() {
            let Some(next) = self.work.interval_body_steps.checked_add(1) else {
                self.phase = Phase::Failed(BuildError::SizeOverflow);
                return Err(BuildError::SizeOverflow);
            };
            self.work.interval_body_steps = next;
            if let Err(error) = self.step(keys, planes) {
                self.phase = Phase::Failed(error);
                return Err(error);
            }
            consumed += 1;
        }
        Ok(consumed)
    }

    pub(crate) fn finish(self) -> Result<RoutingProduct, BuildError> {
        match self.phase {
            Phase::Complete => Ok(RoutingProduct { sorted: self.sorted,
                groups: self.groups.expect("completed select index"), work: self.work }),
            Phase::Failed(error) => Err(error),
            _ => Err(BuildError::IncompleteBuild),
        }
    }
}
