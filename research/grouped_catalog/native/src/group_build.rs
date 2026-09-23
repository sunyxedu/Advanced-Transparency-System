use super::{Branch, BranchDirectory, GroupRef, GroupState, GroupSummary, GroupWork};
use crate::{BuildError, SelectBuilder};
use crate::object_arena::ObjectArena;

#[cfg(test)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum GroupBuildStage {
    ReserveGroups,
    ReserveJoins,
    ReserveMarks,
    Merge,
    Scan,
    BeginSelect,
    Select,
    FinishSelect,
    Complete,
    Failed,
}

#[derive(Clone, Copy, Debug)]
enum Phase {
    ReserveGroups,
    ReserveJoins,
    ReserveMarks,
    Merge,
    Scan(usize),
    BeginSelect,
    Select,
    FinishSelect,
    Complete,
    Failed(BuildError),
}

impl Phase {
    #[cfg(test)]
    fn stage(self) -> GroupBuildStage {
        match self {
            Self::ReserveGroups => GroupBuildStage::ReserveGroups,
            Self::ReserveJoins => GroupBuildStage::ReserveJoins,
            Self::ReserveMarks => GroupBuildStage::ReserveMarks,
            Self::Merge => GroupBuildStage::Merge,
            Self::Scan(_) => GroupBuildStage::Scan,
            Self::BeginSelect => GroupBuildStage::BeginSelect,
            Self::Select => GroupBuildStage::Select,
            Self::FinishSelect => GroupBuildStage::FinishSelect,
            Self::Complete => GroupBuildStage::Complete,
            Self::Failed(_) => GroupBuildStage::Failed,
        }
    }
}

pub(super) struct GroupProduct {
    pub(super) groups: Vec<GroupRef>,
    pub(super) directory: BranchDirectory,
    pub(super) work: GroupWork,
}

/// Internal bounded body over valid child references and an immutable sorted run.
/// The caller supplies the same source/state on every advance and publishes only
/// the completed directory. Cancellation/rollback is not part of this interface.
#[derive(Debug)]
pub(super) struct GroupBuilder {
    height: u32,
    interval: usize,
    length: usize,
    base: usize,
    capacity: usize,
    mark_capacity: usize,
    left: Vec<GroupRef>,
    right: Vec<GroupRef>,
    left_index: usize,
    right_index: usize,
    groups: Vec<GroupRef>,
    joins: Vec<bool>,
    marked: Vec<usize>,
    group: usize,
    select: Option<SelectBuilder>,
    directory: Option<BranchDirectory>,
    phase: Phase,
    work: GroupWork,
}

impl GroupBuilder {
    pub(super) fn new(height: u32, interval: usize, length: usize, base: usize,
        left: Vec<GroupRef>, right: Vec<GroupRef>) -> Result<Self, BuildError> {
        if height == 0 || length != 1usize.checked_shl(height).ok_or(BuildError::SizeOverflow)?
            || left.is_empty() || right.is_empty() { return Err(BuildError::InvalidLength); }
        let capacity = left.len().checked_add(right.len()).ok_or(BuildError::SizeOverflow)?;
        if capacity > length { return Err(BuildError::InvalidLength); }
        interval.checked_add(1).and_then(|end| end.checked_mul(length)).ok_or(BuildError::SizeOverflow)?;
        let mark_capacity = left.len().min(right.len());
        Ok(Self { height, interval, length, base, capacity, mark_capacity, left, right,
            left_index: 0, right_index: 0, groups: Vec::new(), joins: Vec::new(), marked: Vec::new(),
            group: 0, select: None, directory: None, phase: Phase::ReserveGroups, work: GroupWork::default() })
    }

    pub(super) fn is_complete(&self) -> bool { matches!(self.phase, Phase::Complete) }

    #[cfg(test)]
    pub(super) fn stage(&self) -> GroupBuildStage { self.phase.stage() }

    #[cfg(test)]
    pub(super) fn work(&self) -> GroupWork { self.work }

    #[cfg(test)]
    pub(super) fn allocated_heap_bytes(&self) -> usize {
        (self.left.capacity() + self.right.capacity() + self.groups.capacity()) * std::mem::size_of::<GroupRef>()
            + self.joins.capacity() + self.marked.capacity() * std::mem::size_of::<usize>()
            + self.select.as_ref().map_or(0, SelectBuilder::allocated_heap_bytes)
            + self.directory.as_ref().map_or(0, |directory| directory.marks.allocated_heap_bytes())
    }

    fn step<K: Ord>(&mut self, state: &mut GroupState, sorted: &[usize], keys: &ObjectArena<K>) {
        match self.phase {
            Phase::ReserveGroups => {
                self.groups = Vec::with_capacity(self.capacity);
                self.work.temporary_allocations += 1;
                self.phase = Phase::ReserveJoins;
            }
            Phase::ReserveJoins => {
                self.joins = Vec::with_capacity(self.capacity);
                self.work.temporary_allocations += 1;
                self.phase = Phase::ReserveMarks;
            }
            Phase::ReserveMarks => {
                self.marked = Vec::with_capacity(self.mark_capacity);
                self.work.temporary_allocations += 1;
                self.phase = Phase::Merge;
            }
            Phase::Merge => {
                let (reference, joined) = if self.left_index == self.left.len() {
                    let reference = self.right[self.right_index];
                    self.right_index += 1;
                    (reference, false)
                } else if self.right_index == self.right.len() {
                    let reference = self.left[self.left_index];
                    self.left_index += 1;
                    (reference, false)
                } else {
                    let left = self.left[self.left_index];
                    let right = self.right[self.right_index];
                    let a = state.summary(left).expect("completed left group");
                    let b = state.summary(right).expect("completed right group");
                    self.work.key_comparisons += 1;
                    match keys[a.first].cmp(&keys[b.first]) {
                        std::cmp::Ordering::Less => { self.left_index += 1; (left, false) },
                        std::cmp::Ordering::Greater => { self.right_index += 1; (right, false) },
                        std::cmp::Ordering::Equal => {
                            assert!(a.last < b.first);
                            let row = &mut state.branches[self.height as usize];
                            let index = row.len();
                            let before = row.work();
                            row.push(Branch { left, right,
                                summary: GroupSummary { count: a.count + b.count, first: a.first, last: b.last } });
                            let after = row.work();
                            self.work.branch_allocations += after.block_allocations - before.block_allocations
                                + after.directory_allocations - before.directory_allocations;
                            self.work.branch_nodes += 1;
                            self.left_index += 1;
                            self.right_index += 1;
                            (GroupRef::Branch { height: self.height, index }, true)
                        }
                    }
                };
                assert!(self.groups.len() < self.groups.capacity() && self.joins.len() < self.joins.capacity());
                self.groups.push(reference);
                self.joins.push(joined);
                self.work.groups_emitted += 1;
                if self.left_index == self.left.len() && self.right_index == self.right.len() {
                    self.left = Vec::new();
                    self.right = Vec::new();
                    self.phase = Phase::Scan(0);
                }
            }
            Phase::Scan(rank) => {
                let position = sorted[rank];
                self.work.record_scans += 1;
                let starts = if rank == 0 { true } else {
                    self.work.record_key_comparisons += 1;
                    keys[sorted[rank - 1]] != keys[position]
                };
                if starts {
                    if rank != 0 { self.group += 1; }
                    self.work.record_key_comparisons += 1;
                    assert!(keys[state.summary(self.groups[self.group]).unwrap().first] == keys[position]);
                    if self.joins[self.group] {
                        assert!(self.marked.len() < self.marked.capacity());
                        self.marked.push(rank);
                        self.work.marker_writes += 1;
                    }
                }
                if self.joins[self.group] {
                    state.masks[position] |= 1u64 << self.height;
                    self.work.mask_updates += 1;
                }
                if rank + 1 == self.length {
                    assert_eq!(self.group + 1, self.groups.len());
                    assert_eq!(self.marked.len(), state.branches[self.height as usize].len() - self.base);
                    self.phase = Phase::BeginSelect;
                } else { self.phase = Phase::Scan(rank + 1); }
            }
            Phase::BeginSelect => {
                self.select = Some(SelectBuilder::new(self.length, std::mem::take(&mut self.marked))
                    .expect("increasing internal branch marks"));
                self.phase = Phase::Select;
            }
            Phase::Select => {
                let select = self.select.as_mut().expect("started marker builder");
                let before = select.work();
                assert_eq!(select.advance(1).expect("valid in-memory branch marks"), 1);
                let after = select.work();
                self.work.marker_body_steps += after.steps - before.steps;
                self.work.marker_zeroed_words += after.zeroed_words - before.zeroed_words;
                self.work.marker_allocations += after.allocations - before.allocations;
                if select.is_complete() { self.phase = Phase::FinishSelect; }
            }
            Phase::FinishSelect => {
                self.directory = Some(BranchDirectory { base: self.base,
                    marks: self.select.take().unwrap().finish().expect("completed branch markers") });
                self.phase = Phase::Complete;
            }
            Phase::Complete | Phase::Failed(_) => unreachable!("terminal group build"),
        }
    }

    pub(super) fn advance<K: Ord>(&mut self, state: &mut GroupState, sorted: &[usize],
        keys: &ObjectArena<K>, budget: usize) -> Result<usize, BuildError> {
        if let Phase::Failed(error) = self.phase { return Err(error); }
        assert_eq!(sorted.len(), self.length);
        assert_eq!(state.directories[self.height as usize].len(), self.interval);
        let mut consumed = 0;
        while consumed < budget && !self.is_complete() {
            let Some(next) = self.work.interval_body_steps.checked_add(1) else {
                self.phase = Phase::Failed(BuildError::SizeOverflow);
                return Err(BuildError::SizeOverflow);
            };
            self.work.interval_body_steps = next;
            self.step(state, sorted, keys);
            consumed += 1;
        }
        Ok(consumed)
    }

    pub(super) fn finish(self) -> Result<GroupProduct, BuildError> {
        match self.phase {
            Phase::Complete => Ok(GroupProduct { groups: self.groups,
                directory: self.directory.expect("completed branch directory"), work: self.work }),
            Phase::Failed(error) => Err(error),
            _ => Err(BuildError::IncompleteBuild),
        }
    }
}
