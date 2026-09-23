use crate::bits::mask;
use crate::object_arena::ObjectArena;
use crate::{BuildError, RoutingArchive, SelectIndex};

#[path = "group_build.rs"]
pub(crate) mod group_build;
use group_build::GroupBuilder;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum GroupRef {
    Leaf(usize),
    Branch { height: u32, index: usize },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct GroupSummary {
    pub count: usize,
    pub first: usize,
    pub last: usize,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct GroupLocation {
    pub reference: GroupRef,
    pub summary: GroupSummary,
    pub jumps: u32,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct GroupWork {
    pub interval_body_steps: usize,
    pub temporary_allocations: usize,
    pub groups_emitted: usize,
    pub key_comparisons: usize,
    pub record_key_comparisons: usize,
    pub record_scans: usize,
    pub mask_updates: usize,
    pub branch_nodes: usize,
    pub branch_allocations: usize,
    pub marker_writes: usize,
    pub marker_body_steps: usize,
    pub marker_zeroed_words: usize,
    pub marker_allocations: usize,
}

impl GroupWork {
    pub(crate) fn add_interval(&mut self, work: Self) {
        self.interval_body_steps += work.interval_body_steps;
        self.temporary_allocations += work.temporary_allocations;
        self.groups_emitted += work.groups_emitted;
        self.key_comparisons += work.key_comparisons;
        self.record_key_comparisons += work.record_key_comparisons;
        self.record_scans += work.record_scans;
        self.mask_updates += work.mask_updates;
        self.branch_nodes += work.branch_nodes;
        self.branch_allocations += work.branch_allocations;
        self.marker_writes += work.marker_writes;
        self.marker_body_steps += work.marker_body_steps;
        self.marker_zeroed_words += work.marker_zeroed_words;
        self.marker_allocations += work.marker_allocations;
    }
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct Branch {
    left: GroupRef,
    right: GroupRef,
    summary: GroupSummary,
}

#[derive(Clone, Debug)]
pub(crate) struct BranchDirectory {
    base: usize,
    marks: SelectIndex,
}

#[derive(Clone, Debug, Default)]
pub(crate) struct GroupState {
    pub(crate) masks: ObjectArena<u64>,
    pub(crate) cover: Vec<Vec<GroupRef>>,
    pub(crate) branches: Vec<ObjectArena<Branch>>,
    pub(crate) directories: Vec<ObjectArena<BranchDirectory>>,
    pub(crate) work: GroupWork,
}

#[derive(Clone, Copy)]
pub(crate) struct GroupView<'a> {
    state: &'a GroupState,
}

impl GroupView<'_> {
    pub(crate) fn summary(&self, reference: GroupRef) -> Option<GroupSummary> { self.state.summary(reference) }
}

impl GroupState {
    pub(crate) fn ensure_height(&mut self, height: usize) {
        self.cover.resize_with(self.cover.len().max(height + 1), Vec::new);
        self.branches.resize_with(self.branches.len().max(height + 1), ObjectArena::default);
        self.directories.resize_with(self.directories.len().max(height + 1), ObjectArena::default);
    }

    fn summary(&self, reference: GroupRef) -> Option<GroupSummary> {
        match reference {
            GroupRef::Leaf(position) => (position < self.masks.len())
                .then_some(GroupSummary { count: 1, first: position, last: position }),
            GroupRef::Branch { height, index } => Some(self.branches.get(height as usize)?.get(index)?.summary),
        }
    }

    fn closed<K: Ord>(&mut self, height: u32, interval: usize, sorted: &[usize],
                      keys: &ObjectArena<K>, pending: &mut Vec<GroupRef>) {
        if height == 0 {
            assert_eq!(interval, self.masks.len());
            assert_eq!(sorted, &[interval]);
            self.masks.push(0);
            *pending = vec![GroupRef::Leaf(interval)];
            return;
        }
        self.ensure_height(height as usize);
        let left = std::mem::take(&mut self.cover[height as usize - 1]);
        let right = std::mem::take(pending);
        let base = self.branches[height as usize].len();
        let mut build = GroupBuilder::new(height, interval, sorted.len(), base, left, right)
            .expect("valid adjacent child groups");
        build.advance(self, sorted, keys, usize::MAX).expect("representable group work");
        let product = build.finish().expect("completed group interval");
        self.work.add_interval(product.work);
        self.directories[height as usize].push(product.directory);
        *pending = product.groups;
    }

    #[cfg(test)]
    fn closed_reference<K: Ord>(&mut self, height: u32, interval: usize, sorted: &[usize],
                      keys: &ObjectArena<K>, pending: &mut Vec<GroupRef>) {
        if height == 0 {
            assert_eq!(interval, self.masks.len());
            assert_eq!(sorted, &[interval]);
            self.masks.push(0);
            *pending = vec![GroupRef::Leaf(interval)];
            return;
        }
        self.ensure_height(height as usize);
        let left = std::mem::take(&mut self.cover[height as usize - 1]);
        let right = std::mem::take(pending);
        assert!(!left.is_empty() && !right.is_empty());
        let mut groups = Vec::with_capacity(left.len() + right.len());
        let mut joins = Vec::with_capacity(left.len() + right.len());
        let base = self.branches[height as usize].len();
        let (mut i, mut j) = (0, 0);
        while i < left.len() && j < right.len() {
            let a = self.summary(left[i]).unwrap();
            let b = self.summary(right[j]).unwrap();
            self.work.key_comparisons += 1;
            match keys[a.first].cmp(&keys[b.first]) {
                std::cmp::Ordering::Less => {
                    groups.push(left[i]);
                    joins.push(false);
                    i += 1;
                }
                std::cmp::Ordering::Greater => {
                    groups.push(right[j]);
                    joins.push(false);
                    j += 1;
                }
                std::cmp::Ordering::Equal => {
                    assert!(a.last < b.first);
                    let index = self.branches[height as usize].len();
                    self.branches[height as usize].push(Branch {
                        left: left[i], right: right[j],
                        summary: GroupSummary { count: a.count + b.count, first: a.first, last: b.last },
                    });
                    self.work.branch_nodes += 1;
                    groups.push(GroupRef::Branch { height, index });
                    joins.push(true);
                    i += 1;
                    j += 1;
                }
            }
        }
        for &reference in &left[i..] { groups.push(reference); joins.push(false); }
        for &reference in &right[j..] { groups.push(reference); joins.push(false); }
        let mut marked = Vec::new();
        let mut group = 0;
        for (rank, &position) in sorted.iter().enumerate() {
            self.work.record_scans += 1;
            let starts = rank == 0 || keys[sorted[rank - 1]] != keys[position];
            if starts {
                if rank != 0 { group += 1; }
                assert!(keys[self.summary(groups[group]).unwrap().first] == keys[position]);
                if joins[group] { marked.push(rank); }
            }
            if joins[group] {
                self.masks[position] |= 1u64 << height;
                self.work.mask_updates += 1;
            }
        }
        assert_eq!(group + 1, groups.len());
        assert_eq!(marked.len(), self.branches[height as usize].len() - base);
        assert_eq!(self.directories[height as usize].len(), interval);
        let (marks, select_work) = SelectIndex::new_owned(sorted.len(), marked).expect("valid in-memory branch marks");
        self.work.marker_body_steps += select_work.steps;
        self.work.marker_zeroed_words += select_work.zeroed_words;
        self.directories[height as usize].push(BranchDirectory {
            base, marks,
        });
        *pending = groups;
    }

    fn heap_bytes(&self) -> usize {
        self.masks.allocated_heap_bytes()
            + self.cover.capacity() * std::mem::size_of::<Vec<GroupRef>>()
            + self.cover.iter().map(|row| row.capacity() * std::mem::size_of::<GroupRef>()).sum::<usize>()
            + self.branches.capacity() * std::mem::size_of::<ObjectArena<Branch>>()
            + self.branches.iter().map(ObjectArena::allocated_heap_bytes).sum::<usize>()
            + self.directories.capacity() * std::mem::size_of::<ObjectArena<BranchDirectory>>()
            + self.directories.iter().map(|row| row.allocated_heap_bytes()
                + row.iter().map(|entry| entry.marks.allocated_heap_bytes()).sum::<usize>()).sum::<usize>()
    }
}

/// Structural occurrence groups and packed historical lookup, without value hashes.
/// Appends and allocation are synchronous; no publication scheduler is included.
#[derive(Clone, Debug)]
pub struct GroupedRoutingArchive<K> {
    pub(crate) routing: RoutingArchive<K>,
    pub(crate) state: GroupState,
}

impl<K: Ord> Default for GroupedRoutingArchive<K> {
    fn default() -> Self { Self::new() }
}

impl<K: Ord> GroupedRoutingArchive<K> {
    pub fn new() -> Self { Self { routing: RoutingArchive::new(), state: GroupState::default() } }
    pub fn routing(&self) -> &RoutingArchive<K> { &self.routing }
    pub fn work(&self) -> GroupWork { self.state.work }
    pub fn helper_heap_bytes(&self) -> usize { self.state.heap_bytes() }
    pub fn cover_groups(&self) -> usize { self.state.cover.iter().map(Vec::len).sum() }
    pub fn retained_groups(&self) -> usize {
        self.state.masks.len() + self.state.branches.iter().map(ObjectArena::len).sum::<usize>()
    }

    pub fn marker_payload_bits(&self) -> usize {
        self.state.directories.iter().flat_map(ObjectArena::iter).map(|entry| entry.marks.payload_bits()).sum()
    }

    pub fn summary(&self, reference: GroupRef) -> Option<GroupSummary> { self.state.summary(reference) }
    pub(crate) fn view(&self) -> GroupView<'_> { GroupView { state: &self.state } }

    pub fn branch_range(&self, height: u32, interval: usize) -> Option<std::ops::Range<usize>> {
        let directory = self.state.directories.get(height as usize)?.get(interval)?;
        Some(directory.base..directory.base.checked_add(directory.marks.ones())?)
    }

    pub fn append(&mut self, key: K) -> Result<(), BuildError> {
        self.append_observed(key, |_, _, _| {})
    }

    pub(crate) fn append_observed<F>(&mut self, key: K, mut observe: F) -> Result<(), BuildError>
    where F: FnMut(u32, usize, &[GroupRef]) {
        self.append_detailed(key, |height, interval, _, groups, _| observe(height, interval, groups))
    }

    pub(crate) fn append_detailed<F>(&mut self, key: K, mut observe: F) -> Result<(), BuildError>
    where F: FnMut(u32, usize, &[usize], &[GroupRef], GroupView<'_>) {
        let Self { routing, state } = self;
        let mut pending = Vec::new();
        routing.append_observed(key, |height, interval, sorted, keys| {
            state.closed(height, interval, sorted, keys, &mut pending);
            observe(height, interval, sorted, &pending, GroupView { state });
        })?;
        let height = routing.len().trailing_zeros() as usize;
        state.ensure_height(height);
        assert!(state.cover[height].is_empty());
        state.cover[height] = pending;
        Ok(())
    }

    pub fn locate_group(&self, height: u32, interval: usize, group_rank: usize) -> Option<GroupLocation> {
        if height != 0 { self.state.directories.get(height as usize)?.get(interval)?; }
        let rank = self.routing.group_start(height, interval, group_rank)?;
        let source = self.routing.decode(height, interval, rank)?;
        let below = self.state.masks[source.position] & mask(height + 1);
        let (reference, extra_jumps) = if below == 0 {
            (GroupRef::Leaf(source.position), 0)
        } else {
            let target = 63 - below.leading_zeros();
            let at = self.routing.route_to_height(height, interval, rank, target)?;
            let directory = self.state.directories.get(target as usize)?.get(at.interval)?;
            if directory.marks.bit(at.rank)? != true { return None; }
            let index = directory.base.checked_add(directory.marks.rank_before(at.rank)?)?;
            (GroupRef::Branch { height: target, index }, at.jumps)
        };
        Some(GroupLocation { reference, summary: self.state.summary(reference)?, jumps: source.jumps + extra_jumps })
    }

    pub fn members(&self, reference: GroupRef) -> Option<GroupMembers<'_>> {
        self.state.summary(reference)?;
        Some(GroupMembers { state: &self.state, stack: vec![reference], visits: 0 })
    }
}

#[cfg(test)]
#[path = "group_build_tests.rs"]
mod group_build_tests;

pub struct GroupMembers<'a> {
    state: &'a GroupState,
    stack: Vec<GroupRef>,
    visits: usize,
}

impl GroupMembers<'_> {
    pub fn visits(&self) -> usize { self.visits }
}

impl Iterator for GroupMembers<'_> {
    type Item = usize;

    fn next(&mut self) -> Option<usize> {
        while let Some(reference) = self.stack.pop() {
            self.visits += 1;
            match reference {
                GroupRef::Leaf(position) => return Some(position),
                GroupRef::Branch { height, index } => {
                    let branch = &self.state.branches[height as usize][index];
                    self.stack.push(branch.right);
                    self.stack.push(branch.left);
                }
            }
        }
        None
    }
}
