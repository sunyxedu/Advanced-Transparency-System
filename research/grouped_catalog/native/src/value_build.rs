use super::{CatalogKey, DigestBytes, SourceRecord, ValueHashWork, cached_digest, committed_value};
use crate::{BuildError, CatalogEntry, GroupRef, GroupSummary};
use crate::groups::GroupView;
use crate::object_arena::ObjectArena;
use sha2::{Digest, Sha256};

pub(super) struct ValueInputs<'a> {
    pub(super) sorted: &'a [usize],
    pub(super) groups: &'a [GroupRef],
    pub(super) view: GroupView<'a>,
    pub(super) records: &'a ObjectArena<SourceRecord>,
    pub(super) references: &'a ObjectArena<DigestBytes>,
    pub(super) leaves: &'a ObjectArena<DigestBytes>,
}

#[cfg(test)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum ValueBuildStage { Reserve, Groups, Members, Finalize, Complete, Failed }

#[derive(Clone, Copy, Debug)]
enum Phase {
    Reserve,
    Group(usize),
    Members { group: usize, next: usize },
    Finalize(usize),
    Complete,
    Failed(BuildError),
}

pub(super) struct ValueProduct {
    pub(super) entries: Vec<CatalogEntry>,
    pub(super) work: ValueHashWork,
}

/// Each list-member step feeds one already computed source digest. The sorted
/// run and ordered group summaries are trusted internal construction inputs.
pub(super) struct ValueBuilder {
    height: u32,
    length: usize,
    distinct: usize,
    collect_entries: bool,
    entries: Vec<CatalogEntry>,
    cursor: usize,
    summary: Option<GroupSummary>,
    hash: Option<Sha256>,
    phase: Phase,
    work: ValueHashWork,
}

impl ValueBuilder {
    pub(super) fn new(height: u32, length: usize, distinct: usize, collect_entries: bool)
        -> Result<Self, BuildError> {
        if length != 1usize.checked_shl(height).ok_or(BuildError::SizeOverflow)?
            || distinct == 0 || distinct > length { return Err(BuildError::InvalidLength); }
        Ok(Self { height, length, distinct, collect_entries, entries: Vec::new(), cursor: 0,
            summary: None, hash: None, phase: Phase::Reserve, work: ValueHashWork::default() })
    }

    pub(super) fn is_complete(&self) -> bool { matches!(self.phase, Phase::Complete) }

    #[cfg(test)]
    pub(super) fn work(&self) -> ValueHashWork { self.work }

    #[cfg(test)]
    pub(super) fn allocated_heap_bytes(&self) -> usize { self.entries.capacity() * std::mem::size_of::<CatalogEntry>() }

    #[cfg(test)]
    pub(super) fn stage(&self) -> ValueBuildStage {
        match self.phase {
            Phase::Reserve => ValueBuildStage::Reserve,
            Phase::Group(_) => ValueBuildStage::Groups,
            Phase::Members { .. } => ValueBuildStage::Members,
            Phase::Finalize(_) => ValueBuildStage::Finalize,
            Phase::Complete => ValueBuildStage::Complete,
            Phase::Failed(_) => ValueBuildStage::Failed,
        }
    }

    fn emit(&mut self, summary: GroupSummary, digest: DigestBytes, inputs: &ValueInputs<'_>) {
        if self.collect_entries {
            let key: CatalogKey = inputs.records[summary.first].key;
            let value = committed_value(summary, digest, inputs.references).expect("existing source endpoints");
            assert!(self.entries.len() < self.entries.capacity());
            self.entries.push(CatalogEntry { key, value });
            self.work.entry_writes += 1;
        }
    }

    fn next_group(&mut self, next: usize) {
        if next == self.distinct {
            assert_eq!(self.cursor, self.length);
            self.phase = Phase::Complete;
        } else { self.phase = Phase::Group(next); }
    }

    fn step(&mut self, inputs: &ValueInputs<'_>, branches: &mut [ObjectArena<DigestBytes>]) {
        match self.phase {
            Phase::Reserve => {
                if self.collect_entries {
                    self.entries = Vec::with_capacity(self.distinct);
                    self.work.entry_allocations += 1;
                }
                self.phase = Phase::Group(0);
            }
            Phase::Group(group) => {
                let reference = inputs.groups[group];
                let summary = inputs.view.summary(reference).expect("completed structural group");
                self.work.groups_visited += 1;
                let start = self.cursor;
                self.cursor = self.cursor.checked_add(summary.count).expect("representable sorted group range");
                assert!(self.cursor <= self.length);
                if matches!(reference, GroupRef::Branch { height, .. } if height == self.height) {
                    let mut hash = Sha256::new();
                    hash.update(b"values\0");
                    hash.update((summary.count as u64).to_be_bytes());
                    self.hash = Some(hash);
                    self.summary = Some(summary);
                    self.work.list_bytes += 15;
                    self.work.joined_groups += 1;
                    self.phase = Phase::Members { group, next: start };
                } else {
                    let digest = cached_digest(reference, inputs.leaves, branches).expect("completed alias value");
                    self.emit(summary, digest, inputs);
                    self.next_group(group + 1);
                }
            }
            Phase::Members { group, next } => {
                let position = inputs.sorted[next];
                self.hash.as_mut().expect("started group hash").update(inputs.references[position]);
                self.work.list_references += 1;
                self.work.list_bytes += 32;
                self.phase = if next + 1 == self.cursor { Phase::Finalize(group) }
                    else { Phase::Members { group, next: next + 1 } };
            }
            Phase::Finalize(group) => {
                let digest: DigestBytes = self.hash.take().unwrap().finalize().into();
                let GroupRef::Branch { height, index } = inputs.groups[group] else { unreachable!("joined branch") };
                assert_eq!(height, self.height);
                let row = &mut branches[height as usize];
                assert_eq!(row.len(), index);
                let before = row.work();
                row.push(digest);
                let after = row.work();
                self.work.cache_allocations += after.block_allocations - before.block_allocations
                    + after.directory_allocations - before.directory_allocations;
                self.work.list_hashes += 1;
                let summary = self.summary.take().unwrap();
                self.emit(summary, digest, inputs);
                self.next_group(group + 1);
            }
            Phase::Complete | Phase::Failed(_) => unreachable!("terminal value build"),
        }
    }

    pub(super) fn advance(&mut self, inputs: &ValueInputs<'_>, branches: &mut [ObjectArena<DigestBytes>], budget: usize)
        -> Result<usize, BuildError> {
        if let Phase::Failed(error) = self.phase { return Err(error); }
        assert_eq!(inputs.sorted.len(), self.length);
        assert_eq!(inputs.groups.len(), self.distinct);
        assert!(branches.len() > self.height as usize);
        let mut consumed = 0;
        while consumed < budget && !self.is_complete() {
            let Some(next) = self.work.interval_body_steps.checked_add(1) else {
                self.phase = Phase::Failed(BuildError::SizeOverflow);
                return Err(BuildError::SizeOverflow);
            };
            self.work.interval_body_steps = next;
            self.step(inputs, branches);
            consumed += 1;
        }
        Ok(consumed)
    }

    pub(super) fn finish(self) -> Result<ValueProduct, BuildError> {
        match self.phase {
            Phase::Complete => Ok(ValueProduct { entries: self.entries, work: self.work }),
            Phase::Failed(error) => Err(error),
            _ => Err(BuildError::IncompleteBuild),
        }
    }
}
