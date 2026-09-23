use crate::{BuildError, CatalogEntry, GroupRef, GroupSummary, GroupedRoutingArchive};
use crate::object_arena::ObjectArena;
use sha2::{Digest, Sha256};

#[path = "value_build.rs"]
pub(crate) mod value_build;
use value_build::{ValueBuilder, ValueInputs};

pub type CatalogKey = [u8; 32];
pub type DigestBytes = [u8; 32];

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SourceRecord {
    pub key: CatalogKey,
    pub payload: Vec<u8>,
}

pub fn record_digest(position: usize, record: &SourceRecord) -> DigestBytes {
    let mut hash = Sha256::new();
    hash.update(b"record\0");
    hash.update(record.key);
    hash.update((position as u64).to_be_bytes());
    hash.update((record.payload.len() as u64).to_be_bytes());
    hash.update(&record.payload);
    hash.finalize().into()
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CommittedValue {
    pub count: usize,
    pub digest: DigestBytes,
    pub first: usize,
    pub first_digest: DigestBytes,
    pub last: usize,
    pub last_digest: DigestBytes,
}

impl CommittedValue {
    pub fn encode(&self) -> [u8; 120] {
        let mut bytes = [0; 120];
        bytes[0..8].copy_from_slice(&(self.count as u64).to_be_bytes());
        bytes[8..40].copy_from_slice(&self.digest);
        bytes[40..48].copy_from_slice(&(self.first as u64).to_be_bytes());
        bytes[48..80].copy_from_slice(&self.first_digest);
        bytes[80..88].copy_from_slice(&(self.last as u64).to_be_bytes());
        bytes[88..120].copy_from_slice(&self.last_digest);
        bytes
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ValueHashWork {
    pub interval_body_steps: usize,
    pub groups_visited: usize,
    pub joined_groups: usize,
    pub entry_writes: usize,
    pub entry_allocations: usize,
    pub cache_allocations: usize,
    pub record_bytes: usize,
    pub list_references: usize,
    pub list_bytes: usize,
    pub group_node_visits: usize,
    pub list_hashes: usize,
}

impl ValueHashWork {
    pub(crate) fn add_interval(&mut self, work: Self) {
        self.interval_body_steps += work.interval_body_steps;
        self.groups_visited += work.groups_visited;
        self.joined_groups += work.joined_groups;
        self.entry_writes += work.entry_writes;
        self.entry_allocations += work.entry_allocations;
        self.cache_allocations += work.cache_allocations;
        self.record_bytes += work.record_bytes;
        self.list_references += work.list_references;
        self.list_bytes += work.list_bytes;
        self.group_node_visits += work.group_node_visits;
        self.list_hashes += work.list_hashes;
    }
}

pub(crate) struct ClosedEntries {
    pub(crate) height: u32,
    pub(crate) interval: usize,
    pub(crate) entries: Vec<CatalogEntry>,
}

fn cached_digest(reference: GroupRef, leaves: &ObjectArena<DigestBytes>,
    branches: &[ObjectArena<DigestBytes>]) -> Option<DigestBytes> {
    match reference {
        GroupRef::Leaf(position) => leaves.get(position).copied(),
        GroupRef::Branch { height, index } => branches.get(height as usize)?.get(index).copied(),
    }
}

fn committed_value(summary: GroupSummary, digest: DigestBytes, references: &ObjectArena<DigestBytes>)
    -> Option<CommittedValue> {
    Some(CommittedValue { count: summary.count, digest, first: summary.first, last: summary.last,
        first_digest: *references.get(summary.first)?, last_digest: *references.get(summary.last)? })
}

/// Cached flat group commitments. No catalog tree, signed checkpoint or scheduler.
/// SHA-256 here is a research codec, not a concrete post-quantum security claim.
#[derive(Clone, Debug, Default)]
pub struct HashedGroupArchive {
    pub(crate) groups: GroupedRoutingArchive<CatalogKey>,
    pub(crate) records: ObjectArena<SourceRecord>,
    pub(crate) references: ObjectArena<DigestBytes>,
    pub(crate) leaf_hashes: ObjectArena<DigestBytes>,
    pub(crate) branch_hashes: Vec<ObjectArena<DigestBytes>>,
    pub(crate) work: ValueHashWork,
}

impl HashedGroupArchive {
    pub fn new() -> Self { Self::default() }
    pub fn len(&self) -> usize { self.records.len() }
    pub fn is_empty(&self) -> bool { self.records.len() == 0 }
    pub fn groups(&self) -> &GroupedRoutingArchive<CatalogKey> { &self.groups }
    pub fn work(&self) -> ValueHashWork { self.work }
    pub fn record(&self, position: usize) -> Option<&SourceRecord> { self.records.get(position) }
    pub fn reference(&self, position: usize) -> Option<DigestBytes> { self.references.get(position).copied() }
    pub fn cached_list_hashes(&self) -> usize {
        self.leaf_hashes.len() + self.branch_hashes.iter().map(ObjectArena::len).sum::<usize>()
    }

    pub fn source_heap_bytes(&self) -> usize {
        self.records.allocated_heap_bytes() + self.records.iter().map(|record| record.payload.capacity()).sum::<usize>()
            + self.references.allocated_heap_bytes() + self.groups.routing().source_key_heap_bytes()
    }

    pub fn cached_value_heap_bytes(&self) -> usize {
        self.leaf_hashes.allocated_heap_bytes()
            + self.branch_hashes.capacity() * std::mem::size_of::<ObjectArena<DigestBytes>>()
            + self.branch_hashes.iter().map(ObjectArena::allocated_heap_bytes).sum::<usize>()
    }

    pub fn append(&mut self, record: SourceRecord) -> Result<(), BuildError> {
        self.append_observed(record, false, |_, _, _| {})
    }

    pub(crate) fn append_collect(&mut self, record: SourceRecord) -> Result<Vec<ClosedEntries>, BuildError> {
        let mut closed = Vec::new();
        self.append_observed(record, true, |height, interval, entries| {
            closed.push(ClosedEntries { height, interval, entries });
        })?;
        Ok(closed)
    }

    pub(crate) fn ingest_record(&mut self, record: SourceRecord) -> Result<(usize, CatalogKey), BuildError> {
        // Complete layout checks before making the new source reference available
        // to any interval. Routing repeats this cheap preflight at its own entry.
        self.groups.routing().check_append()?;
        let position = self.records.len();
        let key = record.key;
        let reference = record_digest(position, &record);
        self.work.record_bytes += 55 + record.payload.len();
        self.records.push(record);
        self.references.push(reference);
        let mut hash = Sha256::new();
        hash.update(b"values\0");
        hash.update(1u64.to_be_bytes());
        hash.update(reference);
        let before = self.leaf_hashes.work();
        self.leaf_hashes.push(hash.finalize().into());
        let after = self.leaf_hashes.work();
        self.work.cache_allocations += after.block_allocations - before.block_allocations
            + after.directory_allocations - before.directory_allocations;
        self.work.list_hashes += 1;
        self.work.list_references += 1;
        self.work.list_bytes += 47;
        Ok((position, key))
    }

    fn append_observed<F>(&mut self, record: SourceRecord, collect_entries: bool, mut observe: F) -> Result<(), BuildError>
    where F: FnMut(u32, usize, Vec<CatalogEntry>) {
        let (_, key) = self.ingest_record(record)?;
        let Self { groups, records, references, leaf_hashes, branch_hashes, work } = self;
        groups.append_detailed(key, |height, interval, sorted, groups, view| {
            branch_hashes.resize_with(branch_hashes.len().max(height as usize + 1), ObjectArena::default);
            let inputs = ValueInputs { sorted, groups, view, records, references, leaves: leaf_hashes };
            let mut builder = ValueBuilder::new(height, sorted.len(), groups.len(), collect_entries)
                .expect("valid completed group interval");
            builder.advance(&inputs, branch_hashes, usize::MAX).expect("representable value work");
            let product = builder.finish().expect("completed flat values");
            work.add_interval(product.work);
            observe(height, interval, product.entries);
        })
    }

    pub fn value(&self, reference: GroupRef) -> Option<CommittedValue> {
        let summary = self.groups.view().summary(reference)?;
        let digest = cached_digest(reference, &self.leaf_hashes, &self.branch_hashes)?;
        committed_value(summary, digest, &self.references)
    }

    pub fn historical_value(&self, height: u32, interval: usize, group_rank: usize) -> Option<CommittedValue> {
        self.value(self.groups.locate_group(height, interval, group_rank)?.reference)
    }
}

#[cfg(test)]
#[path = "value_build_tests.rs"]
mod value_build_tests;
