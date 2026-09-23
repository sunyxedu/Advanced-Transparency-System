use crate::{BuildError, GroupRef, GroupedRoutingArchive};
use crate::object_arena::ObjectArena;
use sha2::{Digest, Sha256};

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
    pub record_bytes: usize,
    pub list_references: usize,
    pub list_bytes: usize,
    pub group_node_visits: usize,
    pub list_hashes: usize,
}

pub(crate) struct ClosedGroups {
    pub(crate) height: u32,
    pub(crate) interval: usize,
    pub(crate) groups: Vec<GroupRef>,
}

/// Cached flat group commitments. No catalog tree, signed checkpoint or scheduler.
/// SHA-256 here is a research codec, not a concrete post-quantum security claim.
#[derive(Clone, Debug, Default)]
pub struct HashedGroupArchive {
    groups: GroupedRoutingArchive<CatalogKey>,
    records: ObjectArena<SourceRecord>,
    references: ObjectArena<DigestBytes>,
    leaf_hashes: ObjectArena<DigestBytes>,
    branch_hashes: Vec<ObjectArena<DigestBytes>>,
    work: ValueHashWork,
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

    fn hash_group(&mut self, reference: GroupRef) -> DigestBytes {
        let summary = self.groups.summary(reference).expect("created group");
        let mut hash = Sha256::new();
        hash.update(b"values\0");
        hash.update((summary.count as u64).to_be_bytes());
        let mut members = self.groups.members(reference).unwrap();
        for position in members.by_ref() {
            hash.update(self.references[position]);
            self.work.list_references += 1;
        }
        self.work.group_node_visits += members.visits();
        self.work.list_bytes += 15 + 32 * summary.count;
        self.work.list_hashes += 1;
        hash.finalize().into()
    }

    pub fn append(&mut self, record: SourceRecord) -> Result<(), BuildError> {
        self.append_observed(record, |_, _, _| {})
    }

    pub(crate) fn append_collect(&mut self, record: SourceRecord) -> Result<Vec<ClosedGroups>, BuildError> {
        let mut closed = Vec::new();
        self.append_observed(record, |height, interval, groups| {
            closed.push(ClosedGroups { height, interval, groups: groups.to_vec() });
        })?;
        Ok(closed)
    }

    fn append_observed<F>(&mut self, record: SourceRecord, observe: F) -> Result<(), BuildError>
    where F: FnMut(u32, usize, &[GroupRef]) {
        let position = self.records.len();
        let reference = record_digest(position, &record);
        self.groups.append_observed(record.key, observe)?;
        self.work.record_bytes += 55 + record.payload.len();
        self.records.push(record);
        self.references.push(reference);
        let leaf = self.hash_group(GroupRef::Leaf(position));
        self.leaf_hashes.push(leaf);
        let count = self.records.len();
        for height in 1..=count.trailing_zeros() {
            self.branch_hashes.resize_with(self.branch_hashes.len().max(height as usize + 1), ObjectArena::default);
            let interval = (count >> height) - 1;
            let range = self.groups.branch_range(height, interval).expect("closed interval");
            assert_eq!(self.branch_hashes[height as usize].len(), range.start);
            for index in range {
                let digest = self.hash_group(GroupRef::Branch { height, index });
                self.branch_hashes[height as usize].push(digest);
            }
        }
        Ok(())
    }

    pub fn value(&self, reference: GroupRef) -> Option<CommittedValue> {
        let summary = self.groups.summary(reference)?;
        let digest = match reference {
            GroupRef::Leaf(position) => *self.leaf_hashes.get(position)?,
            GroupRef::Branch { height, index } => *self.branch_hashes.get(height as usize)?.get(index)?,
        };
        Some(CommittedValue {
            count: summary.count, digest, first: summary.first, last: summary.last,
            first_digest: *self.references.get(summary.first)?, last_digest: *self.references.get(summary.last)?,
        })
    }

    pub fn historical_value(&self, height: u32, interval: usize, group_rank: usize) -> Option<CommittedValue> {
        self.value(self.groups.locate_group(height, interval, group_rank)?.reference)
    }
}
