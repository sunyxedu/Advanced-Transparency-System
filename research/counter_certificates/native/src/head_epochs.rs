//! Canonical global heads and distinct-count snapshot stages. The producer owns
//! the one immutable global source and postings; the auditor owns only current
//! heads/capture state and a reusable root builder. Chronology, raw mapping,
//! signatures and a capped interval scheduler are separate enclosing layers.
use std::mem::size_of;
use crate::*;
use crate::segments::{Positions, Segments};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HeadEpochError {
    OutsideHistory, SizeOverflow, Allocation, Invariant, Failed,
    Capture(HeadCaptureError), Snapshot(HeadSnapshotError),
}
impl From<HeadCaptureError> for HeadEpochError { fn from(e: HeadCaptureError) -> Self { Self::Capture(e) } }
impl From<HeadSnapshotError> for HeadEpochError { fn from(e: HeadSnapshotError) -> Self { Self::Snapshot(e) } }
type Result<T> = std::result::Result<T, HeadEpochError>;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HeadEpochFrame {
    pub count: usize, pub distinct: usize, pub stage_start: usize, pub stage_distinct: usize,
    pub snapshot_index: usize, pub snapshot: HeadSnapshotRoot,
}
impl HeadEpochFrame {
    pub fn endpoint(self, chronology: Checkpoint) -> Option<CappedEndpoint> {
        (chronology.count == self.count).then_some(CappedEndpoint { chronology, snapshot: self.snapshot,
            distinct: self.distinct, stage_start: self.stage_start, stage_distinct: self.stage_distinct })
    }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HeadEpochAppend { pub leaf: SetChainLeaf, pub key_id: usize, pub frame: HeadEpochFrame }

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct HeadEpochHashWork { pub events: usize, pub new_key_hashes: usize, pub chain_hashes: usize }
impl HeadEpochHashWork {
    pub fn hashes(self) -> usize { self.new_key_hashes + self.chain_hashes }
    pub fn hashed_bytes(self) -> u128 {
        self.new_key_hashes as u128 * (b"ats-set-chain/empty/v1\0".len() + 64) as u128
            + self.chain_hashes as u128 * (b"ats-set-chain/step/v1\0".len() + 144) as u128
    }
    pub fn sha256_compressions(self) -> u128 {
        self.new_key_hashes as u128 * (b"ats-set-chain/empty/v1\0".len() as u128 + 64 + 9).div_ceil(64)
            + self.chain_hashes as u128 * (b"ats-set-chain/step/v1\0".len() as u128 + 144 + 9).div_ceil(64)
    }
}

// No retained position field: it is the source slot. The two metadata words
// support original endpoint extraction without a search through future stages.
#[derive(Clone, Copy, Debug)]
struct SourceRow { event: Event, count: usize, chain: Hash, distinct: usize, snapshot_index: usize }
impl SourceRow { fn leaf(self, position: usize) -> SetChainLeaf {
    SetChainLeaf { position, event: self.event, count: self.count, chain: self.chain }
} }
#[derive(Debug)]
struct Postings { first: usize, tail: Option<Box<Segments<usize>>> }
impl Postings {
    fn values(&self) -> Positions<'_> { Positions::with_first(&self.first, self.tail.as_deref()) }
    fn heap_bytes(&self) -> usize {
        self.tail.as_ref().map_or(0, |tail| size_of::<Segments<usize>>() + tail.heap_bytes())
    }
}

#[path = "head_epochs_producer.rs"]
mod producer;
pub use producer::{HeadEpochProducer, HeadEpochProducerWork, HeadEpochProducerMemory, HeadEpochLookupWork};
#[path = "head_epochs_audit.rs"]
mod audit;
pub use audit::{HeadEpochAudit, HeadEpochAuditWork, HeadEpochAuditMemory};

#[cfg(test)]
#[path = "head_epochs_tests.rs"]
mod tests;
