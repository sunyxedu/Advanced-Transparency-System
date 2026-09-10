//! Complete per-key histories tied to a chronological log by explicit audit replay.
pub use crate::trie::{Head, MapProof, Sibling};
use crate::{
    Error, Result, ensure,
    hash::{self, Hash},
    log::{self, Frontier, Log},
    trie::{self, Map},
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Record {
    pub index: u64,
    pub key: Vec<u8>,
    pub value: Vec<u8>,
}

impl Record {
    /// Canonical binary encoding: version, index, key length, key, value length, value.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = b"ATS-record-v2\0".to_vec();
        out.extend_from_slice(&self.index.to_be_bytes());
        out.extend_from_slice(&(self.key.len() as u64).to_be_bytes());
        out.extend_from_slice(&self.key);
        out.extend_from_slice(&(self.value.len() as u64).to_be_bytes());
        out.extend_from_slice(&self.value);
        out
    }
}

fn empty_chain() -> Hash {
    hash::tagged(b"history-empty", &[])
}

fn extend(previous: Option<Head>, record: &Record) -> Result<Head> {
    let count = previous
        .map_or(0, |h| h.count)
        .checked_add(1)
        .ok_or(Error("history count overflow"))?;
    let chain = previous.map_or_else(empty_chain, |h| h.chain);
    Ok(Head {
        key: hash::key(&record.key),
        count,
        chain: hash::tagged(b"history-step", &[&chain, &record.encode()]),
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Checkpoint {
    pub log: log::Checkpoint,
    pub map_root: Hash,
}

impl Checkpoint {
    pub fn genesis() -> Self {
        Self {
            log: log::Checkpoint {
                size: 0,
                root: hash::empty_log(),
            },
            map_root: trie::empty_root(),
        }
    }
    pub fn id(&self) -> Hash {
        hash::tagged(
            b"checkpoint",
            &[&self.log.size.to_be_bytes(), &self.log.root, &self.map_root],
        )
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LookupProof {
    pub map: MapProof,
    pub records: Vec<Record>,
}

/// The final link of a key's history, relative to an authenticated map head.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LatestWitness {
    pub record: Record,
    pub previous_chain: Hash,
}

/// A latest record or an authenticated absence, at an audited checkpoint.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LatestProof {
    pub map: MapProof,
    pub latest: Option<LatestWitness>,
}

#[derive(Debug, Clone, Copy)]
struct CachedHead {
    head: Head,
    previous_chain: Hash,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditStep {
    pub record: Record,
    pub before: MapProof,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AuditProof {
    pub old_frontier: Vec<Hash>,
    pub steps: Vec<AuditStep>,
}

#[derive(Debug, Default)]
pub struct Dictionary {
    records: Vec<Record>,
    histories: BTreeMap<Vec<u8>, Vec<u64>>,
    heads: BTreeMap<Hash, CachedHead>,
    map: Map,
    log: Log,
}

impl Dictionary {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn len(&self) -> u64 {
        self.log.len()
    }
    pub fn is_empty(&self) -> bool {
        self.log.is_empty()
    }
    pub fn records(&self) -> &[Record] {
        &self.records
    }
    pub fn log(&self) -> &Log {
        &self.log
    }
    pub fn checkpoint(&self) -> Checkpoint {
        Checkpoint {
            log: self.log.checkpoint(),
            map_root: self.map.root(),
        }
    }

    pub fn append(&mut self, key: &[u8], value: &[u8]) -> Result<u64> {
        let record = Record {
            index: self.len(),
            key: key.to_vec(),
            value: value.to_vec(),
        };
        let k = hash::key(key);
        let previous = self.heads.get(&k).map(|cached| cached.head);
        let head = extend(previous, &record)?;
        let previous_chain = previous.map_or_else(empty_chain, |h| h.chain);
        self.log.append(&record.encode())?;
        self.map.insert(head);
        self.heads.insert(
            k,
            CachedHead {
                head,
                previous_chain,
            },
        );
        self.histories
            .entry(key.to_vec())
            .or_default()
            .push(record.index);
        let index = record.index;
        self.records.push(record);
        Ok(index)
    }

    pub fn lookup(&self, key: &[u8]) -> LookupProof {
        let records = self
            .histories
            .get(key)
            .into_iter()
            .flatten()
            .map(|&i| self.records[i as usize].clone())
            .collect();
        LookupProof {
            map: self.map.prove(&hash::key(key)),
            records,
        }
    }

    /// Current latest record, without returning the earlier per-key history.
    /// Historical snapshots use `prefix`, whose reconstruction cost is separate.
    pub fn latest(&self, key: &[u8]) -> LatestProof {
        let address = hash::key(key);
        let latest = self
            .histories
            .get(key)
            .and_then(|indices| indices.last())
            .map(|&i| LatestWitness {
                record: self.records[i as usize].clone(),
                previous_chain: self.heads[&address].previous_chain,
            });
        LatestProof {
            map: self.map.prove(&address),
            latest,
        }
    }

    /// Proves that the key has no records in [start, self.len()).
    /// The latest witness may reveal the key's last record before that interval.
    pub fn prove_suffix_absence(&self, key: &[u8], start: u64) -> Result<LatestProof> {
        ensure(start <= self.len(), "suffix starts after checkpoint")?;
        let proof = self.latest(key);
        ensure(
            proof.latest.as_ref().is_none_or(|w| w.record.index < start),
            "key occurs in suffix",
        )?;
        Ok(proof)
    }

    /// Historical maps are reconstructed on demand to retain O(n + U) storage.
    pub fn prefix(&self, size: u64) -> Result<Self> {
        ensure(size <= self.len(), "future dictionary checkpoint")?;
        let mut out = Self::new();
        for r in self.records.iter().take(size as usize) {
            out.append(&r.key, &r.value)?;
        }
        Ok(out)
    }

    /// O(new * lambda) generation, O((new-old) * lambda) verification.
    /// Audit proofs are generated on demand, not retained after every append.
    pub fn prove_audit(&self, old: u64, new: u64) -> Result<AuditProof> {
        ensure(old <= new && new <= self.len(), "invalid audit interval")?;
        if old == new {
            return Ok(AuditProof::default());
        }
        let mut state = self.prefix(old)?;
        let mut proof = AuditProof {
            old_frontier: self.log.frontier_at(old)?.hashes(),
            steps: Vec::new(),
        };
        for record in &self.records[old as usize..new as usize] {
            proof.steps.push(AuditStep {
                record: record.clone(),
                before: state.map.prove(&hash::key(&record.key)),
            });
            state.append(&record.key, &record.value)?;
        }
        Ok(proof)
    }
}

/// Authenticity and completeness are relative to a pinned, audited checkpoint.
/// A lookup alone does not establish that the map matches the chronological log.
pub fn verify_lookup(checkpoint: &Checkpoint, key: &[u8], proof: &LookupProof) -> Result<()> {
    trie::verify(&checkpoint.map_root, &hash::key(key), &proof.map)?;
    let Some(expected) = proof.map.head else {
        return ensure(proof.records.is_empty(), "records in absence proof");
    };
    ensure(
        expected.count == proof.records.len() as u64,
        "incomplete history",
    )?;
    let mut head = None;
    let mut previous = None;
    for record in &proof.records {
        ensure(record.key == key, "wrong history key")?;
        ensure(
            record.index < checkpoint.log.size,
            "history outside checkpoint",
        )?;
        ensure(
            previous.is_none_or(|p| p < record.index),
            "unordered history",
        )?;
        head = Some(extend(head, record)?);
        previous = Some(record.index);
    }
    ensure(head == Some(expected), "history commitment mismatch")
}

/// Verifies latest-by-key or absence relative to a pinned, audited checkpoint.
/// This does not establish map/log correspondence or checkpoint freshness itself.
pub fn verify_latest(checkpoint: &Checkpoint, key: &[u8], proof: &LatestProof) -> Result<()> {
    trie::verify(&checkpoint.map_root, &hash::key(key), &proof.map)?;
    let Some(head) = proof.map.head else {
        return ensure(proof.latest.is_none(), "record in latest absence proof");
    };
    let latest = proof
        .latest
        .as_ref()
        .ok_or(Error("missing latest record"))?;
    ensure(latest.record.key == key, "wrong latest key")?;
    ensure(
        latest.record.index < checkpoint.log.size,
        "latest record outside checkpoint",
    )?;
    if head.count == 1 {
        ensure(
            latest.previous_chain == empty_chain(),
            "invalid first history link",
        )?;
    }
    ensure(
        hash::tagged(
            b"history-step",
            &[&latest.previous_chain, &latest.record.encode()],
        ) == head.chain,
        "latest history link mismatch",
    )
}

/// Verifies absence from [start, checkpoint.log.size), relative to an audited checkpoint.
/// `start` and the checkpoint are fixed by the caller, not selected by the proof.
pub fn verify_suffix_absence(
    checkpoint: &Checkpoint,
    key: &[u8],
    start: u64,
    proof: &LatestProof,
) -> Result<()> {
    ensure(
        start <= checkpoint.log.size,
        "suffix starts after checkpoint",
    )?;
    verify_latest(checkpoint, key, proof)?;
    ensure(
        proof.latest.as_ref().is_none_or(|w| w.record.index < start),
        "key occurs in suffix",
    )
}

/// Verifies every map transition and every new log entry, starting at `old`.
/// Both endpoints must be authenticated by the caller; start at genesis when
/// bootstrapping without a trusted auditor. This is intentionally not succinct.
pub fn verify_audit(old: &Checkpoint, new: &Checkpoint, proof: &AuditProof) -> Result<()> {
    ensure(old.log.size <= new.log.size, "audit rollback")?;
    if old.log.size == 0 {
        ensure(*old == Checkpoint::genesis(), "invalid genesis")?;
    }
    if old.log.size == new.log.size {
        ensure(
            proof.old_frontier.is_empty() && proof.steps.is_empty(),
            "noncanonical empty audit",
        )?;
        return ensure(old == new, "equal-size audit mismatch");
    }
    ensure(
        proof.steps.len() as u64 == new.log.size - old.log.size,
        "incomplete audit",
    )?;
    let mut frontier = Frontier::from_hashes(old.log.size, &proof.old_frontier)?;
    ensure(frontier.checkpoint() == old.log, "audit old log mismatch")?;
    let mut map_root = old.map_root;
    for (offset, step) in proof.steps.iter().enumerate() {
        ensure(
            step.record.index == old.log.size + offset as u64,
            "audit index mismatch",
        )?;
        let head = extend(step.before.head, &step.record)?;
        map_root = trie::updated_root(&map_root, head, &step.before)?;
        frontier.append(&step.record.encode())?;
    }
    ensure(
        map_root == new.map_root && frontier.checkpoint() == new.log,
        "audit new checkpoint mismatch",
    )
}

/// An auditor that only advances its trusted state after a successful full audit.
/// Authenticating the service identity and exchanging checkpoints are external.
#[derive(Debug, Clone)]
pub struct Auditor {
    checkpoint: Checkpoint,
}

impl Default for Auditor {
    fn default() -> Self {
        Self {
            checkpoint: Checkpoint::genesis(),
        }
    }
}

impl Auditor {
    pub fn new() -> Self {
        Self::default()
    }
    /// The caller is explicitly trusting a previously audited checkpoint.
    pub fn from_trusted_checkpoint(checkpoint: Checkpoint) -> Self {
        Self { checkpoint }
    }
    pub fn checkpoint(&self) -> Checkpoint {
        self.checkpoint
    }
    pub fn advance(&mut self, new: Checkpoint, proof: &AuditProof) -> Result<()> {
        verify_audit(&self.checkpoint, &new, proof)?;
        self.checkpoint = new;
        Ok(())
    }
    pub fn verify_lookup(&self, key: &[u8], proof: &LookupProof) -> Result<()> {
        verify_lookup(&self.checkpoint, key, proof)
    }
    pub fn verify_latest(&self, key: &[u8], proof: &LatestProof) -> Result<()> {
        verify_latest(&self.checkpoint, key, proof)
    }
    pub fn verify_suffix_absence(&self, key: &[u8], start: u64, proof: &LatestProof) -> Result<()> {
        verify_suffix_absence(&self.checkpoint, key, start, proof)
    }
}
