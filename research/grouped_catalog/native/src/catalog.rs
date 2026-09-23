use crate::{CatalogKey, CommittedValue, DigestBytes};
use sha2::{Digest, Sha256};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CatalogEntry {
    pub key: CatalogKey,
    pub value: CommittedValue,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CatalogStep {
    pub separator: CatalogKey,
    pub sibling: DigestBytes,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CatalogProof {
    pub terminal: Option<CatalogEntry>,
    pub path: Vec<CatalogStep>,
}

impl CatalogProof {
    pub fn answer(&self, key: &CatalogKey) -> Option<CommittedValue> {
        self.terminal.filter(|entry| entry.key == *key).map(|entry| entry.value)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CatalogError {
    ZeroCutoff,
    UnsortedKeys,
    InvalidValue,
    MissingLeaf,
    RootMismatch,
    UnknownInterval,
    SizeOverflow,
}

pub fn empty_catalog_hash() -> DigestBytes { Sha256::digest(b"empty\0").into() }

pub fn catalog_leaf_hash(entry: &CatalogEntry) -> DigestBytes {
    let mut hash = Sha256::new();
    hash.update(b"leaf\0");
    hash.update(entry.key);
    hash.update(entry.value.encode());
    hash.finalize().into()
}

pub fn catalog_branch_hash(separator: &CatalogKey, left: &DigestBytes, right: &DigestBytes) -> DigestBytes {
    let mut hash = Sha256::new();
    hash.update(b"internal\0");
    hash.update(separator);
    hash.update(left);
    hash.update(right);
    hash.finalize().into()
}

fn valid_value(value: &CommittedValue) -> bool {
    if value.count == 0 || value.first > value.last { return false; }
    let Some(span) = value.last.checked_sub(value.first).and_then(|d| d.checked_add(1)) else { return false; };
    value.count <= span && (value.count != 1 ||
        (value.first == value.last && value.first_digest == value.last_digest))
}

/// Evaluation binding for a typed native catalog path. This does not check
/// chronology, source correspondence, signatures or the record-list preimage.
pub fn verify_catalog(root: &DigestBytes, key: &CatalogKey, expected: Option<CommittedValue>,
                      proof: &CatalogProof, depth_limit: u32) -> bool {
    if proof.path.len() > depth_limit as usize || proof.answer(key) != expected { return false; }
    let mut digest = match proof.terminal {
        Some(entry) => {
            if !valid_value(&entry.value) { return false; }
            catalog_leaf_hash(&entry)
        }
        None => empty_catalog_hash(),
    };
    for step in proof.path.iter().rev() {
        digest = if *key < step.separator {
            catalog_branch_hash(&step.separator, &digest, &step.sibling)
        } else {
            catalog_branch_hash(&step.separator, &step.sibling, &digest)
        };
    }
    digest == *root
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct CatalogBuildWork {
    pub planned_nodes: usize,
    pub entries_checked: usize,
    pub leaf_hashes: usize,
    pub branch_hashes: usize,
    pub empty_hashes: usize,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct CatalogProofWork {
    pub upper_steps: usize,
    pub recovered_entries: usize,
    pub leaf_hashes: usize,
    pub branch_hashes: usize,
    pub rebuilt_nodes: usize,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GeneratedCatalogProof {
    pub proof: CatalogProof,
    pub terminal_rank: Option<usize>,
    pub work: CatalogProofWork,
}

#[derive(Clone, Copy, Debug)]
enum NodeKind {
    Split { separator: CatalogKey, left: usize, right: usize },
    Cut { lo: usize, hi: usize },
}

#[derive(Clone, Copy, Debug)]
struct StoredNode {
    digest: DigestBytes,
    kind: NodeKind,
}

/// Directly built canonical-median skeleton. The full entry array is not retained.
#[derive(Clone, Debug)]
pub struct CompactCatalog {
    distinct: usize,
    cutoff: usize,
    nodes: Vec<StoredNode>,
    digest: DigestBytes,
    work: CatalogBuildWork,
}

impl CompactCatalog {
    fn kept_count(distinct: usize, cutoff: usize) -> Option<usize> {
        if distinct == 0 { return Some(0); }
        if distinct <= cutoff { return Some(1); }
        let left = Self::kept_count(distinct / 2, cutoff)?;
        let right = Self::kept_count(distinct - distinct / 2, cutoff)?;
        left.checked_add(right)?.checked_add(1)
    }

    pub fn build(entries: &[CatalogEntry], cutoff: usize) -> Result<Self, CatalogError> {
        if cutoff == 0 { return Err(CatalogError::ZeroCutoff); }
        if entries.windows(2).any(|pair| pair[0].key >= pair[1].key) {
            return Err(CatalogError::UnsortedKeys);
        }
        if entries.iter().any(|entry| !valid_value(&entry.value)) {
            return Err(CatalogError::InvalidValue);
        }
        let planned_nodes = Self::kept_count(entries.len(), cutoff).ok_or(CatalogError::SizeOverflow)?;
        let mut result = Self { distinct: entries.len(), cutoff, nodes: Vec::with_capacity(planned_nodes),
            digest: [0; 32], work: CatalogBuildWork { planned_nodes, entries_checked: entries.len(), ..Default::default() } };
        result.digest = if entries.is_empty() {
            result.work.empty_hashes += 1;
            empty_catalog_hash()
        } else {
            let root = result.build_kept(entries, 0, entries.len());
            assert_eq!(root, result.nodes.len() - 1);
            result.nodes[root].digest
        };
        assert_eq!(result.nodes.len(), planned_nodes);
        Ok(result)
    }

    fn hash_range(&mut self, entries: &[CatalogEntry], lo: usize, hi: usize) -> DigestBytes {
        if hi - lo == 1 {
            self.work.leaf_hashes += 1;
            return catalog_leaf_hash(&entries[lo]);
        }
        let mid = lo + (hi - lo) / 2;
        let left = self.hash_range(entries, lo, mid);
        let right = self.hash_range(entries, mid, hi);
        self.work.branch_hashes += 1;
        catalog_branch_hash(&entries[mid].key, &left, &right)
    }

    fn build_kept(&mut self, entries: &[CatalogEntry], lo: usize, hi: usize) -> usize {
        let node = if hi - lo <= self.cutoff {
            StoredNode { digest: self.hash_range(entries, lo, hi), kind: NodeKind::Cut { lo, hi } }
        } else {
            let mid = lo + (hi - lo) / 2;
            let left = self.build_kept(entries, lo, mid);
            let right = self.build_kept(entries, mid, hi);
            self.work.branch_hashes += 1;
            StoredNode {
                digest: catalog_branch_hash(&entries[mid].key, &self.nodes[left].digest, &self.nodes[right].digest),
                kind: NodeKind::Split { separator: entries[mid].key, left, right },
            }
        };
        let index = self.nodes.len();
        self.nodes.push(node);
        index
    }

    pub fn root(&self) -> DigestBytes { self.digest }
    pub fn distinct(&self) -> usize { self.distinct }
    pub fn cutoff(&self) -> usize { self.cutoff }
    pub fn work(&self) -> CatalogBuildWork { self.work }
    pub fn retained_nodes(&self) -> usize { self.nodes.len() }
    pub fn allocated_node_slots(&self) -> usize { self.nodes.capacity() }
    pub fn allocated_heap_bytes(&self) -> usize { self.nodes.capacity() * std::mem::size_of::<StoredNode>() }
    pub fn depth_bound(&self) -> u32 {
        if self.distinct <= 1 { 0 } else { usize::BITS - (self.distinct - 1).leading_zeros() }
    }

    pub fn prove<F>(&self, key: &CatalogKey, mut recover: F) -> Result<GeneratedCatalogProof, CatalogError>
    where F: FnMut(usize) -> Option<CatalogEntry> {
        let mut result = GeneratedCatalogProof { proof: CatalogProof { terminal: None, path: Vec::new() },
            terminal_rank: None, work: CatalogProofWork::default() };
        if self.distinct == 0 { return Ok(result); }
        let mut index = self.nodes.len() - 1;
        let (lo, hi) = loop {
            match self.nodes[index].kind {
                NodeKind::Split { separator, left, right } => {
                    let (next, sibling) = if *key < separator { (left, right) } else { (right, left) };
                    result.proof.path.push(CatalogStep { separator, sibling: self.nodes[sibling].digest });
                    result.work.upper_steps += 1;
                    index = next;
                }
                NodeKind::Cut { lo, hi } => break (lo, hi),
            }
        };
        let entries: Vec<_> = (lo..hi).map(|rank| recover(rank).ok_or(CatalogError::MissingLeaf))
            .collect::<Result<_, _>>()?;
        result.work.recovered_entries = entries.len();
        let small = Self::build(&entries, 1)?;
        if small.root() != self.nodes[index].digest { return Err(CatalogError::RootMismatch); }
        result.work.leaf_hashes = small.work.leaf_hashes;
        result.work.branch_hashes = small.work.branch_hashes;
        result.work.rebuilt_nodes = small.nodes.len();
        let mut local = small.nodes.len() - 1;
        loop {
            match small.nodes[local].kind {
                NodeKind::Split { separator, left, right } => {
                    let (next, sibling) = if *key < separator { (left, right) } else { (right, left) };
                    result.proof.path.push(CatalogStep { separator, sibling: small.nodes[sibling].digest });
                    local = next;
                }
                NodeKind::Cut { lo: first, hi: end } => {
                    assert_eq!(end, first + 1);
                    result.proof.terminal = Some(entries[first]);
                    result.terminal_rank = Some(lo + first);
                    return Ok(result);
                }
            }
        }
    }
}
