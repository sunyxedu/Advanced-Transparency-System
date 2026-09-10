//! RFC 6962 tree hashes with cached perfect subtrees and compact-range proofs.
//! Consistency proof *encoding* is ATS-specific, not RFC 6962 wire format.
use crate::{
    Error, Result, ensure,
    hash::{self, Hash},
};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Checkpoint {
    pub size: u64,
    pub root: Hash,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct InclusionProof {
    /// Sibling hashes, from the leaf towards the root.
    pub siblings: Vec<Hash>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ConsistencyProof {
    pub old_frontier: Vec<Hash>,
    pub suffix: Vec<Hash>,
}

/// A prefix's perfect subtrees in chronological order, largest first.
#[derive(Debug, Clone, Default)]
pub struct Frontier {
    size: u64,
    peaks: Vec<(u32, Hash)>,
}

impl Frontier {
    pub fn from_hashes(size: u64, hashes: &[Hash]) -> Result<Self> {
        ensure(
            hashes.len() == size.count_ones() as usize,
            "invalid frontier length",
        )?;
        let heights = (0..64).rev().filter(|h| size & (1u64 << h) != 0);
        Ok(Self {
            size,
            peaks: heights.zip(hashes.iter().copied()).collect(),
        })
    }

    pub fn hashes(&self) -> Vec<Hash> {
        self.peaks.iter().map(|(_, h)| *h).collect()
    }

    pub fn checkpoint(&self) -> Checkpoint {
        let root = self
            .peaks
            .iter()
            .rev()
            .map(|(_, h)| *h)
            .reduce(|right, left| hash::branch(&left, &right))
            .unwrap_or_else(hash::empty_log);
        Checkpoint {
            size: self.size,
            root,
        }
    }

    pub fn append(&mut self, bytes: &[u8]) -> Result<()> {
        self.append_subtree(0, hash::leaf(bytes))
    }

    fn append_subtree(&mut self, mut height: u32, mut root: Hash) -> Result<()> {
        ensure(height < 64, "invalid subtree height")?;
        let width = 1u64 << height;
        ensure(self.size & (width - 1) == 0, "unaligned subtree")?;
        let size = self
            .size
            .checked_add(width)
            .ok_or(Error("log size overflow"))?;
        while self.peaks.last().is_some_and(|p| p.0 == height) {
            let (_, left) = self.peaks.pop().expect("peak exists");
            root = hash::branch(&left, &root);
            height += 1;
        }
        self.peaks.push((height, root));
        self.size = size;
        Ok(())
    }
}

#[derive(Debug, Default)]
pub struct Log {
    levels: Vec<Vec<Hash>>,
    size: u64,
}

impl Log {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn len(&self) -> u64 {
        self.size
    }
    pub fn is_empty(&self) -> bool {
        self.size == 0
    }
    pub fn stored_hashes(&self) -> usize {
        self.levels.iter().map(Vec::len).sum()
    }

    /// O(1) amortized hashes, O(log n) worst-case. Does not publish a root.
    pub fn append(&mut self, bytes: &[u8]) -> Result<u64> {
        let index = self.size;
        let next = index.checked_add(1).ok_or(Error("log size overflow"))?;
        let mut node = hash::leaf(bytes);
        let mut level = 0;
        loop {
            if self.levels.len() == level {
                self.levels.push(Vec::new());
            }
            let nodes = &mut self.levels[level];
            nodes.push(node);
            if nodes.len() % 2 == 1 {
                break;
            }
            node = hash::branch(&nodes[nodes.len() - 2], &node);
            level += 1;
        }
        self.size = next;
        Ok(index)
    }

    pub fn checkpoint(&self) -> Checkpoint {
        self.checkpoint_at(self.size)
            .expect("current size is valid")
    }

    pub fn checkpoint_at(&self, size: u64) -> Result<Checkpoint> {
        ensure(size <= self.size, "future checkpoint")?;
        Ok(Checkpoint {
            size,
            root: if size == 0 {
                hash::empty_log()
            } else {
                self.range_root(0, size)
            },
        })
    }

    pub fn frontier_at(&self, size: u64) -> Result<Frontier> {
        ensure(size <= self.size, "future frontier")?;
        Frontier::from_hashes(size, &self.range_hashes(0, size))
    }

    fn range_root(&self, start: u64, size: u64) -> Hash {
        if size.is_power_of_two() && start % size == 0 {
            return self.levels[size.trailing_zeros() as usize][(start / size) as usize];
        }
        let split = split(size);
        hash::branch(
            &self.range_root(start, split),
            &self.range_root(start + split, size - split),
        )
    }

    fn range_hashes(&self, mut start: u64, end: u64) -> Vec<Hash> {
        let mut out = Vec::new();
        while start < end {
            let height = next_height(start, end);
            out.push(self.range_root(start, 1u64 << height));
            start += 1u64 << height;
        }
        out
    }

    pub fn prove_inclusion(&self, index: u64, size: u64) -> Result<InclusionProof> {
        ensure(index < size && size <= self.size, "invalid inclusion range")?;
        fn path(log: &Log, start: u64, size: u64, index: u64, out: &mut Vec<Hash>) {
            if size == 1 {
                return;
            }
            let k = split(size);
            if index < k {
                path(log, start, k, index, out);
                out.push(log.range_root(start + k, size - k));
            } else {
                path(log, start + k, size - k, index - k, out);
                out.push(log.range_root(start, k));
            }
        }
        let mut proof = InclusionProof::default();
        path(self, 0, size, index, &mut proof.siblings);
        Ok(proof)
    }

    pub fn prove_consistency(&self, old: u64, new: u64) -> Result<ConsistencyProof> {
        ensure(old <= new && new <= self.size, "invalid consistency range")?;
        if old == new {
            return Ok(ConsistencyProof::default());
        }
        Ok(ConsistencyProof {
            old_frontier: self.range_hashes(0, old),
            suffix: self.range_hashes(old, new),
        })
    }
}

fn split(size: u64) -> u64 {
    1u64 << (63 - (size - 1).leading_zeros())
}

fn next_height(start: u64, end: u64) -> u32 {
    (63 - (end - start).leading_zeros()).min(start.trailing_zeros())
}

pub fn verify_inclusion(
    checkpoint: &Checkpoint,
    index: u64,
    bytes: &[u8],
    proof: &InclusionProof,
) -> Result<()> {
    ensure(index < checkpoint.size, "index outside checkpoint")?;
    ensure(proof.siblings.len() <= 64, "oversized inclusion proof")?;
    fn rebuild(
        size: u64,
        index: u64,
        leaf: Hash,
        siblings: &mut std::slice::Iter<'_, Hash>,
    ) -> Result<Hash> {
        if size == 1 {
            return Ok(leaf);
        }
        let k = split(size);
        let inside = if index < k {
            rebuild(k, index, leaf, siblings)?
        } else {
            rebuild(size - k, index - k, leaf, siblings)?
        };
        let sibling = siblings.next().ok_or(Error("truncated inclusion proof"))?;
        Ok(if index < k {
            hash::branch(&inside, sibling)
        } else {
            hash::branch(sibling, &inside)
        })
    }
    let mut siblings = proof.siblings.iter();
    let root = rebuild(checkpoint.size, index, hash::leaf(bytes), &mut siblings)?;
    ensure(siblings.next().is_none(), "trailing inclusion hashes")?;
    ensure(root == checkpoint.root, "inclusion root mismatch")
}

pub fn verify_consistency(
    old: &Checkpoint,
    new: &Checkpoint,
    proof: &ConsistencyProof,
) -> Result<()> {
    ensure(old.size <= new.size, "checkpoint rollback")?;
    if old.size == new.size {
        ensure(
            proof.old_frontier.is_empty() && proof.suffix.is_empty(),
            "noncanonical equal-size proof",
        )?;
        ensure(
            old.size != 0 || old.root == hash::empty_log(),
            "invalid empty root",
        )?;
        return ensure(old == new, "equal-size checkpoint mismatch");
    }
    ensure(proof.suffix.len() <= 128, "oversized suffix")?;
    let mut frontier = Frontier::from_hashes(old.size, &proof.old_frontier)?;
    ensure(frontier.checkpoint() == *old, "old checkpoint mismatch")?;
    let mut start = old.size;
    let mut nodes = proof.suffix.iter();
    while start < new.size {
        let height = next_height(start, new.size);
        let node = nodes.next().ok_or(Error("truncated suffix"))?;
        frontier.append_subtree(height, *node)?;
        start += 1u64 << height;
    }
    ensure(nodes.next().is_none(), "trailing suffix hashes")?;
    ensure(frontier.checkpoint() == *new, "new checkpoint mismatch")
}
