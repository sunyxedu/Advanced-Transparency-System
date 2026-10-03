//! Sorted global-head snapshots and payload bindings for local SetChain stages.
//! Roots must be independently authenticated AND semantically replayed from the
//! source. These primitives do not establish snapshot completeness or latestness
//! from arbitrary roots, or implement an epoch/raw/certified log.
use std::{cmp::Ordering, mem::size_of};
use sha2::{Digest, Sha256};
use crate::{Event, Hash, Interval, Occurrence, SegmentWork, SetChainContext, SetChainLeaf,
    verify_set_chain_values};
use crate::node_slots::NodeSlots;
use crate::segments::Segments;

const EMPTY_DOMAIN: &[u8] = b"ats-head-snapshot/empty/v1\0";
const NODE_DOMAIN: &[u8] = b"ats-head-snapshot/node/v1\0";
const ROOT_DOMAIN: &[u8] = b"ats-head-snapshot/root/v1\0";
const STAGE_DOMAIN: &[u8] = b"ats-head-snapshot/stage/v1\0";
const GLOBAL_LEAF_BYTES: usize = b"ats-set-chain/leaf/v1\0".len() + 144;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HeadSnapshotError { InvalidShape, InvalidRow, Order, OutsideRows, Incomplete, SizeOverflow, Allocation, Invariant, Failed }
type Result<T> = std::result::Result<T, HeadSnapshotError>;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct HeadSnapshotHashWork {
    pub global_leaves: usize, pub branches: usize, pub empty: usize, pub descriptors: usize,
}
impl HeadSnapshotHashWork {
    pub fn hashes(self) -> usize { self.global_leaves + self.branches + self.empty + self.descriptors }
    pub fn hashed_bytes(self) -> u128 {
        self.global_leaves as u128 * GLOBAL_LEAF_BYTES as u128
            + self.branches as u128 * (NODE_DOMAIN.len() + 96) as u128
            + self.empty as u128 * (EMPTY_DOMAIN.len() + 32) as u128
            + self.descriptors as u128 * (ROOT_DOMAIN.len() + 80) as u128
    }
    pub fn sha256_compressions(self) -> u128 {
        self.global_leaves as u128 * (GLOBAL_LEAF_BYTES as u128 + 9).div_ceil(64)
            + self.branches as u128 * (NODE_DOMAIN.len() as u128 + 96 + 9).div_ceil(64)
            + self.empty as u128 * (EMPTY_DOMAIN.len() as u128 + 32 + 9).div_ceil(64)
            + self.descriptors as u128 * (ROOT_DOMAIN.len() as u128 + 80 + 9).div_ceil(64)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HeadSnapshotRoot { pub cut: usize, pub distinct: usize, pub hash: Hash }
fn valid_shape(cut: usize, distinct: usize) -> bool { distinct <= cut && (cut == 0) == (distinct == 0) }

fn empty(context: SetChainContext, work: &mut HeadSnapshotHashWork) -> Hash {
    work.empty += 1; let mut h = Sha256::new(); h.update(EMPTY_DOMAIN); h.update(context.binding()); h.finalize().into()
}
fn branch(context: SetChainContext, left: Hash, right: Hash, work: &mut HeadSnapshotHashWork) -> Hash {
    work.branches += 1; let mut h = Sha256::new(); h.update(NODE_DOMAIN); h.update(context.binding());
    h.update(left); h.update(right); h.finalize().into()
}
fn descriptor(context: SetChainContext, cut: usize, distinct: usize, tree: Hash,
    work: &mut HeadSnapshotHashWork) -> HeadSnapshotRoot
{
    work.descriptors += 1; let mut h = Sha256::new(); h.update(ROOT_DOMAIN); h.update(context.binding());
    h.update((cut as u64).to_be_bytes()); h.update((distinct as u64).to_be_bytes()); h.update(tree);
    HeadSnapshotRoot { cut, distinct, hash: h.finalize().into() }
}
fn leaf(context: SetChainContext, cut: usize, head: SetChainLeaf, work: &mut HeadSnapshotHashWork) -> Option<Hash> {
    if head.position >= cut { return None; }
    let result = head.hash(context)?; work.global_leaves += 1; Some(result)
}
fn compare(a: &Hash, b: &Hash, comparisons: &mut usize, bytes: &mut usize) -> Ordering {
    *comparisons += 1;
    for (&x, &y) in a.iter().zip(b) { *bytes += 1; if x != y { return x.cmp(&y); } }
    Ordering::Equal
}
fn split(length: usize) -> usize {
    debug_assert!(length > 1);
    let power = 1usize << (usize::BITS - 1 - length.leading_zeros());
    if power == length { power / 2 } else { power }
}
fn path_shape(mut length: usize, mut rank: usize) -> Option<(u32, usize)> {
    if rank >= length { return None; }
    let (mut depth, mut right) = (0, 0usize);
    while length > 1 {
        let left = split(length);
        if rank < left { length = left; }
        else { right |= 1usize.checked_shl(depth)?; rank -= left; length -= left; }
        depth += 1;
    }
    Some((depth, right))
}

/// Two setup hashes. A different stage start has a different local chain domain.
pub fn set_chain_stage_context(global: SetChainContext, base: usize) -> SetChainContext {
    let mut h = Sha256::new(); h.update(STAGE_DOMAIN); h.update(global.binding()); h.update((base as u64).to_be_bytes());
    SetChainContext::new(h.finalize().into())
}
/// One global leaf hash. The caller must derive this head from canonical source
/// history; a local Event commits to the head but does not establish its meaning.
pub fn set_chain_stage_event(global: SetChainContext, head: SetChainLeaf) -> Option<Event> {
    Some(Event { key: head.event.key, record: head.hash(global)? })
}
/// Opens the payload of an ALREADY authenticated local leaf. No local gap/source
/// proof is verified here. A successful shape/binding check uses one leaf hash.
pub fn verify_set_chain_stage_head(global: SetChainContext, base: usize, local: SetChainLeaf, head: SetChainLeaf) -> bool {
    if local.event.key != head.event.key || base.checked_add(local.position) != Some(head.position)
        || local.count == 0 || local.position.checked_add(1).is_none_or(|n| local.count > n)
        || head.count.checked_sub(local.count).is_none_or(|before| before > base) { return false; }
    head.hash(global) == Some(local.event.record)
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HeadSnapshotOpening { pub rank: usize, pub head: SetChainLeaf, pub siblings: Vec<Hash> }
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum HeadSnapshotProof {
    Empty,
    Present(HeadSnapshotOpening),
    Absent { before: Option<HeadSnapshotOpening>, after: Option<HeadSnapshotOpening> },
}
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct HeadSnapshotQueryWork {
    pub key_comparisons: usize, pub key_bytes: usize, pub rows_read: usize, pub nodes_read: usize,
    pub source_reads: usize,
    pub path_steps: usize, pub perfect_pieces: usize, pub sibling_swaps: usize,
    pub openings: usize, pub allocations: usize, pub capacity_bytes: usize, pub hashes: HeadSnapshotHashWork,
}

fn verify_opening(context: SetChainContext, root: HeadSnapshotRoot, p: &HeadSnapshotOpening,
    work: &mut HeadSnapshotQueryWork) -> Option<SetChainLeaf>
{
    if p.siblings.len() > usize::BITS as usize { return None; }
    let (depth, directions) = path_shape(root.distinct, p.rank)?;
    work.path_steps += depth as usize;
    if p.siblings.len() != depth as usize { return None; }
    let mut hash = leaf(context, root.cut, p.head, &mut work.hashes)?;
    work.rows_read += 1; work.openings += 1;
    for (offset, &sibling) in p.siblings.iter().enumerate() {
        hash = if (directions >> (depth as usize - 1 - offset)) & 1 == 0 {
            branch(context, hash, sibling, &mut work.hashes)
        } else { branch(context, sibling, hash, &mut work.hashes) };
    }
    (descriptor(context, root.cut, root.distinct, hash, &mut work.hashes) == root).then_some(p.head)
}
pub fn verify_head_snapshot_with_work(context: SetChainContext, root: HeadSnapshotRoot, key: &Hash,
    proof: &HeadSnapshotProof) -> (Option<Option<SetChainLeaf>>, HeadSnapshotQueryWork)
{
    let mut work = HeadSnapshotQueryWork::default();
    let result = (|| {
        if !valid_shape(root.cut, root.distinct) { return None; }
        match proof {
            HeadSnapshotProof::Empty => {
                if root.distinct != 0 { return None; }
                let tree = empty(context, &mut work.hashes);
                (descriptor(context, 0, 0, tree, &mut work.hashes) == root).then_some(None)
            }
            HeadSnapshotProof::Present(p) => {
                if compare(&p.head.event.key, key, &mut work.key_comparisons, &mut work.key_bytes) != Ordering::Equal { return None; }
                Some(Some(verify_opening(context, root, p, &mut work)?))
            }
            HeadSnapshotProof::Absent { before, after } => {
                if root.distinct == 0 { return None; }
                match (before, after) {
                    (None, Some(a)) if a.rank == 0 => {},
                    (Some(b), None) if b.rank.checked_add(1) == Some(root.distinct) => {},
                    (Some(b), Some(a)) if b.rank.checked_add(1) == Some(a.rank) => {},
                    _ => return None,
                }
                if let Some(p) = before {
                    if compare(&p.head.event.key, key, &mut work.key_comparisons, &mut work.key_bytes) != Ordering::Less { return None; }
                    verify_opening(context, root, p, &mut work)?;
                }
                if let Some(p) = after {
                    if compare(key, &p.head.event.key, &mut work.key_comparisons, &mut work.key_bytes) != Ordering::Less { return None; }
                    verify_opening(context, root, p, &mut work)?;
                }
                Some(None)
            }
        }
    })();
    (result, work)
}
/// Some(None) is absence, Some(Some(head)) is presence, None rejects. Complete
/// source semantics and authentication of the supplied root are prerequisites.
pub fn verify_head_snapshot(context: SetChainContext, root: HeadSnapshotRoot, key: &Hash,
    proof: &HeadSnapshotProof) -> Option<Option<SetChainLeaf>>
{
    verify_head_snapshot_with_work(context, root, key, proof).0
}
pub fn verify_head_snapshot_history(context: SetChainContext, root: HeadSnapshotRoot, key: &Hash,
    proof: &HeadSnapshotProof, values: &[Occurrence]) -> bool
{
    match verify_head_snapshot(context, root, key, proof) {
        Some(Some(head)) => verify_set_chain_values(context, key, head, values),
        Some(None) => values.is_empty(), None => false,
    }
}
pub fn verify_head_snapshot_suffix_absence(context: SetChainContext, root: HeadSnapshotRoot, key: &Hash,
    start: usize, proof: &HeadSnapshotProof) -> bool
{
    start <= root.cut && verify_head_snapshot(context, root, key, proof)
        .is_some_and(|head| head.is_none_or(|head| head.position < start))
}

#[path = "head_snapshot_build.rs"]
mod build;
pub use build::{HeadSnapshotBuilder, HeadSnapshotBuildWork, HeadSnapshotMode, HeadSnapshotProduct, HeadSnapshotMemory};

#[path = "head_snapshot_store.rs"]
mod position_store;
pub use position_store::{HeadSnapshotStore, HeadSnapshotStoreWork, HeadSnapshotStoreMemory};

#[derive(Debug)]
pub struct HeadSnapshot {
    context: SetChainContext, root: HeadSnapshotRoot,
    rows: Segments<SetChainLeaf>, nodes: NodeSlots<Hash>,
}
impl HeadSnapshot {
    pub fn root(&self) -> HeadSnapshotRoot { self.root }
    pub fn memory(&self) -> HeadSnapshotMemory {
        HeadSnapshotMemory { rows: self.rows.len(), perfect_nodes: self.rows.len() - self.rows.len().count_ones() as usize,
            row_heap_bytes: self.rows.heap_bytes(), node_heap_bytes: self.nodes.heap_bytes(),
            frontier_heap_bytes: 0, header_bytes: size_of::<Self>() }
    }
    fn perfect(&self, interval: Interval, work: &mut HeadSnapshotQueryWork) -> Result<Hash> {
        if interval.end().is_none_or(|end| end > self.root.distinct) { return Err(HeadSnapshotError::Invariant); }
        work.perfect_pieces += 1;
        if interval.height == 0 {
            let head = *self.rows.get(interval.start).ok_or(HeadSnapshotError::Invariant)?; work.rows_read += 1;
            leaf(self.context, self.root.cut, head, &mut work.hashes).ok_or(HeadSnapshotError::Invariant)
        } else {
            work.nodes_read += 1; self.nodes.get(interval).copied().ok_or(HeadSnapshotError::Invariant)
        }
    }
    fn subtree(&self, start: usize, length: usize, work: &mut HeadSnapshotQueryWork) -> Result<Hash> {
        if length.is_power_of_two() { return self.perfect(Interval { start, height: length.trailing_zeros() }, work); }
        if length == 0 { return Err(HeadSnapshotError::Invariant); }
        let left_len = split(length);
        let left = self.perfect(Interval { start, height: left_len.trailing_zeros() }, work)?;
        let right = self.subtree(start.checked_add(left_len).ok_or(HeadSnapshotError::SizeOverflow)?, length - left_len, work)?;
        Ok(branch(self.context, left, right, &mut work.hashes))
    }
    fn opening(&self, rank: usize, work: &mut HeadSnapshotQueryWork) -> Result<HeadSnapshotOpening> {
        let head = *self.rows.get(rank).ok_or(HeadSnapshotError::OutsideRows)?; work.rows_read += 1;
        let capacity = (usize::BITS - self.root.distinct.saturating_sub(1).leading_zeros()) as usize;
        let mut siblings = Vec::new(); siblings.try_reserve_exact(capacity).map_err(|_| HeadSnapshotError::Allocation)?;
        work.allocations += usize::from(capacity > 0); work.capacity_bytes += siblings.capacity() * size_of::<Hash>();
        let (mut start, mut length) = (0, self.root.distinct);
        while length > 1 {
            let left_len = split(length); let middle = start + left_len;
            work.path_steps += 1;
            if rank < middle { siblings.push(self.subtree(middle, length - left_len, work)?); length = left_len; }
            else { siblings.push(self.subtree(start, left_len, work)?); start = middle; length -= left_len; }
        }
        work.sibling_swaps += siblings.len() / 2; siblings.reverse(); work.openings += 1;
        Ok(HeadSnapshotOpening { rank, head, siblings })
    }
    /// O(log D) key comparisons and reconstruction, plus output. At most one
    /// non-perfect sibling per opening needs folding. Every read/hash is charged.
    pub fn query(&self, key: &Hash) -> Result<(HeadSnapshotProof, HeadSnapshotQueryWork)> {
        let mut work = HeadSnapshotQueryWork::default();
        if self.root.distinct == 0 { return Ok((HeadSnapshotProof::Empty, work)); }
        let (mut lo, mut hi) = (0, self.root.distinct);
        while lo < hi {
            let mid = lo + (hi - lo) / 2; work.rows_read += 1;
            if compare(&self.rows[mid].event.key, key, &mut work.key_comparisons, &mut work.key_bytes) == Ordering::Less { lo = mid + 1; }
            else { hi = mid; }
        }
        if lo < self.root.distinct {
            work.rows_read += 1;
            if compare(&self.rows[lo].event.key, key, &mut work.key_comparisons, &mut work.key_bytes) == Ordering::Equal {
                return Ok((HeadSnapshotProof::Present(self.opening(lo, &mut work)?), work));
            }
        }
        let before = if lo == 0 { None } else { Some(self.opening(lo - 1, &mut work)?) };
        let after = if lo == self.root.distinct { None } else { Some(self.opening(lo, &mut work)?) };
        Ok((HeadSnapshotProof::Absent { before, after }, work))
    }
}

#[cfg(test)]
#[path = "head_snapshot_tests.rs"]
mod tests;
