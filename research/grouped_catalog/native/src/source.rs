use crate::{DigestBytes, source_leaf_digest};
use crate::object_arena::ObjectArena;
use sha2::{Digest, Sha256};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SourceError { SizeOverflow, UnknownCheckpoint, InvalidRange, InvalidPosition }

/// The caller separately authenticates the source log identity and this pair.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SourceCheckpoint { pub count: usize, pub root: DigestBytes }

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct SourceAppendWork {
    pub leaf_hash_bytes: usize,
    pub retained_nodes: usize,
    pub parent_hashes: usize,
    pub root_fold_hashes: usize,
    pub descriptor_bytes_bound: usize,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct SourceProofWork {
    pub recursive_steps: usize,
    pub node_reads: usize,
    pub fold_hashes: usize,
    pub nonperfect_ranges: usize,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct GeneratedSourceProof { pub hashes: Vec<DigestBytes>, pub work: SourceProofWork }

pub(crate) fn source_branch(left: DigestBytes, right: DigestBytes) -> DigestBytes {
    let mut hash = Sha256::new();
    hash.update([1]);
    hash.update(left);
    hash.update(right);
    hash.finalize().into()
}

fn empty_root() -> DigestBytes { Sha256::digest([]).into() }

/// RFC binary Merkle roots and ordinary inclusion/consistency proofs, with
/// SHA-256. Retains completed subtree digests in segmented arenas, no payloads.
/// This standard source tree is not the semantic index or an authenticator.
#[derive(Default)]
pub struct SourceArchive { count: usize, nodes: Vec<ObjectArena<DigestBytes>> }

impl SourceArchive {
    pub fn new() -> Self { Self::default() }
    pub fn len(&self) -> usize { self.count }
    pub fn is_empty(&self) -> bool { self.count == 0 }
    pub fn retained_nodes(&self) -> usize { self.nodes.iter().map(ObjectArena::len).sum() }
    pub fn heap_bytes(&self) -> usize {
        self.nodes.capacity() * std::mem::size_of::<ObjectArena<DigestBytes>>()
            + self.nodes.iter().map(ObjectArena::allocated_heap_bytes).sum::<usize>()
    }

    pub fn append(&mut self, leaf_input: &[u8]) -> Result<(SourceCheckpoint, SourceAppendWork), SourceError> {
        self.count.checked_add(1).ok_or(SourceError::SizeOverflow)?;
        let bytes = leaf_input.len().checked_add(1).ok_or(SourceError::SizeOverflow)?;
        let (checkpoint, mut work) = self.append_digest(source_leaf_digest(leaf_input))?;
        work.leaf_hash_bytes = bytes;
        Ok((checkpoint, work))
    }

    pub(crate) fn append_digest(&mut self, mut digest: DigestBytes) -> Result<(SourceCheckpoint, SourceAppendWork), SourceError> {
        let count = self.count.checked_add(1).ok_or(SourceError::SizeOverflow)?;
        let wanted = count.ilog2() as usize + 1;
        let mut work = SourceAppendWork::default();
        if self.nodes.len() < wanted {
            let moved = if self.nodes.capacity() < wanted { self.nodes.len() } else { 0 };
            work.descriptor_bytes_bound = (moved + wanted - self.nodes.len()) * std::mem::size_of::<ObjectArena<DigestBytes>>();
            self.nodes.resize_with(wanted, ObjectArena::default);
        }
        self.nodes[0].push(digest);
        work.retained_nodes += 1;
        for height in 1..=count.trailing_zeros() as usize {
            let children = &self.nodes[height - 1];
            let left = children[children.len() - 2];
            digest = source_branch(left, digest);
            self.nodes[height].push(digest);
            work.parent_hashes += 1;
            work.retained_nodes += 1;
        }
        self.count = count;
        let mut query = SourceProofWork::default();
        let root = self.range_root(0, count, &mut query);
        work.root_fold_hashes = query.fold_hashes;
        Ok((SourceCheckpoint { count, root }, work))
    }

    // Only called on aligned RFC subtrees/prefixes. Iterate set bits, so a
    // complete power-of-two subtree lookup costs one node read, at any height.
    fn range_root(&self, start: usize, size: usize, work: &mut SourceProofWork) -> DigestBytes {
        if size == 0 { return empty_root(); }
        assert!(start.checked_add(size).is_some_and(|end| end <= self.count));
        work.nonperfect_ranges += usize::from(!size.is_power_of_two());
        let mut remaining = size;
        let mut end = start + size;
        let mut result = None;
        while remaining != 0 {
            let height = remaining.trailing_zeros();
            let width = 1usize << height;
            end -= width;
            assert_eq!(end % width, 0);
            let digest = self.nodes[height as usize][end >> height];
            work.node_reads += 1;
            result = Some(match result {
                None => digest,
                Some(right) => { work.fold_hashes += 1; source_branch(digest, right) }
            });
            remaining -= width;
        }
        result.unwrap()
    }

    pub fn checkpoint(&self, count: usize) -> Result<SourceCheckpoint, SourceError> {
        if count > self.count { return Err(SourceError::UnknownCheckpoint); }
        Ok(SourceCheckpoint { count, root: self.range_root(0, count, &mut SourceProofWork::default()) })
    }

    fn inclusion(&self, start: usize, size: usize, position: usize, output: &mut GeneratedSourceProof) {
        output.work.recursive_steps += 1;
        if size == 1 { return; }
        let split = 1usize << (size - 1).ilog2();
        let sibling = if position < split {
            self.inclusion(start, split, position, output);
            self.range_root(start + split, size - split, &mut output.work)
        } else {
            self.inclusion(start + split, size - split, position - split, output);
            self.range_root(start, split, &mut output.work)
        };
        output.hashes.push(sibling);
    }

    pub fn prove_inclusion(&self, count: usize, position: usize) -> Result<GeneratedSourceProof, SourceError> {
        if count > self.count { return Err(SourceError::UnknownCheckpoint); }
        if position >= count { return Err(SourceError::InvalidPosition); }
        let mut output = GeneratedSourceProof::default();
        self.inclusion(0, count, position, &mut output);
        Ok(output)
    }

    fn consistency(&self, start: usize, old: usize, new: usize, known: bool, output: &mut GeneratedSourceProof) {
        output.work.recursive_steps += 1;
        if old == new {
            if !known { output.hashes.push(self.range_root(start, new, &mut output.work)); }
            return;
        }
        let split = 1usize << (new - 1).ilog2();
        let sibling = if old <= split {
            self.consistency(start, old, split, known, output);
            self.range_root(start + split, new - split, &mut output.work)
        } else {
            self.consistency(start + split, old - split, new - split, false, output);
            self.range_root(start, split, &mut output.work)
        };
        output.hashes.push(sibling);
    }

    pub fn prove_consistency(&self, old: usize, new: usize) -> Result<GeneratedSourceProof, SourceError> {
        if new > self.count { return Err(SourceError::UnknownCheckpoint); }
        if old > new { return Err(SourceError::InvalidRange); }
        let mut output = GeneratedSourceProof::default();
        if old != 0 && old != new { self.consistency(0, old, new, true, &mut output); }
        Ok(output)
    }
}

/// Verifies the RFC inclusion path for the supplied leaf digest and size/root.
/// The caller authenticates the checkpoint and hashes the exact source input.
pub fn verify_source_inclusion(checkpoint: &SourceCheckpoint, position: usize, leaf: &DigestBytes,
    proof: &[DigestBytes]) -> bool {
    if position >= checkpoint.count || proof.len() > usize::BITS as usize { return false; }
    let mut first = position;
    let mut last = checkpoint.count - 1;
    let mut digest = *leaf;
    for &sibling in proof {
        if last == 0 { return false; }
        if first & 1 != 0 || first == last {
            digest = source_branch(sibling, digest);
            while first != 0 && first & 1 == 0 { first >>= 1; last >>= 1; }
        } else { digest = source_branch(digest, sibling); }
        first >>= 1;
        last >>= 1;
    }
    last == 0 && digest == checkpoint.root
}

/// Verifies source chronology, not source-to-index correspondence. The empty
/// prefix and equal-size cases have canonical empty proofs.
pub fn verify_source_consistency(old: &SourceCheckpoint, new: &SourceCheckpoint, proof: &[DigestBytes]) -> bool {
    if old.count > new.count || proof.len() > usize::BITS as usize + 1 { return false; }
    if old.count == 0 {
        return proof.is_empty() && old.root == empty_root() && (new.count != 0 || new.root == empty_root());
    }
    if old.count == new.count { return proof.is_empty() && old.root == new.root; }
    if proof.is_empty() { return false; }
    let mut first = old.count - 1;
    let mut last = new.count - 1;
    while first & 1 != 0 { first >>= 1; last >>= 1; }
    let mut cursor = 0;
    let mut old_hash = if first == 0 { old.root } else { cursor = 1; proof[0] };
    let mut new_hash = old_hash;
    for &sibling in &proof[cursor..] {
        if last == 0 { return false; }
        if first & 1 != 0 || first == last {
            old_hash = source_branch(sibling, old_hash);
            new_hash = source_branch(sibling, new_hash);
            while first != 0 && first & 1 == 0 { first >>= 1; last >>= 1; }
        } else { new_hash = source_branch(new_hash, sibling); }
        first >>= 1;
        last >>= 1;
    }
    last == 0 && old_hash == old.root && new_hash == new.root
}

#[cfg(test)]
#[path = "source_tests.rs"]
mod tests;
