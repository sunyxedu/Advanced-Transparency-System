//! Source-chain and set-exclusion relation under a fully audited interval root.
//! Canonical chain heads and injective set semantics require independent source
//! replay. These hash equations alone do not certify either semantic invariant.
use sha2::{Digest, Sha256};
use crate::{Event, Hash, Interval, Occurrence, PackedSetOpening, PackedSetRoot,
    verify_packed_set_slot};

const PROFILE_DOMAIN: &[u8] = b"ats-set-chain/profile/v1\0";
const EMPTY_DOMAIN: &[u8] = b"ats-set-chain/empty/v1\0";
const STEP_DOMAIN: &[u8] = b"ats-set-chain/step/v1\0";
const LEAF_DOMAIN: &[u8] = b"ats-set-chain/leaf/v1\0";
pub(crate) const BRANCH_DOMAIN: &[u8] = b"ats-set-chain/branch/v1\0";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SetChainContext { binding: Hash }
impl SetChainContext {
    /// Pins 256-bit set blocks and the base-zero delayed-cover profile.
    /// One setup hash; this is not a security-parameter instantiation.
    pub fn new(log_context: Hash) -> Self {
        let mut h = Sha256::new(); h.update(PROFILE_DOMAIN); h.update(log_context);
        h.update(256u16.to_be_bytes()); h.update([0u8]);
        Self { binding: h.finalize().into() }
    }
    pub fn binding(self) -> Hash { self.binding }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SetChainHead { pub position: usize, pub count: usize, pub hash: Hash }
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SetChainLeaf { pub position: usize, pub event: Event, pub count: usize, pub chain: Hash }
impl SetChainLeaf {
    /// The supplied previous head must be the canonical head for this same key
    /// in this context. Shape checks cannot establish that source invariant.
    /// Exactly one step hash, plus one empty-head hash for a new key.
    pub fn next(context: SetChainContext, position: usize, event: Event,
        previous: Option<SetChainHead>) -> Option<Self>
    {
        position.checked_add(1)?;
        let (count, before) = match previous {
            Some(head) => {
                if head.position >= position || head.count == 0
                    || head.count > head.position.checked_add(1)? { return None; }
                (head.count.checked_add(1)?, head.hash)
            }
            None => {
                let mut h = Sha256::new(); h.update(EMPTY_DOMAIN); h.update(context.binding); h.update(event.key);
                (1, h.finalize().into())
            }
        };
        let mut h = Sha256::new(); h.update(STEP_DOMAIN); h.update(context.binding); h.update(event.key);
        h.update((count as u64).to_be_bytes()); h.update(before);
        h.update((position as u64).to_be_bytes()); h.update(event.record);
        Some(Self { position, event, count, chain: h.finalize().into() })
    }
    pub fn summary(self) -> SetChainHead { SetChainHead { position: self.position, count: self.count, hash: self.chain } }
    pub fn hash(self, context: SetChainContext) -> Option<Hash> {
        if self.count == 0 || self.count > self.position.checked_add(1)? { return None; }
        let mut h = Sha256::new(); h.update(LEAF_DOMAIN); h.update(context.binding);
        h.update((self.position as u64).to_be_bytes()); h.update(self.event.key); h.update(self.event.record);
        h.update((self.count as u64).to_be_bytes()); h.update(self.chain); Some(h.finalize().into())
    }
}

/// Private typed intermediate permits two bounded hash steps without accepting
/// a caller's unrelated prehashed set commitment.
#[derive(Clone, Copy, Debug)]
pub(crate) struct SetChainBranchDigest { binding: Hash, interval: Interval, set: Hash }
impl SetChainBranchDigest {
    pub(crate) fn new(context: SetChainContext, interval: Interval, set: PackedSetRoot) -> Option<Self> {
        let end = interval.end()?;
        if interval.height == 0 || set.distinct > end - interval.start { return None; }
        Some(Self { binding: context.binding, interval, set: set.commitment(&context.binding)? })
    }
    pub(crate) fn finish(self, children: [Hash; 2]) -> Hash {
        let mut h = Sha256::new(); h.update(BRANCH_DOMAIN); h.update(self.binding);
        h.update((self.interval.start as u64).to_be_bytes()); h.update((self.interval.height as u64).to_be_bytes());
        h.update(self.set); h.update(children[0]); h.update(children[1]); h.finalize().into()
    }
}
pub fn set_chain_branch(context: SetChainContext, interval: Interval, set: PackedSetRoot, children: [Hash; 2]) -> Option<Hash> {
    Some(SetChainBranchDigest::new(context, interval, set)?.finish(children))
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SetChainStep { pub set: PackedSetRoot, pub sibling: Hash }
pub fn verify_set_chain_path(context: SetChainContext, mut interval: Interval, ancestor: Interval,
    mut root: Hash, path: &[SetChainStep]) -> Option<Hash>
{
    if !ancestor.contains(interval) || path.len() != (ancestor.height - interval.height) as usize { return None; }
    for step in path {
        let height = interval.height.checked_add(1)?;
        let size = 1usize.checked_shl(height)?;
        let parent = Interval { start: interval.start & !(size - 1), height };
        let children = if interval.start == parent.start { [root, step.sibling] } else { [step.sibling, root] };
        root = set_chain_branch(context, parent, step.set, children)?; interval = parent;
    }
    (interval == ancestor).then_some(root)
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SetChainSourceProof { pub leaf: SetChainLeaf, pub path: Vec<SetChainStep> }
pub fn verify_set_chain_source(context: SetChainContext, interval: Interval, root: Hash,
    proof: &SetChainSourceProof) -> Option<SetChainLeaf>
{
    let leaf = proof.leaf;
    (verify_set_chain_path(context, Interval { start: leaf.position, height: 0 }, interval,
        leaf.hash(context)?, &proof.path)? == root).then_some(leaf)
}

/// Checks complete ordered values up to an already authenticated anchor.
/// Establishing that the anchor is latest additionally needs suffix exclusion.
/// O(values.len()) hashes, constant extra words, no history allocation.
pub fn verify_set_chain_values(context: SetChainContext, key: &Hash, anchor: SetChainLeaf,
    values: &[Occurrence]) -> bool
{
    if anchor.event.key != *key || anchor.count != values.len() || values.is_empty() { return false; }
    let mut last = None;
    for value in values {
        let Some(leaf) = SetChainLeaf::next(context, value.position, Event { key: *key, record: value.record },
            last.map(|previous: SetChainLeaf| previous.summary())) else { return false; };
        last = Some(leaf);
    }
    last == Some(anchor)
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SetChainOwner { pub source: SetChainSourceProof, pub slot: PackedSetOpening }
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SetChainExclusion {
    Leaf(SetChainLeaf),
    Branch { set: PackedSetRoot, children: [Hash; 2], query: PackedSetOpening, owner: Option<SetChainOwner> },
}
/// Exact absence only under an independently audited root. An occupied query
/// slot requires a different, authenticated source key inside this SAME interval.
pub fn verify_set_chain_exclusion(context: SetChainContext, interval: Interval, root: Hash,
    key: &Hash, proof: &SetChainExclusion) -> bool
{
    checked_exclusion_root(context, interval, key, proof) == Some(root)
}
pub(crate) fn checked_exclusion_root(context: SetChainContext, interval: Interval,
    key: &Hash, proof: &SetChainExclusion) -> Option<Hash>
{
    match proof {
        SetChainExclusion::Leaf(leaf) => {
            if interval.height != 0 || interval.start != leaf.position || leaf.event.key == *key { return None; }
            interval.end()?; leaf.hash(context)
        }
        SetChainExclusion::Branch { set, children, query, owner } => {
            let root = set_chain_branch(context, interval, *set, *children)?;
            let slot = verify_packed_set_slot(*set, key, query)?;
            if !slot.occupied { return owner.is_none().then_some(root); }
            let owner = owner.as_ref()?;
            let leaf = verify_set_chain_source(context, interval, root, &owner.source)?;
            (leaf.event.key != *key && verify_packed_set_slot(*set, &leaf.event.key, &owner.slot) == Some(slot)).then_some(root)
        }
    }
}

#[cfg(test)]
#[path = "set_chain_protocol_tests.rs"]
mod tests;
