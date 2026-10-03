//! Detached age/gap queries under an original source-authenticated, fully
//! semantically audited checkpoint. No archive, scheduler or certificates here.
use crate::{Checkpoint, Hash, Interval, Occurrence, PackedSetRoot, SetChainContext,
    SetChainExclusion, SetChainLeaf, SetChainSourceProof, SetReadyRange,
    set_chain_anchor_interval, set_chain_branch, verify_set_chain_path, verify_set_chain_values};
use crate::protocol::{checkpoint_from_fold, empty_fold, fold_peak};
use crate::set_chain_protocol::checked_exclusion_root;

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SetGapSibling { Earlier(Hash), Later(SetChainExclusion) }
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SetGapStep { pub set: PackedSetRoot, pub sibling: SetGapSibling }
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SetGapAnchor { pub leaf: SetChainLeaf, pub path: Vec<SetGapStep> }
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SetGapProof { pub prefix: Hash, pub anchor: Option<SetGapAnchor>, pub later: Vec<SetChainExclusion> }

fn checked_anchor(context: SetChainContext, count: usize, key: &Hash, proof: &SetGapAnchor) -> Option<(Interval, Hash)> {
    let leaf = proof.leaf;
    if leaf.event.key != *key { return None; }
    let target = set_chain_anchor_interval(count, leaf.position)?;
    if proof.path.len() != target.height as usize { return None; }
    let mut interval = Interval { start: leaf.position, height: 0 }; let mut root = leaf.hash(context)?;
    for step in &proof.path {
        let height = interval.height.checked_add(1)?; let size = 1usize.checked_shl(height)?;
        let parent = Interval { start: interval.start & !(size - 1), height };
        let (left, right) = parent.children()?;
        let children = match (&step.sibling, interval == right) {
            (SetGapSibling::Earlier(before), true) => [*before, root],
            (SetGapSibling::Later(proof), false) if interval == left =>
                [root, checked_exclusion_root(context, right, key, proof)?],
            _ => return None,
        };
        root = set_chain_branch(context, parent, step.set, children)?; interval = parent;
    }
    (interval == target).then_some((target, root))
}

/// Some(None) proves absence; Some(Some(leaf)) proves the latest occurrence;
/// None rejects. Client work/objects O(log^2(g+2)), g=count-position-1 or count
/// for absence, with hash/address widths and endpoint authentication separate.
/// This bound does not include producer dictionary/posting anchor lookup.
pub fn verify_set_chain_gap_latest(context: SetChainContext, cp: Checkpoint, key: &Hash,
    proof: &SetGapProof) -> Option<Option<SetChainLeaf>>
{
    let binding = context.binding(); let mut folded = proof.prefix;
    let (start, next, answer) = if let Some(anchor) = &proof.anchor {
        let (interval, root) = checked_anchor(context, cp.count, key, anchor)?;
        folded = fold_peak(&binding, interval, folded, root);
        (interval.start, interval.end()?, Some(anchor.leaf))
    } else { (0, 0, None) };
    if start == 0 && proof.prefix != empty_fold(&binding) { return None; }
    let mut later = proof.later.iter();
    for interval in SetReadyRange::new(next, cp.count, cp.count)? {
        let root = checked_exclusion_root(context, interval, key, later.next()?)?;
        folded = fold_peak(&binding, interval, folded, root);
    }
    if later.next().is_some() || checkpoint_from_fold(&binding, cp.count, folded) != cp { return None; }
    Some(answer)
}
pub fn verify_set_chain_gap_history(context: SetChainContext, cp: Checkpoint, key: &Hash,
    proof: &SetGapProof, values: &[Occurrence]) -> bool
{
    match verify_set_chain_gap_latest(context, cp, key, proof) {
        Some(Some(anchor)) => verify_set_chain_values(context, key, anchor, values),
        Some(None) => values.is_empty(), None => false,
    }
}
/// No occurrence at or after start in the original checkpoint. The start=count
/// empty suffix is valid; larger thresholds are not a query of this checkpoint.
pub fn verify_set_chain_gap_suffix_absence(context: SetChainContext, cp: Checkpoint, key: &Hash,
    start: usize, proof: &SetGapProof) -> bool
{
    start <= cp.count && verify_set_chain_gap_latest(context, cp, key, proof)
        .is_some_and(|answer| answer.is_none_or(|leaf| leaf.position < start))
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SetOriginalSourceProof { pub prefix: Hash, pub source: SetChainSourceProof, pub later_roots: Vec<Hash> }
/// Original-checkpoint source membership, O(log(g+2)) hash/address objects.
/// Unlike latest, source membership makes no claim about later occurrences.
pub fn verify_set_chain_original_source(context: SetChainContext, cp: Checkpoint, position: usize,
    proof: &SetOriginalSourceProof) -> Option<SetChainLeaf>
{
    if proof.source.leaf.position != position { return None; }
    let interval = set_chain_anchor_interval(cp.count, position)?;
    let root = verify_set_chain_path(context, Interval { start: position, height: 0 }, interval,
        proof.source.leaf.hash(context)?, &proof.source.path)?;
    let binding = context.binding();
    if interval.start == 0 && proof.prefix != empty_fold(&binding) { return None; }
    let mut folded = fold_peak(&binding, interval, proof.prefix, root);
    let mut later = proof.later_roots.iter();
    for other in SetReadyRange::new(interval.end()?, cp.count, cp.count)? {
        folded = fold_peak(&binding, other, folded, *later.next()?);
    }
    if later.next().is_some() || checkpoint_from_fold(&binding, cp.count, folded) != cp { return None; }
    Some(proof.source.leaf)
}

#[cfg(test)]
#[path = "set_chain_gap_tests.rs"]
mod tests;
