use sha2::{Digest, Sha256};
use crate::{Checkpoint, Hash, HeadSnapshotProof, HeadSnapshotRoot, Interval, Occurrence,
    SetChainExclusion, SetChainLeaf, SetReadyRange, set_chain_anchor_interval,
    verify_head_snapshot, verify_set_chain_values};
use crate::protocol::{checkpoint_from_fold, empty_fold, fold_peak};
use crate::set_chain_protocol::checked_exclusion_root;
use super::{CappedBranch, CappedChainContext, CappedSourceProof,
    capped_chain_branch, verify_capped_chain_path};

const ENDPOINT_DOMAIN: &[u8] = b"ats-capped-chain/endpoint/v1\0";

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CappedGapSibling { Earlier(Hash), Later(SetChainExclusion) }
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CappedGapStep { pub branch: CappedBranch, pub sibling: CappedGapSibling }
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CappedGapAnchor { pub leaf: SetChainLeaf, pub path: Vec<CappedGapStep> }
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CappedGapProof { pub prefix: Hash, pub anchor: Option<CappedGapAnchor>, pub later: Vec<SetChainExclusion> }

fn checked_anchor(context: CappedChainContext, count: usize, key: &Hash,
    proof: &CappedGapAnchor) -> Option<(Interval, Hash)>
{
    let leaf = proof.leaf; let target = set_chain_anchor_interval(count, leaf.position)?;
    if proof.path.len() != target.height as usize { return None; }
    let mut interval = Interval { start: leaf.position, height: 0 }; let mut root = leaf.hash(context.chain())?;
    for step in &proof.path {
        let height = interval.height.checked_add(1)?; let size = 1usize.checked_shl(height)?;
        let parent = Interval { start: interval.start & !(size - 1), height };
        let (left, right) = parent.children()?;
        let children = match (&step.sibling, interval == right) {
            (CappedGapSibling::Earlier(before), true) => [*before, root],
            (CappedGapSibling::Later(proof), false) if interval == left =>
                [root, checked_exclusion_root(context.chain(), right, key, proof)?],
            _ => return None,
        };
        root = capped_chain_branch(context, parent, step.branch, children)?; interval = parent;
    }
    (interval == target).then_some((target, root))
}

// The boundary may have ANY key. Callers separately require either a matching
// latest key, or the exact leaf immediately before a specified range start.
fn checked_gap(context: CappedChainContext, cp: Checkpoint, key: &Hash,
    proof: &CappedGapProof) -> Option<Option<SetChainLeaf>>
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
        let root = checked_exclusion_root(context.chain(), interval, key, later.next()?)?;
        folded = fold_peak(&binding, interval, folded, root);
    }
    if later.next().is_some() || checkpoint_from_fold(&binding, cp.count, folded) != cp { return None; }
    Some(answer)
}

/// Chronological checkpoint primitive; unavailable if a required exclusion is
/// Plain. The snapshot composition below guarantees usable exclusion intervals
/// under a canonical audited cap-one source tree.
pub fn verify_capped_gap_latest(context: CappedChainContext, cp: Checkpoint, key: &Hash,
    proof: &CappedGapProof) -> Option<Option<SetChainLeaf>>
{
    if proof.anchor.as_ref().is_some_and(|a| a.leaf.event.key != *key) { return None; }
    checked_gap(context, cp, key, proof)
}

/// Proves no occurrence in [start,cp.count), using an arbitrary-key leaf at
/// start-1 as boundary. Every later sibling/root still excludes the QUERY key.
pub fn verify_capped_range_absence(context: CappedChainContext, cp: Checkpoint, key: &Hash,
    start: usize, proof: &CappedGapProof) -> bool
{
    if start > cp.count { return false; }
    match &proof.anchor {
        Some(anchor) if anchor.leaf.position.checked_add(1) == Some(start) => {},
        None if start == 0 => {},
        _ => return false,
    }
    checked_gap(context, cp, key, proof).is_some()
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CappedOriginalSourceProof { pub prefix: Hash, pub source: CappedSourceProof, pub later_roots: Vec<Hash> }
pub fn verify_capped_original_source(context: CappedChainContext, cp: Checkpoint, position: usize,
    proof: &CappedOriginalSourceProof) -> Option<SetChainLeaf>
{
    if proof.source.leaf.position != position { return None; }
    let interval = set_chain_anchor_interval(cp.count, position)?;
    let root = verify_capped_chain_path(context, Interval { start: position, height: 0 }, interval,
        proof.source.leaf.hash(context.chain())?, &proof.source.path)?;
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

/// Public opening of an authenticated checkpoint's endpoint descriptor. These
/// cardinalities and snapshot heads require independent full source replay.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CappedEndpoint {
    pub chronology: Checkpoint, pub snapshot: HeadSnapshotRoot,
    pub distinct: usize, pub stage_start: usize, pub stage_distinct: usize,
}
impl CappedEndpoint {
    pub fn checkpoint(self, context: CappedChainContext) -> Option<Checkpoint> {
        let t = self.chronology.count; let s = self.snapshot.cut; let d = self.snapshot.distinct;
        let b = self.stage_start; let a = self.stage_distinct;
        if d > s || (d == 0) != (s == 0) { return None; }
        if t == 0 {
            if s != 0 || b != 0 || a != 0 || self.distinct != 0 { return None; }
        } else {
            if s.checked_add(d.max(1)) != Some(b) || b > t || a == 0 || a > b
                || a < d || a - d > b - s || t - b >= a
                || self.distinct < a || self.distinct > t || self.distinct - a > t - b { return None; }
        }
        let mut h = Sha256::new(); h.update(ENDPOINT_DOMAIN); h.update(context.binding());
        h.update((t as u64).to_be_bytes()); h.update(self.chronology.root);
        h.update((self.distinct as u64).to_be_bytes()); h.update((b as u64).to_be_bytes());
        h.update((a as u64).to_be_bytes()); h.update((s as u64).to_be_bytes());
        h.update((d as u64).to_be_bytes()); h.update(self.snapshot.hash);
        Some(Checkpoint { count: t, root: h.finalize().into() })
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CappedClaim {
    Recent(CappedGapProof),
    Snapshot { range: CappedGapProof, head: HeadSnapshotProof },
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CappedQueryProof { pub endpoint: CappedEndpoint, pub claim: CappedClaim }

/// Some(None) is absence; Some(Some(head)) is latest; None rejects. Under an
/// independently authenticated and fully audited endpoint, proof/client work is
/// O(log^2(min(g+2,D+2))) fixed-width objects; g=t-p-1, or t for absence. This
/// omits server snapshot/posting lookup, actual widths and endpoint certificates.
pub fn verify_capped_latest(context: CappedChainContext, cp: Checkpoint, key: &Hash,
    proof: &CappedQueryProof) -> Option<Option<SetChainLeaf>>
{
    let e = proof.endpoint;
    if e.checkpoint(context) != Some(cp) { return None; }
    match &proof.claim {
        CappedClaim::Recent(gap) => {
            let leaf = verify_capped_gap_latest(context, e.chronology, key, gap)??;
            (leaf.position >= e.snapshot.cut).then_some(Some(leaf))
        }
        CappedClaim::Snapshot { range, head } => {
            if !verify_capped_range_absence(context, e.chronology, key, e.snapshot.cut, range) { return None; }
            verify_head_snapshot(context.chain(), e.snapshot, key, head)
        }
    }
}
pub fn verify_capped_history(context: CappedChainContext, cp: Checkpoint, key: &Hash,
    proof: &CappedQueryProof, values: &[Occurrence]) -> bool
{
    match verify_capped_latest(context, cp, key, proof) {
        Some(Some(leaf)) => verify_set_chain_values(context.chain(), key, leaf, values),
        Some(None) => values.is_empty(), None => false,
    }
}
pub fn verify_capped_suffix_absence(context: CappedChainContext, cp: Checkpoint, key: &Hash,
    start: usize, proof: &CappedQueryProof) -> bool
{
    start <= cp.count && verify_capped_latest(context, cp, key, proof)
        .is_some_and(|answer| answer.is_none_or(|leaf| leaf.position < start))
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CappedSourceQuery { pub endpoint: CappedEndpoint, pub source: CappedOriginalSourceProof }
pub fn verify_capped_source(context: CappedChainContext, cp: Checkpoint, position: usize,
    proof: &CappedSourceQuery) -> Option<SetChainLeaf>
{
    if proof.endpoint.checkpoint(context) != Some(cp) { return None; }
    verify_capped_original_source(context, proof.endpoint.chronology, position, &proof.source)
}
