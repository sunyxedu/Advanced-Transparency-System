//! Chronological preservation only. Both wrapped endpoints still need canonical
//! source/snapshot semantics and their own external authentication.
use std::mem::size_of;
use crate::{Checkpoint, Hash, Interval, SetReadyRange, set_chain_checkpoint, set_chain_ready_at};
use crate::chronology::parent;
use crate::protocol::{checkpoint_from_fold, empty_fold, fold_peak};
use super::{CappedBranch, CappedChainContext, CappedEndpoint, capped_chain_branch};

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CappedOriginalExtensionProof {
    pub old_roots: Vec<Hash>, pub suffix_roots: Vec<Hash>, pub merge_branches: Vec<CappedBranch>,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CappedExtensionWork {
    pub old_roots: usize, pub suffix_roots: usize, pub new_roots: usize,
    pub full_merges: usize, pub plain_merges: usize,
    pub geometry_intervals: usize, pub parent_checks: usize,
    pub stack_allocations: usize, pub stack_capacity: usize, pub peak_stack_entries: usize,
}
impl CappedExtensionWork {
    pub fn merges(self) -> usize { self.full_merges + self.plain_merges }
    pub fn hashes(self) -> usize { self.old_roots + self.new_roots + 2 * self.full_merges + self.plain_merges + 4 }
    pub fn heap_bytes(self) -> usize { self.stack_capacity * size_of::<(Interval, Hash)>() }
    pub fn hashed_bytes(self) -> u128 {
        2 * (b"ats-counter/peak-empty/v1\0".len() + 32) as u128
            + 2 * (b"ats-counter/checkpoint/v2\0".len() + 72) as u128
            + (self.old_roots + self.new_roots) as u128 * (b"ats-counter/peak-fold/v1\0".len() + 112) as u128
            + self.full_merges as u128 * ((crate::packed_set::ROOT_DOMAIN.len() + 104)
                + (crate::set_chain_protocol::BRANCH_DOMAIN.len() + 144)) as u128
            + self.plain_merges as u128 * (super::PLAIN_DOMAIN.len() + 112) as u128
    }
    pub fn sha256_compressions(self) -> u128 {
        2 * (b"ats-counter/peak-empty/v1\0".len() as u128 + 32 + 9).div_ceil(64)
            + 2 * (b"ats-counter/checkpoint/v2\0".len() as u128 + 72 + 9).div_ceil(64)
            + (self.old_roots + self.new_roots) as u128 * (b"ats-counter/peak-fold/v1\0".len() as u128 + 112 + 9).div_ceil(64)
            + self.full_merges as u128 * ((crate::packed_set::ROOT_DOMAIN.len() as u128 + 104 + 9).div_ceil(64)
                + (crate::set_chain_protocol::BRANCH_DOMAIN.len() as u128 + 144 + 9).div_ceil(64))
            + self.plain_merges as u128 * (super::PLAIN_DOMAIN.len() as u128 + 112 + 9).div_ceil(64)
    }
}

pub fn verify_capped_original_extension(context: CappedChainContext, old: Checkpoint, new: Checkpoint,
    proof: &CappedOriginalExtensionProof) -> bool
{
    verify_capped_original_extension_with_work(context, old, new, proof).is_some()
}
/// Accepted-proof work for the two chronological roots, excluding the wrapped
/// endpoint hashes/signatures. Shape is checked before O(log(new.count+2))
/// workspace allocation; no reservation follows an unchecked supplied length.
pub fn verify_capped_original_extension_with_work(context: CappedChainContext, old: Checkpoint, new: Checkpoint,
    proof: &CappedOriginalExtensionProof) -> Option<CappedExtensionWork>
{
    if old.count > new.count || (old.count == new.count && old != new) { return None; }
    let prior = SetReadyRange::new(0, old.count, old.count)?;
    let suffix = SetReadyRange::new(old.count, new.count, new.count)?;
    let final_cover = SetReadyRange::new(0, new.count, new.count)?;
    let (a, c, b) = (prior.clone().count(), suffix.clone().count(), final_cover.clone().count());
    let input = a.checked_add(c)?; let merges = input.checked_sub(b)?;
    if proof.old_roots.len() != a || proof.suffix_roots.len() != c || proof.merge_branches.len() != merges { return None; }
    if set_chain_checkpoint(context.chain(), old.count, &proof.old_roots) != Some(old) { return None; }
    let mut stack = Vec::<(Interval, Hash)>::new(); stack.try_reserve_exact(input).ok()?;
    let mut work = CappedExtensionWork { old_roots: a, suffix_roots: c, new_roots: b,
        full_merges: 0, plain_merges: 0, geometry_intervals: 3 * a + 2 * c + 2 * b, parent_checks: 0,
        stack_allocations: usize::from(input > 0), stack_capacity: stack.capacity(), peak_stack_entries: 0 };
    let mut branches = proof.merge_branches.iter();
    for (interval, &root) in prior.zip(&proof.old_roots).chain(suffix.zip(&proof.suffix_roots)) {
        stack.push((interval, root)); work.peak_stack_entries = work.peak_stack_entries.max(stack.len());
        while stack.len() >= 2 {
            work.parent_checks += 1;
            let n = stack.len(); let (a, left) = stack[n - 2]; let (b, right) = stack[n - 1];
            let Some(parent) = parent(a, b) else { break; };
            if !set_chain_ready_at(parent).is_some_and(|at| at <= new.count) { break; }
            let kind = *branches.next()?;
            let root = capped_chain_branch(context, parent, kind, [left, right])?;
            match kind { CappedBranch::Plain => work.plain_merges += 1, CappedBranch::FullSet(_) => work.full_merges += 1 }
            stack.truncate(n - 2); stack.push((parent, root));
        }
    }
    if branches.next().is_some() || stack.len() != b || work.merges() != merges { return None; }
    let binding = context.binding(); let mut folded = empty_fold(&binding);
    for ((actual, root), expected) in stack.into_iter().zip(final_cover) {
        if actual != expected { return None; }
        folded = fold_peak(&binding, actual, folded, root);
    }
    (checkpoint_from_fold(&binding, new.count, folded) == new).then_some(work)
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CappedExtensionProof {
    pub old: CappedEndpoint, pub new: CappedEndpoint, pub chronology: CappedOriginalExtensionProof,
}
pub fn verify_capped_extension(context: CappedChainContext, old: Checkpoint, new: Checkpoint,
    proof: &CappedExtensionProof) -> bool
{
    if old.count > new.count || (old.count == new.count && old != new)
        || proof.old.checkpoint(context) != Some(old) || proof.new.checkpoint(context) != Some(new) { return false; }
    verify_capped_original_extension(context, proof.old.chronology, proof.new.chronology, &proof.chronology)
}
