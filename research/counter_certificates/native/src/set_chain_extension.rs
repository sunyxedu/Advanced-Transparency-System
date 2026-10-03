//! Chronological preservation between two ORIGINAL delayed checkpoints.
//! New set/chain semantics and both endpoint certificates require separate
//! source replay/authentication; consistency alone establishes neither.
use std::mem::size_of;
use crate::{Checkpoint, Hash, Interval, PackedSetRoot, SetChainContext, SetReadyRange,
    set_chain_branch, set_chain_checkpoint, set_chain_ready_at};
use crate::chronology::parent;
use crate::protocol::{checkpoint_from_fold, empty_fold, fold_peak};

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SetOriginalExtensionProof {
    pub old_roots: Vec<Hash>, pub suffix_roots: Vec<Hash>, pub merge_sets: Vec<PackedSetRoot>,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SetExtensionWork {
    pub old_roots: usize, pub suffix_roots: usize, pub new_roots: usize, pub merges: usize,
    pub geometry_intervals: usize, pub parent_checks: usize,
    pub stack_allocations: usize, pub stack_capacity: usize, pub peak_stack_entries: usize,
}
impl SetExtensionWork {
    pub fn hashes(self) -> usize { self.old_roots + self.new_roots + 2 * self.merges + 4 }
    pub fn heap_bytes(self) -> usize { self.stack_capacity * size_of::<(Interval, Hash)>() }
    pub fn hashed_bytes(self) -> u128 {
        2 * (b"ats-counter/peak-empty/v1\0".len() + 32) as u128
            + 2 * (b"ats-counter/checkpoint/v2\0".len() + 72) as u128
            + (self.old_roots + self.new_roots) as u128 * (b"ats-counter/peak-fold/v1\0".len() + 112) as u128
            + self.merges as u128 * ((crate::packed_set::ROOT_DOMAIN.len() + 104)
                + (crate::set_chain_protocol::BRANCH_DOMAIN.len() + 144)) as u128
    }
    pub fn sha256_compressions(self) -> u128 {
        2 * (b"ats-counter/peak-empty/v1\0".len() as u128 + 32 + 9).div_ceil(64)
            + 2 * (b"ats-counter/checkpoint/v2\0".len() as u128 + 72 + 9).div_ceil(64)
            + (self.old_roots + self.new_roots) as u128 * (b"ats-counter/peak-fold/v1\0".len() as u128 + 112 + 9).div_ceil(64)
            + self.merges as u128 * ((crate::packed_set::ROOT_DOMAIN.len() as u128 + 104 + 9).div_ceil(64)
                + (crate::set_chain_protocol::BRANCH_DOMAIN.len() as u128 + 144 + 9).div_ceil(64))
    }
}

pub fn verify_set_chain_original_extension(context: SetChainContext, old: Checkpoint, new: Checkpoint,
    proof: &SetOriginalExtensionProof) -> bool
{
    verify_set_chain_original_extension_with_work(context, old, new, proof).is_some()
}
/// Accepted-proof ledger. Geometry is validated before allocation, so neither
/// work nor stack reservation scales with an unchecked supplied vector length.
/// a+c-b merges, a+b+2*merges+4 hashes and O(log(new.count+2)) workspace;
/// hash/address widths, allocator latency and endpoint certificates are extra.
pub fn verify_set_chain_original_extension_with_work(context: SetChainContext, old: Checkpoint, new: Checkpoint,
    proof: &SetOriginalExtensionProof) -> Option<SetExtensionWork>
{
    if old.count > new.count || (old.count == new.count && old != new) { return None; }
    let prior = SetReadyRange::new(0, old.count, old.count)?;
    let suffix = SetReadyRange::new(old.count, new.count, new.count)?;
    let final_cover = SetReadyRange::new(0, new.count, new.count)?;
    let (a, c, b) = (prior.clone().count(), suffix.clone().count(), final_cover.clone().count());
    let input = a.checked_add(c)?; let merges = input.checked_sub(b)?;
    if proof.old_roots.len() != a || proof.suffix_roots.len() != c || proof.merge_sets.len() != merges { return None; }
    if set_chain_checkpoint(context, old.count, &proof.old_roots) != Some(old) { return None; }
    let mut stack = Vec::<(Interval, Hash)>::new(); stack.try_reserve_exact(input).ok()?;
    let mut work = SetExtensionWork { old_roots: a, suffix_roots: c, new_roots: b, merges: 0,
        geometry_intervals: 3 * a + 2 * c + 2 * b, parent_checks: 0,
        stack_allocations: usize::from(input > 0), stack_capacity: stack.capacity(), peak_stack_entries: 0 };
    let mut sets = proof.merge_sets.iter();
    for (interval, &root) in prior.zip(&proof.old_roots).chain(suffix.zip(&proof.suffix_roots)) {
        stack.push((interval, root)); work.peak_stack_entries = work.peak_stack_entries.max(stack.len());
        while stack.len() >= 2 {
            work.parent_checks += 1;
            let n = stack.len(); let (a, left) = stack[n - 2]; let (b, right) = stack[n - 1];
            let Some(parent) = parent(a, b) else { break; };
            if !set_chain_ready_at(parent).is_some_and(|at| at <= new.count) { break; }
            let root = set_chain_branch(context, parent, *sets.next()?, [left, right])?;
            stack.truncate(n - 2); stack.push((parent, root)); work.merges += 1;
        }
    }
    if sets.next().is_some() || stack.len() != b || work.merges != merges { return None; }
    let binding = context.binding(); let mut folded = empty_fold(&binding);
    for ((actual, root), expected) in stack.into_iter().zip(final_cover) {
        if actual != expected { return None; }
        folded = fold_peak(&binding, actual, folded, root);
    }
    (checkpoint_from_fold(&binding, new.count, folded) == new).then_some(work)
}

#[cfg(test)]
#[path = "set_chain_extension_tests.rs"]
mod tests;
