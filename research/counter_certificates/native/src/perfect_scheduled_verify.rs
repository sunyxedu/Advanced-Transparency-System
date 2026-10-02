//! Detached queries at the original scheduled Perfect checkpoint count.
use crate::{Checkpoint, Event, Hash, Interval, Occurrence, PerfectAnswer, PerfectHistoryProof, PerfectSummaryProof,
    ScheduledPerfectContext, SharedExtensionProof, SharedSourceProof, shared_branch, shared_leaf, verify_shared_path};
use crate::perfect_protocol::verify_roots_for;

pub fn verify_scheduled_perfect_history(context: ScheduledPerfectContext, cp: Checkpoint, key: &Hash, proof: &PerfectHistoryProof) -> Option<Vec<Occurrence>> {
    Some(verify_roots_for(context.perfect(), cp, &context.cover(cp.count), key, &proof.roots, true)?.1)
}
pub fn verify_scheduled_perfect_summary(context: ScheduledPerfectContext, cp: Checkpoint, key: &Hash, proof: &PerfectSummaryProof) -> Option<PerfectAnswer> {
    Some(verify_roots_for(context.perfect(), cp, &context.cover(cp.count), key, &proof.roots, false)?.0)
}
pub fn verify_scheduled_perfect_latest(context: ScheduledPerfectContext, cp: Checkpoint, key: &Hash, proof: &PerfectSummaryProof) -> Option<Option<Occurrence>> {
    Some(verify_scheduled_perfect_summary(context, cp, key, proof)?.latest)
}
pub fn verify_scheduled_perfect_suffix_absence(context: ScheduledPerfectContext, cp: Checkpoint, key: &Hash, start: usize, proof: &PerfectSummaryProof) -> bool {
    start <= cp.count && verify_scheduled_perfect_latest(context, cp, key, proof).is_some_and(|last| last.is_none_or(|last| last.position < start))
}
pub fn verify_scheduled_perfect_source(context: ScheduledPerfectContext, cp: Checkpoint, position: usize, proof: &SharedSourceProof) -> Option<Event> {
    if position >= cp.count || context.checkpoint(cp.count, &proof.inclusion.roots)? != cp { return None; }
    let intervals = context.cover(cp.count); let target = Interval { start: position, height: 0 };
    let (index, ancestor) = intervals.into_iter().enumerate().find(|(_, interval)| interval.contains(target))?;
    let root = shared_leaf(context.perfect().chronology(), position, proof.event)?;
    (verify_shared_path(context.perfect().chronology(), target, ancestor, root, &proof.inclusion.path)? == proof.inclusion.roots[index]).then_some(proof.event)
}
/// Chronological preservation only. All Perfect index semantics require audit.
pub fn verify_scheduled_perfect_extension(context: ScheduledPerfectContext, old: Checkpoint, new: Checkpoint, proof: &SharedExtensionProof) -> bool {
    let Some(suffix) = context.timing().range(old.count, new.count, new.count) else { return false; };
    let prior = context.cover(old.count);
    if proof.suffix_roots.len() != suffix.len() || context.checkpoint(old.count, &proof.old_roots) != Some(old) { return false; }
    let mut labels = proof.merge_labels.iter(); let mut stack = Vec::<(Interval, Hash)>::new();
    for (interval, &root) in prior.into_iter().zip(&proof.old_roots).chain(suffix.into_iter().zip(&proof.suffix_roots)) {
        stack.push((interval, root));
        while stack.len() >= 2 {
            let len = stack.len(); let (a, left) = stack[len - 2]; let (b, right) = stack[len - 1];
            let Some(parent) = crate::chronology::parent(a, b) else { break; };
            if !context.timing().ready(parent, new.count) { break; }
            let Some(&label) = labels.next() else { return false; };
            let Some(root) = shared_branch(context.perfect().chronology(), parent, label, [left, right]) else { return false; };
            stack.truncate(len - 2); stack.push((parent, root));
        }
    }
    if labels.next().is_some() { return false; }
    let intervals = context.cover(new.count);
    if stack.len() != intervals.len() || !stack.iter().zip(intervals).all(|((actual, _), expected)| *actual == expected) { return false; }
    let roots: Vec<_> = stack.into_iter().map(|(_, root)| root).collect();
    context.checkpoint(new.count, &roots) == Some(new)
}
