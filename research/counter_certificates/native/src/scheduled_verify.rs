use crate::{Checkpoint, Event, ExtensionProof, Hash, HistoryProof, Interval, IntervalProof,
    LatestProof, Occurrence, PositionedEvent, ScheduledContext, SourceProof, SummaryAnswer,
    SummaryProof, branch_root, singleton_group, verify_chronicle};
use crate::chronology::parent;
use crate::protocol::{checkpoint_for_cover, verify_query, verify_summary_query};

/// Same full semantic-audit/authentication premise as the eager verifier.
/// The profile is authenticated through its derived context; cover geometry
/// uses this checkpoint's count, regardless of the archive's current length.
pub fn verify_scheduled_history(context: ScheduledContext, cp: Checkpoint, key: &Hash, proof: &HistoryProof) -> Option<Vec<Occurrence>> {
    let intervals = context.cover(cp.count);
    if intervals.len() != proof.roots.len() { return None; }
    let bound = context.binding();
    let mut output = Vec::new();
    let roots: Option<Vec<_>> = intervals.iter().zip(&proof.roots)
        .map(|(&interval, node)| verify_query(&bound, interval, key, node, &mut output)).collect();
    if checkpoint_for_cover(&bound, cp.count, &intervals, &roots?)? != cp { return None; }
    Some(output)
}

pub fn verify_scheduled_summary(context: ScheduledContext, cp: Checkpoint, key: &Hash, proof: &SummaryProof) -> Option<SummaryAnswer> {
    let intervals = context.cover(cp.count);
    if intervals.len() != proof.roots.len() { return None; }
    let bound = context.binding();
    let mut answer = SummaryAnswer::default();
    let roots: Option<Vec<_>> = intervals.iter().zip(&proof.roots)
        .map(|(&interval, node)| verify_summary_query(&bound, interval, key, node, &mut answer)).collect();
    if answer.count > cp.count || checkpoint_for_cover(&bound, cp.count, &intervals, &roots?)? != cp { return None; }
    Some(answer)
}

/// Chronological consistency only; new counter semantics still need replay.
pub fn verify_scheduled_extension(context: ScheduledContext, old: Checkpoint, new: Checkpoint, proof: &ExtensionProof) -> bool {
    let Some(suffix) = context.range(old.count, new.count, new.count) else { return false; };
    let prior = context.cover(old.count);
    let bound = context.binding();
    if proof.old_roots.len() != prior.len() || proof.suffix_roots.len() != suffix.len()
        || checkpoint_for_cover(&bound, old.count, &prior, &proof.old_roots) != Some(old) { return false; }
    let mut stack = Vec::<(Interval, Hash)>::new();
    let mut headers = proof.merge_headers.iter();
    for (interval, &root) in prior.iter().zip(&proof.old_roots).chain(suffix.iter().zip(&proof.suffix_roots)) {
        stack.push((*interval, root));
        while stack.len() >= 2 {
            let len = stack.len();
            let (a, left) = stack[len - 2]; let (b, right) = stack[len - 1];
            let Some(interval) = parent(a, b) else { break; };
            if !context.ready(interval, new.count) { break; }
            let Some(&header) = headers.next() else { return false; };
            stack.truncate(len - 2);
            stack.push((interval, branch_root(&bound, interval, header, [left, right])));
        }
    }
    if headers.next().is_some() { return false; }
    let intervals = context.cover(new.count);
    if stack.len() != intervals.len() || !stack.iter().zip(&intervals).all(|((a, _), b)| a == b) { return false; }
    let roots: Vec<_> = stack.into_iter().map(|(_, root)| root).collect();
    checkpoint_for_cover(&bound, new.count, &intervals, &roots) == Some(new)
}

pub fn verify_scheduled_interval(context: ScheduledContext, cp: Checkpoint, target: Interval, root: Hash, proof: &IntervalProof) -> bool {
    let bound = context.binding();
    let intervals = context.cover(cp.count);
    if checkpoint_for_cover(&bound, cp.count, &intervals, &proof.roots) != Some(cp) { return false; }
    let Some((index, &ancestor)) = intervals.iter().enumerate().find(|(_, interval)| interval.contains(target)) else { return false; };
    verify_chronicle(&bound, target, ancestor, root, &proof.path) == Some(proof.roots[index])
}

pub fn verify_scheduled_source(context: ScheduledContext, cp: Checkpoint, position: usize, proof: &SourceProof) -> Option<Event> {
    if position >= cp.count { return None; }
    let occurrence = Occurrence { position, record: proof.event.record };
    let group = singleton_group(&context.binding(), &proof.event.key, occurrence).ok()?;
    verify_scheduled_interval(context, cp, Interval { start: position, height: 0 }, group.hash, &proof.inclusion).then_some(proof.event)
}

pub fn verify_scheduled_latest(context: ScheduledContext, cp: Checkpoint, key: &Hash, proof: &LatestProof) -> Option<Option<PositionedEvent>> {
    let summary = verify_scheduled_summary(context, cp, key, &proof.summary)?;
    match (summary.last, &proof.latest) {
        (None, None) if summary.count == 0 => Some(None),
        (Some(position), Some(witness)) if summary.count > 0 && witness.position == position => {
            let event = verify_scheduled_source(context, cp, position, &witness.inclusion)?;
            if event.key != *key { return None; }
            Some(Some(PositionedEvent { position, event }))
        }
        _ => None,
    }
}

pub fn verify_scheduled_suffix_absence(context: ScheduledContext, cp: Checkpoint, key: &Hash, start: usize, proof: &LatestProof) -> bool {
    if start > cp.count { return false; }
    match verify_scheduled_latest(context, cp, key, proof) {
        Some(None) => true,
        Some(Some(value)) => value.position < start,
        None => false,
    }
}
