//! Commitment algebra only. Indexed headers are opaque, and a SingleKey label
//! needs canonical semantic replay. No counter archive or full query is implied.
use sha2::{Digest, Sha256};
use crate::{Checkpoint, Event, Group, Hash, Interval, Occurrence, SummaryAnswer,
    checkpoint, cover, integer, join_groups, range_cover, singleton_group, summarize_group};
use crate::chronology::parent;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SharedContext { binding: Hash }
impl SharedContext {
    pub fn new(log_context: Hash) -> Self {
        let mut hash = Sha256::new(); hash.update(b"ats-shared/chronology-profile/v1\0"); hash.update(log_context);
        Self { binding: hash.finalize().into() }
    }
    pub fn binding(self) -> Hash { self.binding }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SharedLabel { SingleKey(Hash), Indexed(Hash) }

pub fn shared_leaf(context: SharedContext, position: usize, event: Event) -> Option<Hash> {
    Some(singleton_group(&context.binding, &event.key, Occurrence { position, record: event.record }).ok()?.hash)
}

pub fn shared_branch(context: SharedContext, interval: Interval, label: SharedLabel, children: [Hash; 2]) -> Option<Hash> {
    let end = interval.end()?;
    let (left, right) = interval.children()?;
    match label {
        SharedLabel::SingleKey(key) => {
            let half = right.start - left.start;
            let a = Group { count: half, first: left.start, last: right.start - 1, hash: children[0] };
            let b = Group { count: half, first: right.start, last: end - 1, hash: children[1] };
            Some(join_groups(&context.binding, &key, a, b).ok()?.hash)
        }
        SharedLabel::Indexed(header) => {
            let mut hash = Sha256::new(); hash.update(b"ats-shared/indexed-branch/v1\0"); hash.update(context.binding);
            integer(&mut hash, interval.start); integer(&mut hash, interval.height as usize);
            hash.update(header); hash.update(children[0]); hash.update(children[1]); Some(hash.finalize().into())
        }
    }
}

pub fn shared_checkpoint(context: SharedContext, count: usize, roots: &[Hash]) -> Option<Checkpoint> {
    checkpoint(&context.binding, count, roots)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SharedStep { pub label: SharedLabel, pub sibling: Hash }

pub fn verify_shared_path(context: SharedContext, mut interval: Interval, ancestor: Interval,
    mut root: Hash, path: &[SharedStep]) -> Option<Hash> {
    if !ancestor.contains(interval) || path.len() != (ancestor.height - interval.height) as usize { return None; }
    for step in path {
        let height = interval.height.checked_add(1)?;
        let size = 1usize.checked_shl(height)?;
        let upper = Interval { start: interval.start & !(size - 1), height };
        let children = if interval.start == upper.start { [root, step.sibling] } else { [step.sibling, root] };
        root = shared_branch(context, upper, step.label, children)?;
        interval = upper;
    }
    (interval == ancestor).then_some(root)
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SharedIntervalProof { pub roots: Vec<Hash>, pub path: Vec<SharedStep> }
pub fn verify_shared_interval(context: SharedContext, cp: Checkpoint, target: Interval, root: Hash,
    proof: &SharedIntervalProof) -> bool {
    if shared_checkpoint(context, cp.count, &proof.roots) != Some(cp) { return false; }
    let intervals = cover(cp.count);
    let Some((index, &ancestor)) = intervals.iter().enumerate().find(|(_, interval)| interval.contains(target)) else { return false; };
    verify_shared_path(context, target, ancestor, root, &proof.path) == Some(proof.roots[index])
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SharedSourceProof { pub event: Event, pub inclusion: SharedIntervalProof }
pub fn verify_shared_source(context: SharedContext, cp: Checkpoint, position: usize, proof: &SharedSourceProof) -> Option<Event> {
    if position >= cp.count { return None; }
    let root = shared_leaf(context, position, proof.event)?;
    verify_shared_interval(context, cp, Interval { start: position, height: 0 }, root, &proof.inclusion).then_some(proof.event)
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SharedExtensionProof { pub old_roots: Vec<Hash>, pub suffix_roots: Vec<Hash>, pub merge_labels: Vec<SharedLabel> }
/// Preserves chronological openings. It does not prove that new SingleKey
/// labels or indexed header contents are true; a full semantic audit must.
pub fn verify_shared_extension(context: SharedContext, old: Checkpoint, new: Checkpoint, proof: &SharedExtensionProof) -> bool {
    if old.count == new.count && old != new { return false; }
    let Some(suffix) = range_cover(old.count, new.count) else { return false; };
    if proof.suffix_roots.len() != suffix.len() || shared_checkpoint(context, old.count, &proof.old_roots) != Some(old) { return false; }
    let mut labels = proof.merge_labels.iter();
    let mut stack = Vec::<(Interval, Hash)>::new();
    for (interval, &root) in cover(old.count).into_iter().zip(&proof.old_roots).chain(suffix.into_iter().zip(&proof.suffix_roots)) {
        stack.push((interval, root));
        while stack.len() >= 2 {
            let len = stack.len(); let (a, left) = stack[len - 2]; let (b, right) = stack[len - 1];
            let Some(upper) = parent(a, b) else { break; };
            let Some(&label) = labels.next() else { return false; };
            let Some(root) = shared_branch(context, upper, label, [left, right]) else { return false; };
            stack.truncate(len - 2); stack.push((upper, root));
        }
    }
    if labels.next().is_some() { return false; }
    let intervals = cover(new.count);
    if stack.len() != intervals.len() || !stack.iter().zip(intervals).all(|((actual, _), expected)| *actual == expected) { return false; }
    let roots: Vec<_> = stack.into_iter().map(|(_, root)| root).collect();
    shared_checkpoint(context, new.count, &roots) == Some(new)
}

fn dense_birth(group: Group) -> Option<Interval> {
    let interval = group.birth()?;
    let end = interval.end()?;
    (group.count == end - interval.start && group.first == interval.start && group.last == end - 1).then_some(interval)
}

/// Complete summary of ONE semantically certified SingleKey interval. The
/// branch opening binds the exact key; its truth about descendants needs audit.
pub fn verify_shared_single_key_summary(context: SharedContext, interval: Interval, root: Hash,
    query: &Hash, sole_key: &Hash, children: [Hash; 2]) -> Option<SummaryAnswer> {
    if shared_branch(context, interval, SharedLabel::SingleKey(*sole_key), children)? != root { return None; }
    let end = interval.end()?;
    Some(if query == sole_key { SummaryAnswer { count: end - interval.start, last: Some(end - 1) } }
        else { SummaryAnswer::default() })
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SharedDenseBirth { Leaf { record: Hash }, Branch { children: [Hash; 2] } }
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SharedDenseCertificate { pub birth: SharedDenseBirth, pub path: Vec<SharedStep> }

/// Authenticates a key-bound dense SUBGROUP under the ancestor. This alone does
/// not establish completeness for that key across the larger ancestor.
pub fn verify_shared_dense_summary(context: SharedContext, ancestor: Interval, ancestor_root: Hash,
    key: &Hash, group: Group, proof: &SharedDenseCertificate) -> bool {
    let Some(birth) = dense_birth(group) else { return false; };
    let computed = match proof.birth {
        SharedDenseBirth::Leaf { record } if birth.height == 0 => shared_leaf(context, birth.start, Event { key: *key, record }),
        SharedDenseBirth::Branch { children } if birth.height > 0 => shared_branch(context, birth, SharedLabel::SingleKey(*key), children),
        _ => None,
    };
    computed == Some(group.hash) && verify_shared_path(context, birth, ancestor, group.hash, &proof.path) == Some(ancestor_root)
}

/// Reconstructs and authenticates one dense subgroup. Full history supplies its
/// own exact-key binding, so no separate dense birth opening is required.
pub fn verify_shared_dense_history(context: SharedContext, ancestor: Interval, ancestor_root: Hash,
    key: &Hash, occurrences: &[Occurrence], path: &[SharedStep]) -> Option<Group> {
    let group = summarize_group(&context.binding, key, occurrences).ok()?.0?;
    let birth = dense_birth(group)?;
    (verify_shared_path(context, birth, ancestor, group.hash, path)? == ancestor_root).then_some(group)
}

#[cfg(test)]
#[path = "shared_chronology_tests.rs"]
mod tests;
