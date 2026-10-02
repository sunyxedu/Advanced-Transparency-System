//! Ordinary authenticated updates for a root-only comparison auditor. The old
//! checkpoint must come from genesis and validated updates (or another trusted
//! semantic audit). No map archive, source mapping or signatures live here.
use super::*;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct MapTransitionWork {
    pub old_branches: usize,
    pub new_branches: usize,
    pub key_bytes_scanned: usize,
    pub new_key: bool,
    pub hashes: usize,
}

/// Authenticate the old search path, append exactly `event` at `old.count`, and
/// return the new map checkpoint. The caller must compare it to its claimed
/// endpoint. Borrows the existing lookup format and allocates no extra memory.
pub fn verify_map_transition(context: &Hash, old: Checkpoint, event: Event, proof: &MapProof)
    -> Option<(Checkpoint, MapTransitionWork)>
{
    let count = old.count.checked_add(1)?;
    if proof.path.len() > 256 || proof.path.iter().any(|step| step.bit >= 256)
        || proof.path.windows(2).any(|pair| pair[0].bit >= pair[1].bit) { return None; }
    let mut work = MapTransitionWork::default();
    let (mut old_root, existing, difference) = match proof.terminal {
        None if old.count == 0 && proof.path.is_empty() => (empty_map(context), None, None),
        Some((key, value)) if value.count > 0 && value.last.position < old.count
            && value.count <= value.last.position + 1
            && proof.path.iter().all(|step| direction(&key, step.bit) == direction(&event.key, step.bit)) => {
                let (difference, scanned) = differing_bit(&event.key, &key);
                work.key_bytes_scanned = scanned;
                (leaf_hash(context, &key, value), (key == event.key).then_some(value), difference)
            },
        _ => return None,
    };
    work.hashes = 1;
    work.new_key = existing.is_none();
    let (prior_count, prior_head) = match existing {
        Some(value) => (value.count, value.head),
        None => { work.hashes += 1; (0, empty_chain(context, &event.key)) },
    };
    let history_count = prior_count.checked_add(1)?;
    let last = Occurrence { position: old.count, record: event.record };
    let value = HistoryValue { count: history_count,
        head: chain_step(context, &event.key, prior_head, history_count, last), last };
    let mut new_root = leaf_hash(context, &event.key, value);
    work.hashes += 2;
    let cut = difference.map_or(proof.path.len(), |bit| proof.path.partition_point(|step| step.bit < bit));
    for step in proof.path[cut..].iter().rev() {
        let mut children = [step.sibling; 2]; children[direction(&event.key, step.bit)] = old_root;
        old_root = branch_hash(context, step.bit, children);
        work.old_branches += 1; work.hashes += 1;
    }
    if let Some(bit) = difference {
        let mut children = [old_root; 2]; children[direction(&event.key, bit)] = new_root;
        new_root = branch_hash(context, bit, children);
        work.new_branches += 1; work.hashes += 1;
    }
    for step in proof.path[..cut].iter().rev() {
        let mut children = [step.sibling; 2]; children[direction(&event.key, step.bit)] = old_root;
        old_root = branch_hash(context, step.bit, children);
        children[direction(&event.key, step.bit)] = new_root;
        new_root = branch_hash(context, step.bit, children);
        work.old_branches += 1; work.new_branches += 1; work.hashes += 2;
    }
    let authenticated = wrapped(context, old.count, old_root);
    let computed = wrapped(context, count, new_root);
    work.hashes += 2;
    (authenticated == old).then_some((computed, work))
}

#[cfg(test)]
#[path = "map_transition_tests.rs"]
mod tests;
