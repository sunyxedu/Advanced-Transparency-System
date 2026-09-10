//! Executable relation and archive model, not a PCD implementation.
//!
//! Each alleged certificate retains its entire shared trace. `check_trace`
//! expands it and hashes every leaf; its runtime is linear in interval length.
//! The counted PCD calls are obligations for a future compiler, not timings.
use ats::hash::{self, Hash};
use serde::Serialize;
use std::sync::Arc;

#[derive(Clone, Debug, PartialEq, Eq)]
struct Message {
    context: Hash,
    start: u64,
    end: u64,
    before: Hash,
    after: Hash,
}

#[derive(Clone)]
enum Evidence {
    Leaf(Hash),
    Join(Arc<Node>, Arc<Node>),
}

#[derive(Clone)]
struct Node {
    message: Message,
    evidence: Evidence,
    depth: usize,
}

fn record_digest(record: &[u8]) -> Hash {
    hash::tagged(b"recursive-history-model/record", &[record])
}

fn step(context: &Hash, position: u64, before: &Hash, value: &Hash) -> Hash {
    hash::tagged(
        b"recursive-history-model/step",
        &[context, &position.to_be_bytes(), before, value],
    )
}

fn joined(left: &Message, right: &Message) -> Option<Message> {
    if left.context != right.context
        || left.start >= left.end
        || right.start >= right.end
        || left.end != right.start
        || left.after != right.before
    {
        return None;
    }
    Some(Message {
        context: left.context,
        start: left.start,
        end: right.end,
        before: left.before,
        after: right.after,
    })
}

fn join(left: Arc<Node>, right: Arc<Node>) -> Option<Arc<Node>> {
    let message = joined(&left.message, &right.message)?;
    let depth = 1 + left.depth.max(right.depth);
    Some(Arc::new(Node {
        message,
        evidence: Evidence::Join(left, right),
        depth,
    }))
}

fn check_trace(node: &Node) -> bool {
    match &node.evidence {
        Evidence::Leaf(value) => {
            node.message.start.checked_add(1) == Some(node.message.end)
                && node.message.after
                    == step(
                        &node.message.context,
                        node.message.start,
                        &node.message.before,
                        value,
                    )
        }
        Evidence::Join(left, right) => {
            joined(&left.message, &right.message).as_ref() == Some(&node.message)
                && check_trace(left)
                && check_trace(right)
        }
    }
}

fn check_interval(expected: &Message, trace: Option<&Node>) -> bool {
    if expected.start > expected.end
        || (expected.start == 0
            && expected.before
                != hash::tagged(b"recursive-history-model/genesis", &[&expected.context]))
    {
        return false;
    }
    if expected.start == expected.end {
        return trace.is_none() && expected.before == expected.after;
    }
    trace.is_some_and(|node| node.message == *expected && check_trace(node))
}

fn compose(parts: &[Arc<Node>]) -> Arc<Node> {
    assert!(!parts.is_empty());
    if parts.len() == 1 {
        return parts[0].clone();
    }
    let middle = parts.len() / 2;
    join(compose(&parts[..middle]), compose(&parts[middle..])).unwrap()
}

struct Archive {
    context: Hash,
    roots: Vec<Hash>,
    values: Vec<Hash>,
    levels: Vec<Vec<Arc<Node>>>,
    created: usize,
    max_append_nodes: usize,
}

impl Archive {
    fn new(context: Hash) -> Self {
        Self {
            context,
            roots: vec![hash::tagged(
                b"recursive-history-model/genesis",
                &[&context],
            )],
            values: Vec::new(),
            levels: Vec::new(),
            created: 0,
            max_append_nodes: 0,
        }
    }

    fn append(&mut self, record: &[u8]) {
        let position = u64::try_from(self.values.len()).unwrap();
        let end = position.checked_add(1).unwrap();
        let value = record_digest(record);
        let before = *self.roots.last().unwrap();
        let after = step(&self.context, position, &before, &value);
        let mut node = Arc::new(Node {
            message: Message {
                context: self.context,
                start: position,
                end,
                before,
                after,
            },
            evidence: Evidence::Leaf(value),
            depth: 0,
        });
        let mut level = 0;
        loop {
            if self.levels.len() == level {
                self.levels.push(Vec::new());
            }
            self.levels[level].push(node.clone());
            self.created += 1;
            if self.levels[level].len() % 2 != 0 {
                break;
            }
            let left_index = self.levels[level].len() - 2;
            node = join(self.levels[level][left_index].clone(), node).unwrap();
            level += 1;
        }
        self.max_append_nodes = self.max_append_nodes.max(level + 1);
        self.values.push(value);
        self.roots.push(after);
    }

    fn cover(&self, mut start: usize, end: usize) -> Vec<Arc<Node>> {
        assert!(start <= end && end <= self.values.len());
        let mut parts = Vec::new();
        while start < end {
            let remaining_level = (end - start).ilog2();
            let level = if start == 0 {
                remaining_level
            } else {
                start.trailing_zeros().min(remaining_level)
            } as usize;
            let node = self.levels[level][start >> level].clone();
            assert_eq!(node.message.start, start as u64);
            start += 1 << level;
            assert_eq!(node.message.end, start as u64);
            parts.push(node);
        }
        parts
    }
}

// One prospective selection relation. The tail's PCD proof would be checked
// by a compiler; this executable model instead expands all its evidence.
fn check_selection(
    context: &Hash,
    index: usize,
    size: usize,
    value: &Hash,
    before: &Hash,
    root: &Hash,
    tail: Option<&Node>,
) -> bool {
    if index >= size {
        return false;
    }
    let after = step(context, index as u64, before, value);
    if index + 1 == size {
        return tail.is_none() && &after == root;
    }
    let Some(tail) = tail else {
        return false;
    };
    tail.message
        == (Message {
            context: *context,
            start: (index + 1) as u64,
            end: size as u64,
            before: after,
            after: *root,
        })
        && check_trace(tail)
}

#[derive(Default, Serialize)]
struct Counts {
    history_fixtures: usize,
    appends: usize,
    cached_nodes: usize,
    historical_prefix_cases: usize,
    historical_selection_cases: usize,
    direct_replay_cases: usize,
    extracted_leaf_checks: usize,
    max_cover_parts: usize,
    max_query_join_calls: usize,
    max_complete_query_depth: usize,
    max_append_nodes: usize,
}

fn extract(node: &Node, output: &mut Vec<(u64, Hash)>) {
    match &node.evidence {
        Evidence::Leaf(value) => output.push((node.message.start, *value)),
        Evidence::Join(left, right) => {
            extract(left, output);
            extract(right, output);
        }
    }
}

fn run_fixture(records: &[Vec<u8>], context: Hash, counts: &mut Counts) {
    let mut archive = Archive::new(context);
    for (i, record) in records.iter().enumerate() {
        archive.append(record);
        let n = i + 1;
        assert_eq!(archive.created, 2 * n - n.count_ones() as usize);
    }
    let final_created = archive.created;
    counts.history_fixtures += 1;
    counts.appends += records.len();
    counts.cached_nodes += archive.created;
    counts.max_append_nodes = counts.max_append_nodes.max(archive.max_append_nodes);
    for size in 0..=records.len() {
        for start in 0..=size {
            let parts = archive.cover(start, size);
            counts.historical_prefix_cases += 1;
            counts.max_cover_parts = counts.max_cover_parts.max(parts.len());
            let expected = Message {
                context,
                start: start as u64,
                end: size as u64,
                before: archive.roots[start],
                after: archive.roots[size],
            };
            if start == size {
                assert!(parts.is_empty());
                assert!(check_interval(&expected, None));
                continue;
            }
            let trace = compose(&parts);
            assert!(check_interval(&expected, Some(&trace)));
            let bound = 2 * (size.ilog2() as usize + 1);
            assert!(parts.len() <= bound);
            let extra_depth = (parts.len().next_power_of_two()).ilog2() as usize;
            assert!(trace.depth <= size.ilog2() as usize + extra_depth);
            counts.max_query_join_calls = counts.max_query_join_calls.max(parts.len() - 1);
            counts.max_complete_query_depth = counts.max_complete_query_depth.max(trace.depth);
            let mut extracted = Vec::new();
            extract(&trace, &mut extracted);
            assert_eq!(extracted.len(), size - start);
            let mut replay = archive.roots[start];
            for ((position, value), i) in extracted.into_iter().zip(start..size) {
                assert_eq!(position, i as u64);
                assert_eq!(value, record_digest(&records[i]));
                replay = step(&context, position, &replay, &value);
                counts.extracted_leaf_checks += 1;
            }
            assert_eq!(replay, archive.roots[size]);
            counts.direct_replay_cases += 1;
        }
        for (index, record) in records.iter().enumerate().take(size) {
            let parts = archive.cover(index + 1, size);
            let tail = (!parts.is_empty()).then(|| compose(&parts));
            assert!(check_selection(
                &context,
                index,
                size,
                &record_digest(record),
                &archive.roots[index],
                &archive.roots[size],
                tail.as_deref(),
            ));
            counts.historical_selection_cases += 1;
            let depth = tail.as_ref().map_or(0, |node| node.depth + 1);
            counts.max_complete_query_depth = counts.max_complete_query_depth.max(depth);
        }
    }
    assert_eq!(archive.created, final_created);
}

fn main() {
    let mut counts = Counts::default();
    for bits in 0..16u8 {
        let records: Vec<_> = (0..4).map(|i| vec![(bits >> i) & 1]).collect();
        run_fixture(&records, [bits; 32], &mut counts);
    }
    for n in [32, 128] {
        for fixture in 0..2u64 {
            let records: Vec<_> = (0..n)
                .map(|i| {
                    let mut bytes = (i as u64).to_be_bytes().to_vec();
                    bytes.extend_from_slice(&fixture.to_be_bytes());
                    bytes.extend(std::iter::repeat_n((i % 251) as u8, i % 37));
                    bytes
                })
                .collect();
            run_fixture(&records, [fixture as u8 + 32; 32], &mut counts);
        }
    }
    println!("{}", serde_json::to_string_pretty(&serde_json::json!({
        "schema": "ats-recursive-history-model-v1",
        "scope": "relation and archive conformance; explicit traces; no PCD or succinct verifier",
        "cryptographic_prover_implemented": false,
        "performance_comparison": false,
        "counts": counts,
    })).unwrap());
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_small_historical_queries() {
        let records: Vec<_> = (0..9).map(|i| vec![i; i as usize]).collect();
        let mut counts = Counts::default();
        run_fixture(&records, [91; 32], &mut counts);
        assert_eq!(counts.historical_prefix_cases, 55);
        assert_eq!(counts.historical_selection_cases, 45);
    }

    #[test]
    fn local_relations_reject_incompatible_boundaries() {
        let mut archive = Archive::new([7; 32]);
        for record in [b"a", b"b", b"c"] {
            archive.append(record);
        }
        let a = &archive.levels[0][0];
        let b = &archive.levels[0][1];
        let c = &archive.levels[0][2];
        assert!(joined(&a.message, &b.message).is_some());
        assert!(joined(&b.message, &a.message).is_none());
        assert!(joined(&a.message, &c.message).is_none());
        assert!(joined(&a.message, &a.message).is_none());
        let mut other = b.message.clone();
        other.context[0] ^= 1;
        assert!(joined(&a.message, &other).is_none());
        other = b.message.clone();
        other.before[0] ^= 1;
        assert!(joined(&a.message, &other).is_none());
        let mut malformed = (**a).clone();
        malformed.message.start = u64::MAX;
        malformed.message.end = 0;
        assert!(!check_trace(&malformed));
        let mut empty = a.message.clone();
        empty.end = empty.start;
        empty.after = empty.before;
        assert!(check_interval(&empty, None));
        assert!(!check_interval(&empty, Some(a)));
        empty.after[0] ^= 1;
        assert!(!check_interval(&empty, None));
        empty.before = empty.after;
        assert!(!check_interval(&empty, None));
        let tail = compose(&archive.cover(1, 3));
        let selection = |value: &Hash, root: &Hash, trace: Option<&Node>| {
            check_selection(
                &archive.context,
                0,
                3,
                value,
                &archive.roots[0],
                root,
                trace,
            )
        };
        assert!(selection(
            &archive.values[0],
            &archive.roots[3],
            Some(&tail)
        ));
        assert!(!selection(&archive.values[0], &archive.roots[3], None));
        assert!(!selection(
            &archive.values[0],
            &archive.roots[2],
            Some(&tail)
        ));
        assert!(!selection(
            &archive.values[1],
            &archive.roots[3],
            Some(&tail)
        ));
        assert!(!check_selection(
            &archive.context,
            3,
            3,
            &archive.values[0],
            &archive.roots[0],
            &archive.roots[3],
            None,
        ));
    }
}
