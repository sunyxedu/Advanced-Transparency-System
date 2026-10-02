use std::collections::BTreeMap;
use super::*;

#[derive(Clone, Copy)]
struct OracleNode { root: Hash, label: Option<SharedLabel> }
struct Fixture { context: SharedContext, events: Vec<Event>, nodes: BTreeMap<(usize, u32), OracleNode> }
fn hash(bytes: &[u8]) -> Hash { Sha256::digest(bytes).into() }
fn number(bytes: &mut Vec<u8>, value: usize) { bytes.extend((value as u64).to_be_bytes()); }
fn key(value: usize) -> Hash { hash(&(value as u64).to_be_bytes()) }

// Independent aligned-range cover, with no use of production cover/range_cover.
fn ranges(mut start: usize, end: usize) -> Vec<Interval> {
    let mut result = Vec::new();
    while start < end {
        let mut height = 0;
        let mut size = 1;
        while size <= (end - start) / 2 && start % (size * 2) == 0 { size *= 2; height += 1; }
        result.push(Interval { start, height }); start += size;
    }
    result
}

impl Fixture {
    fn new(pattern: usize, count: usize) -> Self {
        let log = [37; 32];
        let context = SharedContext::new(log);
        let mut binding = b"ats-shared/chronology-profile/v1\0".to_vec(); binding.extend(log);
        assert_eq!(context.binding(), hash(&binding));
        let events: Vec<_> = (0..count).map(|i| Event {
            key: key(match pattern { 0 => i, 1 => 0, 2 => (i / 4) % 3, _ => i % 3 }),
            record: hash(format!("shared-record/{i}").as_bytes()),
        }).collect();
        let mut nodes = BTreeMap::<(usize, u32), OracleNode>::new();
        for height in 0..=count.ilog2() {
            let size = 1 << height;
            for start in (0..=count - size).step_by(size) {
                let end = start + size;
                let slice = &events[start..end];
                let uniform = slice.iter().all(|event| event.key == slice[0].key);
                let mut bytes = Vec::new();
                let label = if height == 0 {
                    bytes.extend(b"ats-counter/group-leaf/v1\0"); bytes.extend(context.binding());
                    bytes.extend(slice[0].key); number(&mut bytes, start); bytes.extend(slice[0].record);
                    None
                } else {
                    let left = nodes[&(start, height - 1)].root;
                    let right = nodes[&(start + size / 2, height - 1)].root;
                    let label = if uniform {
                        bytes.extend(b"ats-counter/group-branch/v1\0"); bytes.extend(context.binding()); bytes.extend(slice[0].key);
                        for value in [size, start, end - 1, start, height as usize] { number(&mut bytes, value); }
                        SharedLabel::SingleKey(slice[0].key)
                    } else {
                        // Opaque indexed-header fixture derived from actual source
                        // bytes. This is intentionally not a counter protocol.
                        let mut header = b"fixture/indexed-source/v1\0".to_vec();
                        for event in slice { header.extend(event.key); header.extend(event.record); }
                        let header = hash(&header);
                        bytes.extend(b"ats-shared/indexed-branch/v1\0"); bytes.extend(context.binding());
                        number(&mut bytes, start); number(&mut bytes, height as usize); bytes.extend(header);
                        SharedLabel::Indexed(header)
                    };
                    bytes.extend(left); bytes.extend(right); Some(label)
                };
                nodes.insert((start, height), OracleNode { root: hash(&bytes), label });
            }
        }
        Self { context, events, nodes }
    }
    fn node(&self, interval: Interval) -> OracleNode { self.nodes[&(interval.start, interval.height)] }
    fn children(&self, interval: Interval) -> [Hash; 2] {
        let half = (1usize << interval.height) / 2;
        [self.nodes[&(interval.start, interval.height - 1)].root,
            self.nodes[&(interval.start + half, interval.height - 1)].root]
    }
    fn roots(&self, count: usize) -> Vec<Hash> { ranges(0, count).iter().map(|&i| self.node(i).root).collect() }
    // Byte-level checkpoint oracle also avoids production fold/checkpoint code.
    fn checkpoint(&self, count: usize) -> Checkpoint {
        let mut bytes = b"ats-counter/peak-empty/v1\0".to_vec(); bytes.extend(self.context.binding());
        let mut folded = hash(&bytes);
        for interval in ranges(0, count) {
            let mut bytes = b"ats-counter/peak-fold/v1\0".to_vec(); bytes.extend(self.context.binding());
            number(&mut bytes, interval.start); number(&mut bytes, interval.height as usize);
            bytes.extend(folded); bytes.extend(self.node(interval).root); folded = hash(&bytes);
        }
        let mut bytes = b"ats-counter/checkpoint/v2\0".to_vec(); bytes.extend(self.context.binding());
        number(&mut bytes, count); bytes.extend(folded);
        Checkpoint { count, root: hash(&bytes) }
    }
    fn path(&self, mut from: Interval, to: Interval) -> Vec<SharedStep> {
        assert!(to.contains(from));
        let mut steps = Vec::new();
        while from != to {
            let size = 2usize << from.height;
            let start = from.start / size * size;
            let upper = Interval { start, height: from.height + 1 };
            let sibling = Interval { start: if from.start == start { start + size / 2 } else { start }, height: from.height };
            steps.push(SharedStep { label: self.node(upper).label.unwrap(), sibling: self.node(sibling).root }); from = upper;
        }
        steps
    }
    fn source(&self, count: usize, position: usize) -> SharedSourceProof {
        let target = Interval { start: position, height: 0 };
        let ancestor = ranges(0, count).into_iter().find(|interval| interval.contains(target)).unwrap();
        SharedSourceProof { event: self.events[position], inclusion: SharedIntervalProof {
            roots: self.roots(count), path: self.path(target, ancestor) } }
    }
    fn extension(&self, old: usize, new: usize) -> SharedExtensionProof {
        let old_intervals = ranges(0, old);
        let suffix = ranges(old, new);
        let mut labels = Vec::new();
        let mut stack = Vec::<Interval>::new();
        for interval in old_intervals.into_iter().chain(suffix.iter().copied()) {
            stack.push(interval);
            while stack.len() >= 2 {
                let n = stack.len(); let a = stack[n - 2]; let b = stack[n - 1]; let size = 1usize << a.height;
                if a.height != b.height || a.start % (2 * size) != 0 || b.start != a.start + size { break; }
                let upper = Interval { start: a.start, height: a.height + 1 };
                labels.push(self.node(upper).label.unwrap()); stack.truncate(n - 2); stack.push(upper);
            }
        }
        assert_eq!(stack, ranges(0, new));
        SharedExtensionProof { old_roots: self.roots(old), suffix_roots: suffix.into_iter().map(|i| self.node(i).root).collect(), merge_labels: labels }
    }
}

fn change_kind(label: SharedLabel) -> SharedLabel {
    match label { SharedLabel::SingleKey(value) => SharedLabel::Indexed(value), SharedLabel::Indexed(value) => SharedLabel::SingleKey(value) }
}

#[test]
fn shared_roots_source_paths_and_extensions_match_independent_byte_oracles_at_original_counts() {
    let mut nodes = 0;
    let mut inclusions = 0;
    let mut extensions = 0;
    for pattern in 0..4 {
        // Every queried prefix has additional source material available, so
        // generation must use the requested original geometry.
        let fixture = Fixture::new(pattern, 81);
        let context = fixture.context;
        for (&(start, height), node) in &fixture.nodes {
            let interval = Interval { start, height };
            let actual = match node.label {
                None => shared_leaf(context, start, fixture.events[start]),
                Some(label) => shared_branch(context, interval, label, fixture.children(interval)),
            };
            assert_eq!(actual, Some(node.root)); nodes += 1;
        }
        for new in 0..=65 {
            let cp = fixture.checkpoint(new);
            assert_eq!(shared_checkpoint(context, new, &fixture.roots(new)), Some(cp));
            for position in 0..new {
                let proof = fixture.source(new, position);
                assert_eq!(verify_shared_source(context, cp, position, &proof), Some(fixture.events[position]));
                let mut bad = proof.clone(); bad.event.key[0] ^= 1;
                assert!(verify_shared_source(context, cp, position, &bad).is_none());
                let mut bad = proof.clone(); bad.event.record[0] ^= 1;
                assert!(verify_shared_source(context, cp, position, &bad).is_none());
                if let Some(step) = proof.inclusion.path.first() {
                    let mut bad = proof.clone(); bad.inclusion.path[0].label = change_kind(step.label);
                    assert!(verify_shared_source(context, cp, position, &bad).is_none());
                    let mut bad = proof.clone(); bad.inclusion.path[0].sibling[0] ^= 1;
                    assert!(verify_shared_source(context, cp, position, &bad).is_none());
                }
                let mut extra = proof.clone(); extra.inclusion.path.push(SharedStep { label: SharedLabel::Indexed([0; 32]), sibling: [0; 32] });
                assert!(verify_shared_source(context, cp, position, &extra).is_none()); inclusions += 1;
            }
            for old in 0..=new {
                let before = fixture.checkpoint(old);
                let proof = fixture.extension(old, new);
                assert!(verify_shared_extension(context, before, cp, &proof));
                if old < new { assert!(!verify_shared_extension(context, cp, before, &proof)); }
                if !proof.old_roots.is_empty() {
                    let mut bad = proof.clone(); bad.old_roots[0][0] ^= 1;
                    assert!(!verify_shared_extension(context, before, cp, &bad));
                }
                if !proof.suffix_roots.is_empty() {
                    let mut bad = proof.clone(); bad.suffix_roots[0][0] ^= 1;
                    assert!(!verify_shared_extension(context, before, cp, &bad));
                }
                if !proof.merge_labels.is_empty() {
                    let mut bad = proof.clone(); bad.merge_labels[0] = change_kind(bad.merge_labels[0]);
                    assert!(!verify_shared_extension(context, before, cp, &bad));
                    let mut bad = proof.clone(); bad.merge_labels.pop();
                    assert!(!verify_shared_extension(context, before, cp, &bad));
                }
                let mut extra = proof.clone(); extra.merge_labels.push(SharedLabel::Indexed([0; 32]));
                assert!(!verify_shared_extension(context, before, cp, &extra));
                let bits = (usize::BITS - new.leading_zeros()) as usize;
                assert!(proof.old_roots.len() <= bits && proof.suffix_roots.len() <= 2 * bits && proof.merge_labels.len() <= 3 * bits);
                extensions += 1;
            }
        }
    }
    // Per fixture: 81 leaves + (81-popcount(81)) aligned internal nodes.
    assert_eq!(nodes, 4 * (81 + 78));
    assert_eq!(inclusions, 8580);
    assert_eq!(extensions, 8844);
}

#[test]
fn dense_groups_share_exact_roots_but_summary_certificates_must_bind_the_key() {
    let mut certificates = 0;
    for pattern in 0..4 {
        let fixture = Fixture::new(pattern, 81);
        for (&(start, height), node) in &fixture.nodes {
            if matches!(node.label, Some(SharedLabel::Indexed(_))) { continue; }
            let interval = Interval { start, height };
            let end = interval.end().unwrap();
            let ancestor = ranges(0, 81).into_iter().find(|i| i.contains(interval)).unwrap();
            let root = fixture.node(ancestor).root;
            let query = fixture.events[start].key;
            let occurrences: Vec<_> = (start..end).map(|position| Occurrence { position, record: fixture.events[position].record }).collect();
            let group = Group { count: end - start, first: start, last: end - 1, hash: node.root };
            let path = fixture.path(interval, ancestor);
            assert_eq!(verify_shared_dense_history(fixture.context, ancestor, root, &query, &occurrences, &path), Some(group));
            let birth = if height == 0 { SharedDenseBirth::Leaf { record: fixture.events[start].record } }
                else { SharedDenseBirth::Branch { children: fixture.children(interval) } };
            let proof = SharedDenseCertificate { birth, path };
            assert!(verify_shared_dense_summary(fixture.context, ancestor, root, &query, group, &proof));
            let wrong_key = key(9999);
            assert!(!verify_shared_dense_summary(fixture.context, ancestor, root, &wrong_key, group, &proof));
            assert!(verify_shared_dense_history(fixture.context, ancestor, root, &wrong_key, &occurrences, &proof.path).is_none());
            let mut bad_group = group; bad_group.count -= 1;
            assert!(!verify_shared_dense_summary(fixture.context, ancestor, root, &query, bad_group, &proof));
            let mut omitted = occurrences.clone(); omitted.pop();
            assert!(verify_shared_dense_history(fixture.context, ancestor, root, &query, &omitted, &proof.path).is_none());
            let mut bad = proof.clone();
            bad.birth = match birth {
                SharedDenseBirth::Leaf { mut record } => { record[0] ^= 1; SharedDenseBirth::Leaf { record } }
                SharedDenseBirth::Branch { mut children } => { children[0][0] ^= 1; SharedDenseBirth::Branch { children } }
            };
            assert!(!verify_shared_dense_summary(fixture.context, ancestor, root, &query, group, &bad));
            if height > 0 {
                let children = fixture.children(interval);
                assert_eq!(verify_shared_single_key_summary(fixture.context, interval, node.root, &query, &query, children),
                    Some(SummaryAnswer { count: group.count, last: Some(group.last) }));
                assert_eq!(verify_shared_single_key_summary(fixture.context, interval, node.root, &wrong_key, &query, children), Some(SummaryAnswer::default()));
                assert!(verify_shared_single_key_summary(fixture.context, interval, node.root, &query, &wrong_key, children).is_none());
            }
            certificates += 1;
        }
    }
    // All 324 leaves, 78 hot internal nodes, and 40+20 four-key-block nodes.
    assert_eq!(certificates, 324 + 78 + 40 + 20);
}

#[test]
fn dense_subgroup_membership_is_not_ancestor_completeness_and_partial_groups_are_not_dense() {
    let fixture = Fixture::new(1, 8);
    let context = fixture.context;
    let ancestor = Interval { start: 0, height: 3 };
    let birth = Interval { start: 0, height: 1 };
    let key = fixture.events[0].key;
    let values: Vec<_> = (0..2).map(|position| Occurrence { position, record: fixture.events[position].record }).collect();
    let group = verify_shared_dense_history(context, ancestor, fixture.node(ancestor).root, &key, &values, &fixture.path(birth, ancestor)).unwrap();
    assert_eq!(group.count, 2); // The authenticated ancestor actually has eight.
    let partial = [values[0], Occurrence { position: 2, record: fixture.events[2].record }];
    let partial_group = summarize_group(&context.binding(), &key, &partial).unwrap().0.unwrap();
    let interval = Interval { start: 0, height: 2 };
    // Even comparison to its own valid group hash cannot make it dense.
    assert!(verify_shared_dense_history(context, interval, partial_group.hash, &key, &partial, &[]).is_none());
    let proof = SharedDenseCertificate { birth: SharedDenseBirth::Branch { children: [values[0].record, partial[1].record] }, path: vec![] };
    assert!(!verify_shared_dense_summary(context, interval, partial_group.hash, &key, partial_group, &proof));
}

#[test]
fn false_single_key_label_needs_semantic_audit_even_with_valid_source_extension() {
    let fixture = Fixture::new(0, 2);
    let context = fixture.context;
    let interval = Interval { start: 0, height: 1 };
    let children = fixture.children(interval);
    let false_label = SharedLabel::SingleKey(fixture.events[0].key);
    let false_root = shared_branch(context, interval, false_label, children).unwrap();
    assert_ne!(false_root, fixture.node(interval).root); // Independent source reconstruction rejects it.
    let false_cp = shared_checkpoint(context, 2, &[false_root]).unwrap();
    assert_eq!(verify_shared_single_key_summary(context, interval, false_root, &fixture.events[1].key, &fixture.events[0].key, children), Some(SummaryAnswer::default()));
    let mut source = fixture.source(2, 1); source.inclusion.roots[0] = false_root; source.inclusion.path[0].label = false_label;
    assert_eq!(verify_shared_source(context, false_cp, 1, &source), Some(fixture.events[1]));
    let mut extension = fixture.extension(1, 2); extension.merge_labels[0] = false_label;
    assert!(verify_shared_extension(context, fixture.checkpoint(1), false_cp, &extension));
    let values: Vec<_> = (0..2).map(|position| Occurrence { position, record: fixture.events[position].record }).collect();
    assert!(verify_shared_dense_history(context, interval, false_root, &fixture.events[0].key, &values, &[]).is_none());
}

#[test]
fn shared_proofs_reject_wrong_profiles_geometry_and_surplus_data() {
    let fixture = Fixture::new(2, 81);
    let context = fixture.context;
    let cp = fixture.checkpoint(39);
    let proof = fixture.source(39, 9);
    assert!(verify_shared_source(SharedContext::new([38; 32]), cp, 9, &proof).is_none());
    assert!(verify_shared_source(SharedContext::new(context.binding()), cp, 9, &proof).is_none());
    assert!(verify_shared_source(context, Checkpoint { count: 40, ..cp }, 9, &proof).is_none());
    assert!(verify_shared_source(context, cp, 39, &proof).is_none());
    let mut surplus = proof.clone(); surplus.inclusion.roots.push([0; 32]);
    assert!(verify_shared_source(context, cp, 9, &surplus).is_none());
    let extension = fixture.extension(13, 39);
    assert!(!verify_shared_extension(SharedContext::new([0; 32]), fixture.checkpoint(13), cp, &extension));
    let same = fixture.extension(39, 39);
    assert!(!verify_shared_extension(context, cp, Checkpoint { root: [0; 32], ..cp }, &same));
    for interval in [Interval { start: 1, height: 1 }, Interval { start: 0, height: 0 },
        Interval { start: 0, height: usize::BITS }, Interval { start: usize::MAX - 1, height: 1 }] {
        assert!(shared_branch(context, interval, SharedLabel::SingleKey([0; 32]), [[0; 32]; 2]).is_none());
        assert!(shared_branch(context, interval, SharedLabel::Indexed([0; 32]), [[0; 32]; 2]).is_none());
    }
    assert!(shared_leaf(context, usize::MAX, fixture.events[0]).is_none());
    assert!(verify_shared_path(context, Interval { start: 0, height: 2 }, Interval { start: 0, height: 1 }, [0; 32], &[]).is_none());
    assert!(!verify_shared_interval(context, cp, Interval { start: 1, height: 1 }, [0; 32], &proof.inclusion));
}
