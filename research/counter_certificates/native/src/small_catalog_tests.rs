use super::*;
use crate::{Event, SharedExtensionProof, SharedIntervalProof, SharedSourceProof, shared_checkpoint,
    verify_shared_extension, verify_shared_interval, verify_shared_source};
use std::collections::BTreeMap;

fn digest(bytes: &[u8]) -> Hash { Sha256::digest(bytes).into() }
fn key(label: usize) -> Hash { digest(&(label as u64).to_be_bytes()) }
fn number(bytes: &mut Vec<u8>, value: usize) { bytes.extend((value as u64).to_be_bytes()); }

// Recursive source-only group definition, with independently encoded hash input.
fn group(context: Hash, key: Hash, occurrences: &[Occurrence]) -> Group {
    let mut result = Group { count: occurrences.len(), first: occurrences[0].position,
        last: occurrences.last().unwrap().position, hash: [0; 32] };
    let mut bytes = Vec::new();
    if occurrences.len() == 1 {
        bytes.extend(b"ats-counter/group-leaf/v1\0"); bytes.extend(context); bytes.extend(key);
        number(&mut bytes, result.first); bytes.extend(occurrences[0].record);
    } else {
        let height = usize::BITS - (result.first ^ result.last).leading_zeros();
        let start = result.first / (1 << height) * (1 << height);
        let mid = start + (1 << (height - 1));
        let split = occurrences.iter().take_while(|occurrence| occurrence.position < mid).count();
        let left = group(context, key, &occurrences[..split]);
        let right = group(context, key, &occurrences[split..]);
        bytes.extend(b"ats-counter/group-branch/v1\0"); bytes.extend(context); bytes.extend(key);
        for value in [result.count, result.first, result.last, start, height as usize] { number(&mut bytes, value); }
        bytes.extend(left.hash); bytes.extend(right.hash);
    }
    result.hash = digest(&bytes); result
}
fn catalog(context: Hash, interval: Interval, entries: &[SmallCatalogEntry]) -> Hash {
    let mut bytes = b"ats-small/catalog-header/v1\0".to_vec(); bytes.extend(context);
    for value in [interval.start, interval.height as usize, entries.len()] { number(&mut bytes, value); }
    for entry in entries {
        bytes.extend(entry.key);
        for value in [entry.group.count, entry.group.first, entry.group.last] { number(&mut bytes, value); }
        bytes.extend(entry.group.hash); bytes.extend(entry.last_record);
    }
    assert_eq!(bytes.len(), b"ats-small/catalog-header/v1\0".len() + 32 + 24 + 120 * entries.len());
    digest(&bytes)
}
fn ranges(mut start: usize, end: usize) -> Vec<Interval> {
    let mut result = Vec::new();
    while start < end {
        let (mut height, mut size) = (0, 1);
        while size <= (end - start) / 2 && start % (2 * size) == 0 { size *= 2; height += 1; }
        result.push(Interval { start, height }); start += size;
    }
    result
}

struct Node { root: Hash, label: Option<SharedLabel>, entries: Vec<SmallCatalogEntry> }
struct Fixture { context: SmallCatalogContext, events: Vec<Event>, nodes: BTreeMap<(usize, u32), Node> }
impl Fixture {
    fn new(limit: u8, pattern: usize) -> Self {
        let log = [57; 32];
        let context = SmallCatalogContext::new(log, limit).unwrap();
        let mut profile = b"ats-small/catalog-profile/v1\0".to_vec(); profile.extend(log); profile.push(limit);
        let mut shared = b"ats-shared/chronology-profile/v1\0".to_vec(); shared.extend(digest(&profile));
        assert_eq!(context.chronology().binding(), digest(&shared));
        let events: Vec<_> = (0..65).map(|i| Event {
            key: key(match pattern { 0 => i, 1 => 0, 2 => i % 2, 3 => i % 3, 4 => i % 4,
                5 => if i % 2 == 0 { 0 } else { 1 + i / 2 }, _ => (i / 4) % 3 }),
            record: digest(format!("small-catalog/{i}").as_bytes()),
        }).collect();
        let mut nodes = BTreeMap::<(usize, u32), Node>::new();
        for height in 0..=6 {
            let size = 1 << height;
            for start in (0..=events.len() - size).step_by(size) {
                let interval = Interval { start, height };
                let mut histories = BTreeMap::<Hash, Vec<Occurrence>>::new();
                for (offset, event) in events[start..start + size].iter().enumerate() {
                    histories.entry(event.key).or_default().push(Occurrence { position: start + offset, record: event.record });
                }
                let entries: Vec<_> = histories.iter().map(|(&key, occurrences)| SmallCatalogEntry {
                    key, group: group(context.chronology().binding(), key, occurrences),
                    last_record: occurrences.last().unwrap().record,
                }).collect();
                let (root, label) = if entries.len() == 1 {
                    (entries[0].group.hash, (height != 0).then_some(SharedLabel::SingleKey(entries[0].key)))
                } else {
                    let header = if entries.len() <= usize::from(limit) { catalog(context.chronology().binding(), interval, &entries) }
                    else {
                        // Large-node headers remain opaque in this isolated test.
                        let mut bytes = b"fixture/large-source-header/v1\0".to_vec();
                        for event in &events[start..start + size] { bytes.extend(event.key); bytes.extend(event.record); }
                        digest(&bytes)
                    };
                    let mut bytes = b"ats-shared/indexed-branch/v1\0".to_vec(); bytes.extend(context.chronology().binding());
                    number(&mut bytes, start); number(&mut bytes, height as usize); bytes.extend(header);
                    bytes.extend(nodes[&(start, height - 1)].root);
                    bytes.extend(nodes[&(start + size / 2, height - 1)].root);
                    (digest(&bytes), Some(SharedLabel::Indexed(header)))
                };
                nodes.insert((start, height), Node { root, label, entries });
            }
        }
        Self { context, events, nodes }
    }
    fn node(&self, interval: Interval) -> &Node { &self.nodes[&(interval.start, interval.height)] }
    fn opening(&self, interval: Interval) -> SmallCatalogOpening {
        let size = 1 << (interval.height - 1);
        SmallCatalogOpening { entries: self.node(interval).entries.clone(),
            children: [self.nodes[&(interval.start, interval.height - 1)].root,
                self.nodes[&(interval.start + size, interval.height - 1)].root] }
    }
    fn history(&self, interval: Interval, key: Hash) -> Vec<Occurrence> {
        (interval.start..interval.start + (1 << interval.height)).filter_map(|position| {
            let event = self.events[position]; (event.key == key).then_some(Occurrence { position, record: event.record })
        }).collect()
    }
    fn path(&self, mut interval: Interval, ancestor: Interval) -> Vec<SharedStep> {
        let mut path = Vec::new();
        while interval != ancestor {
            let sibling = self.nodes[&(interval.start ^ (1 << interval.height), interval.height)].root;
            interval = Interval { start: interval.start / (2 << interval.height) * (2 << interval.height), height: interval.height + 1 };
            path.push(SharedStep { label: self.node(interval).label.unwrap(), sibling });
        }
        path
    }
}

#[test]
fn exact_catalogs_match_independent_source_groups_headers_and_original_interval_roots() {
    let (mut catalogs, mut queries, mut births) = (0, 0, 0);
    for limit in [2, 3, 4] {
        for pattern in 0..7 {
            let fixture = Fixture::new(limit, pattern);
            let context = fixture.context;
            for (&(start, height), node) in &fixture.nodes {
                if !(2..=usize::from(limit)).contains(&node.entries.len()) { continue; }
                let interval = Interval { start, height };
                let opening = fixture.opening(interval);
                assert_eq!(small_catalog_root(context, interval, &opening), Some(node.root));
                assert_eq!(node.label, small_catalog_digest(context, interval, &opening.entries).map(SharedLabel::Indexed));
                catalogs += 1;
                // The fixture contains future source records; this proof uses
                // only the original end-boundary cover and its immutable nodes.
                let count = start + (1 << height);
                let roots: Vec<_> = ranges(0, count).iter().map(|&i| fixture.node(i).root).collect();
                let cp = shared_checkpoint(context.chronology(), count, &roots).unwrap();
                let ancestor = *ranges(0, count).iter().find(|i| i.contains(interval)).unwrap();
                assert!(verify_shared_interval(context.chronology(), cp, interval, node.root,
                    &SharedIntervalProof { roots, path: fixture.path(interval, ancestor) }));
                for label in [0, 1, 2, 3, 4, 5, 999] {
                    let query = key(label); let history = fixture.history(interval, query);
                    let expected = node.entries.iter().find(|entry| entry.key == query).copied();
                    assert_eq!(verify_small_catalog(context, interval, node.root, &query, &opening), Some(expected));
                    assert_eq!(expected.map(SmallCatalogEntry::latest), history.last().copied());
                    assert!(verify_small_history(context, interval, node.root, &query, &history, &opening));
                    queries += 1;
                }
                for entry in &node.entries {
                    if entry.group.birth() != Some(interval) { continue; }
                    let history = fixture.history(interval, entry.key);
                    for h in height..=6 {
                        let size = 1 << h; let ancestor = Interval { start: start / size * size, height: h };
                        if ancestor.start + size > fixture.events.len() { continue; }
                        let proof = SmallGroupCertificate { birth: opening.clone(), path: fixture.path(interval, ancestor) };
                        assert_eq!(verify_small_group(context, ancestor, fixture.node(ancestor).root, &entry.key, entry.group, &proof), Some(entry.latest()));
                        assert_eq!(verify_small_group_history(context, ancestor, fixture.node(ancestor).root, &entry.key, &history, &proof), Some(entry.group));
                        births += 1;
                    }
                }
            }
        }
    }
    assert_eq!((catalogs, queries, births), (752, 5264, 1638));
}

#[test]
fn small_catalogs_reject_changed_payloads_shape_context_and_native_overflow() {
    let fixture = Fixture::new(2, 2); let context = fixture.context;
    let interval = Interval { start: 0, height: 4 }; let root = fixture.node(interval).root;
    let opening = fixture.opening(interval); let query = key(0);
    let reject = |bad: &SmallCatalogOpening| assert!(verify_small_catalog(context, interval, root, &query, bad).is_none());
    let mut bad = opening.clone(); bad.entries.clear(); reject(&bad);
    let mut bad = opening.clone(); bad.entries.pop(); reject(&bad);
    let mut bad = opening.clone(); bad.entries.extend(opening.entries.clone()); reject(&bad);
    let mut bad = opening.clone(); bad.entries.reverse(); reject(&bad);
    let mut bad = opening.clone(); bad.entries[0].key = bad.entries[1].key; reject(&bad);
    for field in 0..7 {
        let mut bad = opening.clone(); let entry = &mut bad.entries[0];
        match field { 0 => entry.group.count = 0, 1 => entry.group.count += 1,
            2 => entry.group.first = usize::MAX, 3 => entry.group.last = 16,
            4 => entry.group.hash[0] ^= 1, 5 => entry.last_record[0] ^= 1, _ => entry.key[0] ^= 1 }
        reject(&bad);
    }
    for child in 0..2 { let mut bad = opening.clone(); bad.children[child][0] ^= 1; reject(&bad); }
    for context in [SmallCatalogContext::new([58; 32], 2).unwrap(), SmallCatalogContext::new([57; 32], 3).unwrap()] {
        assert!(verify_small_catalog(context, interval, root, &query, &opening).is_none());
    }
    for interval in [Interval { start: 1, height: 4 }, Interval { start: 0, height: 0 },
        Interval { start: 0, height: usize::BITS }, Interval { start: usize::MAX - 1, height: 1 }] {
        assert!(small_catalog_root(context, interval, &opening).is_none());
    }
    for limit in [0, 1, 5, 255] { assert!(SmallCatalogContext::new([0; 32], limit).is_none()); }
    let size = 1usize << (usize::BITS - 1);
    let interval = Interval { start: 0, height: usize::BITS - 1 };
    let mut overflow = opening.clone();
    for entry in &mut overflow.entries { entry.group.count = size; entry.group.first = 0; entry.group.last = size - 1; }
    assert!(small_catalog_root(context, interval, &overflow).is_none());
    let interval = Interval { start: 0, height: 4 };
    let history = fixture.history(interval, query);
    let mut bad = history.clone(); bad.pop(); assert!(!verify_small_history(context, interval, root, &query, &bad, &opening));
    let mut bad = history.clone(); bad[0].record[0] ^= 1; assert!(!verify_small_history(context, interval, root, &query, &bad, &opening));
    let mut bad = history.clone(); bad.swap(0, 1); assert!(!verify_small_history(context, interval, root, &query, &bad, &opening));
    assert!(!verify_small_history(context, interval, root, &key(999), &history, &opening));
}

#[test]
fn small_birth_certificates_authenticate_latest_but_not_ancestor_completeness() {
    // A fixed one-label raw stream projects to marker/key alternation. This
    // fixture models those mapped keys, not a complete raw mapper/certificate.
    let fixture = Fixture::new(2, 2); let context = fixture.context;
    let birth = Interval { start: 0, height: 2 }; let ancestor = Interval { start: 0, height: 5 };
    let query = key(1); let opening = fixture.opening(birth);
    let entry = *opening.entries.iter().find(|entry| entry.key == query).unwrap();
    let root = fixture.node(ancestor).root;
    let proof = SmallGroupCertificate { birth: opening, path: fixture.path(birth, ancestor) };
    assert_eq!(entry.group.count, 2);
    assert_eq!(verify_small_group(context, ancestor, root, &query, entry.group, &proof), Some(entry.latest()));
    let complete = fixture.history(ancestor, query); assert_eq!(complete.len(), 16);
    assert!(verify_small_group_history(context, ancestor, root, &query, &complete, &proof).is_none());
    let whole = fixture.opening(ancestor);
    assert_eq!(whole.entries.len(), 2);
    assert_eq!(verify_small_catalog(context, ancestor, root, &query, &whole).unwrap().unwrap().latest(), *complete.last().unwrap());
    // Direct latest binding uses the two-entry catalog and two child hashes,
    // without enumerating history or adding a source path for that payload.
    for field in 0..4 {
        let mut bad = proof.clone();
        match field { 0 => bad.path[0].sibling[0] ^= 1, 1 => bad.path[0].label = SharedLabel::SingleKey(query),
            2 => bad.birth.entries[0].last_record[0] ^= 1, _ => { bad.path.pop(); } }
        assert!(verify_small_group(context, ancestor, root, &query, entry.group, &bad).is_none());
    }
    assert!(verify_small_group(context, ancestor, root, &key(0), entry.group, &proof).is_none());
    let mut wrong = entry.group; wrong.count += 1;
    assert!(verify_small_group(context, ancestor, root, &query, wrong, &proof).is_none());
    let singleton = fixture.node(Interval { start: 1, height: 0 }).entries[0].group;
    assert!(verify_small_group(context, ancestor, root, &query, singleton, &proof).is_none());
}

#[test]
fn false_exact_catalog_can_have_valid_source_extension_until_semantic_rebuild_rejects_it() {
    let fixture = Fixture::new(2, 2); let context = fixture.context;
    let interval = Interval { start: 0, height: 2 }; let mut false_opening = fixture.opening(interval);
    let omitted = false_opening.entries[0].key;
    false_opening.entries[0].key = key(999); false_opening.entries.sort_by_key(|entry| entry.key);
    let forged = small_catalog_root(context, interval, &false_opening).unwrap();
    assert_ne!(forged, fixture.node(interval).root);
    assert_eq!(verify_small_catalog(context, interval, forged, &omitted, &false_opening), Some(None));
    let old = shared_checkpoint(context.chronology(), 4, &[forged]).unwrap();
    let position = (0..4).find(|&position| fixture.events[position].key == omitted).unwrap();
    let mut path = fixture.path(Interval { start: position, height: 0 }, interval);
    path.last_mut().unwrap().label = SharedLabel::Indexed(small_catalog_digest(context, interval, &false_opening.entries).unwrap());
    let source = SharedSourceProof { event: fixture.events[position], inclusion: SharedIntervalProof { roots: vec![forged], path } };
    assert_eq!(verify_shared_source(context.chronology(), old, position, &source), Some(fixture.events[position]));
    let parent = Interval { start: 0, height: 3 }; let label = fixture.node(parent).label.unwrap();
    let right = fixture.node(Interval { start: 4, height: 2 }).root;
    let new_root = shared_branch(context.chronology(), parent, label, [forged, right]).unwrap();
    let new = shared_checkpoint(context.chronology(), 8, &[new_root]).unwrap();
    assert!(verify_shared_extension(context.chronology(), old, new,
        &SharedExtensionProof { old_roots: vec![forged], suffix_roots: vec![right], merge_labels: vec![label] }));
    let independently_rebuilt = shared_checkpoint(context.chronology(), 4, &[fixture.node(interval).root]).unwrap();
    assert_ne!(old, independently_rebuilt);
}
