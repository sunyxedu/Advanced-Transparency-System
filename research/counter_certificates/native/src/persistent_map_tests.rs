use super::*;
use std::collections::{BTreeMap, BTreeSet};

fn key(label: usize) -> Hash { Sha256::digest(label.to_be_bytes()).into() }
fn event(position: usize, label: usize) -> Event { Event { key: key(label), record: Sha256::digest(format!("record/{position}").as_bytes()).into() } }
fn value(context: &Hash, key: &Hash, occurrences: &[Occurrence]) -> HistoryValue {
    let mut head = empty_chain(context, key);
    for (index, &occurrence) in occurrences.iter().enumerate() { head = chain_step(context, key, head, index + 1, occurrence); }
    HistoryValue { count: occurrences.len(), head, last: *occurrences.last().unwrap() }
}
// Rebuild the entire canonical trie from the sorted distinct key set. No
// persistent nodes, insertion paths, snapshots or posting metadata are read.
fn subtree(context: &Hash, entries: &[(Hash, HistoryValue)]) -> Hash {
    if entries.is_empty() { return empty_map(context); }
    if entries.len() == 1 { return leaf_hash(context, &entries[0].0, entries[0].1); }
    let mut bit = 0u16;
    while direction(&entries[0].0, bit) == direction(&entries[entries.len() - 1].0, bit) { bit += 1; }
    let split = entries.partition_point(|(key, _)| direction(key, bit) == 0);
    assert!(split > 0 && split < entries.len());
    branch_hash(context, bit, [subtree(context, &entries[..split]), subtree(context, &entries[split..])])
}
fn oracle(context: &Hash, events: &[Event]) -> (Checkpoint, BTreeMap<Hash, Vec<Occurrence>>) {
    let mut values: BTreeMap<Hash, Vec<Occurrence>> = BTreeMap::new();
    for (position, event) in events.iter().enumerate() { values.entry(event.key).or_default().push(Occurrence { position, record: event.record }); }
    let entries: Vec<_> = values.iter().map(|(key, history)| (*key, value(context, key, history))).collect();
    (wrapped(context, events.len(), subtree(context, &entries)), values)
}

#[test]
fn persistent_histories_match_sorted_reconstruction_at_original_prefixes() {
    for pattern in 0..3 {
        let context = [18 + pattern; 32];
        let mut archive = PersistentHistoryMap::new(context);
        let mut events = Vec::new();
        let mut checkpoints = vec![archive.checkpoint(0).unwrap()];
        let mut saved = Vec::new();
        let mut distinct = BTreeSet::new();
        for position in 0..129 {
            let source = event(position, match pattern { 0 => position, 1 => 0, _ => position % 11 });
            let new = distinct.insert(source.key);
            let work = archive.append(source).unwrap();
            events.push(source);
            assert_eq!(work.new_key, new);
            assert!(work.branch_reads <= 256 && work.copied_branches <= 256);
            assert!(work.key_bytes_scanned <= 32);
            assert_eq!(work.source_event_reads, usize::from(position != 0));
            assert_eq!(archive.work().source_event_reads, position);
            assert_eq!(work.hashes, 3 + work.copied_branches + usize::from(new));
            assert_eq!(archive.work().hashes, 2 + 3 * events.len() + distinct.len() + archive.memory().branch_nodes);
            assert_eq!(archive.work().copied_branches, archive.memory().branch_nodes);
            assert_eq!(archive.memory().leaf_nodes, events.len());
            assert_eq!(archive.distinct(), distinct.len());
            let (expected, _) = oracle(&context, &events);
            let cp = archive.checkpoint(events.len()).unwrap();
            assert_eq!(cp, expected);
            checkpoints.push(cp);
            if [1, 17, 65, 129].contains(&events.len()) {
                saved.push((events.len(), archive.prove_history(events.len(), &key(0)).unwrap()));
            }
        }
        for count in 0..=events.len() {
            let (expected_cp, histories) = oracle(&context, &events[..count]);
            assert_eq!(archive.checkpoint(count).unwrap(), checkpoints[count]);
            assert_eq!(expected_cp, checkpoints[count]);
            for label in [0, 1, 3, 127, 999] {
                let query = key(label);
                let expected = histories.get(&query).cloned().unwrap_or_default();
                let (proof, work) = archive.prove_history(count, &query).unwrap();
                assert_eq!(verify_map_history(&context, checkpoints[count], &query, &proof), Some(expected.as_slice()));
                assert_eq!(work.output, expected.len());
                assert_eq!(work.posting_reads, expected.len());
                assert_eq!(work.source_event_reads, expected.len() + usize::from(count != 0));
                assert_eq!(work.branch_reads, proof.map.path.len());
                let (map, latest_work) = archive.prove_map(count, &query).unwrap();
                assert_eq!(verify_map_latest(&context, checkpoints[count], &query, &map), Some(expected.last().copied()));
                assert_eq!(latest_work.posting_reads, 0);
                assert_eq!(latest_work.source_event_reads, usize::from(count != 0));
                assert_eq!(latest_work.output, 0);
                for start in [0, count / 2, count, count + 1] {
                    let absent = start <= count && expected.last().is_none_or(|last| last.position < start);
                    assert_eq!(verify_map_suffix_absence(&context, checkpoints[count], &query, start, &map), absent);
                }
            }
        }
        for (count, expected) in saved { assert_eq!(archive.prove_history(count, &key(0)).unwrap(), expected); }
    }
}

#[test]
fn radix_path_copying_handles_all_256_key_bits_without_copying_old_subtrees() {
    let context = [37; 32];
    let mut archive = PersistentHistoryMap::new(context);
    let mut keys = vec![[0; 32]];
    archive.append(Event { key: keys[0], record: [0; 32] }).unwrap();
    for bit in 0..256usize {
        let mut key = [0; 32]; key[bit / 8] = 1 << (7 - bit % 8);
        let old_leaves = archive.leaves.len();
        let old_branches = archive.branches.len();
        let work = archive.append(Event { key, record: [bit as u8; 32] }).unwrap();
        assert_eq!(archive.leaves.len(), old_leaves + 1);
        assert_eq!(archive.branches.len(), old_branches + work.copied_branches);
        assert_eq!(work.copied_branches, bit + 1);
        keys.push(key);
    }
    let old = archive.checkpoint(257).unwrap();
    let mut saved = Vec::new();
    for key in &keys {
        let (proof, work) = archive.prove_map(257, key).unwrap();
        assert!(verify_map(&context, old, key, &proof).unwrap().is_some());
        assert_eq!(proof.path.len(), work.branch_reads);
        saved.push(proof);
    }
    assert_eq!(saved[0].path.len(), 256);
    let update = archive.append(Event { key: keys[0], record: [255; 32] }).unwrap();
    assert!(!update.new_key);
    assert_eq!(update.branch_reads, 256);
    assert_eq!(update.copied_branches, 256);
    for (key, proof) in keys.iter().zip(saved) { assert_eq!(archive.prove_map(257, key).unwrap().0, proof); }
    // Insert a new key differing at bit zero above an existing deep subtree.
    let mut other = PersistentHistoryMap::new(context);
    for bit in (128..256usize).rev() {
        let mut key = [0; 32]; key[bit / 8] = 1 << (7 - bit % 8);
        other.append(Event { key, record: [0; 32] }).unwrap();
    }
    let old_root = other.current.unwrap();
    let mut high = [0; 32]; high[0] = 128;
    let added = other.append(Event { key: high, record: [1; 32] }).unwrap();
    assert_eq!(added.copied_branches, 1);
    assert_eq!(other.branches[other.current.unwrap().index()].children[0], old_root);
    assert!(NodeRef::new(usize::MAX, false).is_err());
    assert!(NodeRef::new(usize::MAX / 2 + 1, true).is_err());
    assert_eq!(NodeRef::new(usize::MAX / 2, true).unwrap().index(), usize::MAX / 2);
}

#[test]
fn hot_key_latest_and_old_history_do_not_search_or_enumerate_future_postings() {
    let context = [59; 32];
    let mut archive = PersistentHistoryMap::new(context);
    let mut saved = None;
    for position in 0..4097 {
        let work = archive.append(event(position, 0)).unwrap();
        assert_eq!(work.copied_branches, 0);
        assert_eq!(work.branch_reads, 0);
        if position == 16 { saved = Some((archive.checkpoint(17).unwrap(), archive.prove_history(17, &key(0)).unwrap())); }
    }
    let (old, proof) = saved.unwrap();
    assert_eq!(archive.prove_history(17, &key(0)).unwrap(), proof);
    assert_eq!(verify_map_history(&context, old, &key(0), &proof.0).unwrap().len(), 17);
    let (latest, work) = archive.prove_map(4097, &key(0)).unwrap();
    assert_eq!(work.posting_reads, 0);
    assert_eq!(verify_map_latest(&context, archive.checkpoint(4097).unwrap(), &key(0), &latest).unwrap().unwrap().position, 4096);
    assert_eq!(archive.work().posting_tail_allocations, 1);
    assert_eq!(archive.memory().branch_nodes, 0);
    assert_eq!(archive.memory().distinct_keys, 1);
    assert!(archive.postings[0].tail.as_ref().unwrap().heap_bytes() >= 4096 * std::mem::size_of::<usize>());
    assert!(archive.memory().heap_bytes() > archive.memory().posting_tails);
}

#[test]
fn map_and_chain_proofs_reject_changed_paths_values_context_and_history_outputs() {
    let context = [68; 32];
    let mut archive = PersistentHistoryMap::new(context);
    for position in 0..37 { archive.append(event(position, position % 3)).unwrap(); }
    let cp = archive.checkpoint(29).unwrap();
    let (history, _) = archive.prove_history(29, &key(0)).unwrap();
    let mut variants = Vec::new();
    let mut bad = history.clone(); bad.occurrences.remove(0); variants.push(bad);
    let mut bad = history.clone(); bad.occurrences.push(bad.occurrences[0]); variants.push(bad);
    let mut bad = history.clone(); bad.occurrences.reverse(); variants.push(bad);
    let mut bad = history.clone(); bad.occurrences[0].position += 1; variants.push(bad);
    let mut bad = history.clone(); bad.occurrences[0].record[0] ^= 1; variants.push(bad);
    for bad in variants { assert!(verify_map_history(&context, cp, &key(0), &bad).is_none()); }
    let reject = |proof: &MapProof| assert!(verify_map(&context, cp, &key(0), proof).is_none());
    for field in 0..5 {
        let mut bad = history.map.clone();
        let terminal = bad.terminal.as_mut().unwrap();
        match field { 0 => terminal.0[0] ^= 1, 1 => terminal.1.count += 1,
            2 => terminal.1.head[0] ^= 1, 3 => terminal.1.last.position += 1, _ => terminal.1.last.record[0] ^= 1 }
        reject(&bad);
    }
    let mut bad = history.map.clone(); bad.terminal = None; reject(&bad);
    let mut bad = history.map.clone(); bad.path[0].sibling[0] ^= 1; reject(&bad);
    let mut bad = history.map.clone(); bad.path[0].bit = 256; reject(&bad);
    let mut bad = history.map.clone(); bad.path.push(bad.path[0]); reject(&bad);
    let mut bad = history.map.clone(); bad.path.remove(0); reject(&bad);
    assert!(verify_map(&[0; 32], cp, &key(0), &history.map).is_none());
    assert!(verify_map(&context, Checkpoint { count: cp.count + 1, ..cp }, &key(0), &history.map).is_none());
    let (absent, _) = archive.prove_history(29, &key(999)).unwrap();
    assert!(verify_map_history(&context, cp, &key(999), &absent).unwrap().is_empty());
    assert!(verify_map_history(&context, cp, &key(0), &absent).is_none());
    assert!(archive.checkpoint(38).is_err());
    assert!(archive.prove_map(38, &key(0)).is_err());
}

#[test]
fn inconsistent_posting_state_poisoned_before_any_new_checkpoint_is_available() {
    let mut archive = PersistentHistoryMap::new([77; 32]);
    for position in 0..3 { archive.append(event(position, 0)).unwrap(); }
    // Simulate an interrupted/lost tail in private storage. Append must not
    // publish a checkpoint over inconsistent history metadata.
    archive.postings[0].tail = None;
    assert_eq!(archive.append(event(3, 0)), Err(ArchiveError::Invariant));
    assert_eq!(archive.checkpoint(0), Err(ArchiveError::Failed));
    assert_eq!(archive.checkpoint(3), Err(ArchiveError::Failed));
    assert_eq!(archive.append(event(3, 0)), Err(ArchiveError::Failed));
    assert!(archive.prove_history(3, &key(0)).is_err());
}
