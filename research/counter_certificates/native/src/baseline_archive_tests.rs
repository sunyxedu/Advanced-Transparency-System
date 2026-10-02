use super::*;

fn key(value: usize) -> Hash { Sha256::digest(value.to_be_bytes()).into() }
fn event(position: usize, label: usize) -> Event { Event { key: key(label), record: Sha256::digest(format!("baseline/{position}").as_bytes()).into() } }
// Independent perfect subtree recursion and greedy largest-prefix cover. No
// carry frontier, node-slot addresses, cached roots or stored leaves are read.
fn perfect(events: &[Event]) -> Hash {
    assert!(events.len().is_power_of_two());
    let mut bytes = Vec::new();
    if events.len() == 1 { bytes.push(0); bytes.extend(events[0].key); bytes.extend(events[0].record); }
    else { bytes.push(1); bytes.extend(perfect(&events[..events.len() / 2])); bytes.extend(perfect(&events[events.len() / 2..])); }
    Sha256::digest(bytes).into()
}
fn oracle_chronology(context: &Hash, events: &[Event]) -> Checkpoint {
    let mut start = 0;
    let mut folded = empty_fold(context);
    while start < events.len() {
        let height = (events.len() - start).ilog2();
        let end = start + (1usize << height);
        let interval = Interval { start, height };
        folded = fold_peak(context, interval, folded, perfect(&events[start..end]));
        start = end;
    }
    from_fold(context, events.len(), folded)
}

#[test]
fn composed_baseline_keeps_all_original_query_roots_and_exact_append_hash_costs() {
    for pattern in 0..3 {
        let log = [181 + pattern; 32];
        let context = binding(&log);
        let mut archive = PersistentHistoryArchive::new(log);
        let mut map = PersistentHistoryMap::new(context);
        let mut events = Vec::new();
        let mut checkpoints = vec![archive.checkpoint(0).unwrap()];
        let mut saved = Vec::new();
        assert_eq!(archive.index_hashes(), 6);
        for position in 0..257 {
            let source = event(position, match pattern { 0 => position, 1 => 0, _ => position % 13 });
            let before = archive.index_hashes();
            let work = archive.append(source).unwrap();
            map.append(source).unwrap();
            events.push(source);
            let count = events.len();
            assert_eq!(archive.index_hashes() - before, work.hashes());
            assert_eq!(work.chronology.parents, count.trailing_zeros() as usize);
            assert_eq!(work.chronology.hashes, work.chronology.parents + 2);
            assert_eq!(work.chronology.storage.items, work.chronology.parents + 2);
            assert_eq!(archive.chronology_work().parents, count - count.count_ones() as usize);
            assert_eq!(archive.chronology_work().hashes, 2 + 3 * count - count.count_ones() as usize);
            let memory = archive.memory();
            assert_eq!(archive.index_hashes(), 6 + 8 * count + archive.distinct() + memory.map.branch_nodes - count.count_ones() as usize);
            assert_eq!(archive.chronology.nodes.iter().count(), count - count.count_ones() as usize);
            let expected_chrono = oracle_chronology(&context, &events);
            assert_eq!(archive.chronology.checkpoint(count).unwrap(), expected_chrono);
            let expected = combined(&context, count, map.checkpoint(count).unwrap().root, expected_chrono.root);
            assert_eq!(archive.checkpoint(count).unwrap(), expected);
            checkpoints.push(expected);
            if [1, 7, 65, 129].contains(&count) { saved.push((count, archive.prove_history(count, &key(0)).unwrap())); }
        }
        for count in 0..=events.len() {
            assert_eq!(archive.checkpoint(count).unwrap(), checkpoints[count]);
            for label in [0, 1, 7, 254, 999] {
                let query = key(label);
                let expected: Vec<_> = events[..count].iter().enumerate().filter(|(_, event)| event.key == query)
                    .map(|(position, event)| Occurrence { position, record: event.record }).collect();
                let (history, work) = archive.prove_history(count, &query).unwrap();
                assert_eq!(verify_baseline_history(&log, checkpoints[count], &query, &history), Some(expected.as_slice()));
                assert_eq!(work.posting_reads, expected.len());
                let (latest, work) = archive.prove_latest(count, &query).unwrap();
                assert_eq!(verify_baseline_latest(&log, checkpoints[count], &query, &latest), Some(expected.last().copied()));
                assert_eq!(work.posting_reads, 0);
                assert_eq!(work.output, 0);
                for start in [0, count / 2, count, count + 1] {
                    let absent = start <= count && expected.last().is_none_or(|last| last.position < start);
                    assert_eq!(verify_baseline_suffix_absence(&log, checkpoints[count], &query, start, &latest), absent);
                    assert_eq!(archive.prove_suffix_absence(count, &query, start).is_ok(), absent);
                }
            }
        }
        for (count, proof) in saved { assert_eq!(archive.prove_history(count, &key(0)).unwrap(), proof); }
    }
}

#[test]
fn all_small_baseline_extensions_and_event_openings_survive_later_appends() {
    let log = [191; 32];
    let mut archive = PersistentHistoryArchive::new(log);
    let mut checkpoints = vec![archive.checkpoint(0).unwrap()];
    let events: Vec<_> = (0..145).map(|i| event(i, i % 7)).collect();
    for &source in &events {
        archive.append(source).unwrap();
        checkpoints.push(archive.checkpoint(archive.len()).unwrap());
    }
    let mut extensions = 0;
    let mut inclusions = 0;
    for new in 0..=129usize {
        for old in 0..=new {
            let proof = archive.prove_extension(old, new).unwrap();
            assert!(verify_baseline_extension(&log, checkpoints[old], checkpoints[new], &proof));
            let mut bad = proof.clone(); bad.old_map[0] ^= 1;
            assert!(!verify_baseline_extension(&log, checkpoints[old], checkpoints[new], &bad));
            let mut bad = proof.clone(); bad.new_map[0] ^= 1;
            assert!(!verify_baseline_extension(&log, checkpoints[old], checkpoints[new], &bad));
            let mut bad = proof.clone(); bad.suffix_roots.push([0; 32]);
            assert!(!verify_baseline_extension(&log, checkpoints[old], checkpoints[new], &bad));
            if old < new { assert!(!verify_baseline_extension(&log, checkpoints[new], checkpoints[old], &proof)); }
            let width = (usize::BITS - new.leading_zeros()) as usize;
            assert!(proof.old_roots.len() <= width && proof.suffix_roots.len() <= 2 * width);
            extensions += 1;
        }
        for position in 0..new {
            let proof = archive.prove_source(new, position).unwrap();
            assert_eq!(verify_baseline_source(&log, checkpoints[new], position, &proof), Some(events[position]));
            let mut bad = proof.clone(); bad.event.record[0] ^= 1;
            assert!(verify_baseline_source(&log, checkpoints[new], position, &bad).is_none());
            let mut bad = proof.clone(); bad.map[0] ^= 1;
            assert!(verify_baseline_source(&log, checkpoints[new], position, &bad).is_none());
            let mut bad = proof.clone(); bad.inclusion.siblings.push([0; 32]);
            assert!(verify_baseline_source(&log, checkpoints[new], position, &bad).is_none());
            if position + 1 < new { assert!(verify_baseline_source(&log, checkpoints[new], position + 1, &proof).is_none()); }
            inclusions += 1;
        }
    }
    assert_eq!(extensions, 8515);
    assert_eq!(inclusions, 8385);
    assert!(archive.prove_extension(129, 128).is_err());
    assert!(archive.prove_source(0, 0).is_err());
    assert!(archive.prove_source(129, 129).is_err());
    assert!(archive.checkpoint(146).is_err());
}

#[test]
fn paired_commitments_reject_profile_and_component_splicing() {
    let log = [203; 32];
    let mut archive = PersistentHistoryArchive::new(log);
    for i in 0..35 { archive.append(event(i, i % 3)).unwrap(); }
    let cp = archive.checkpoint(23).unwrap();
    let (history, _) = archive.prove_history(23, &key(0)).unwrap();
    let (latest, _) = archive.prove_latest(23, &key(0)).unwrap();
    let source = archive.prove_source(23, 9).unwrap();
    let extension = archive.prove_extension(7, 23).unwrap();
    for wrong in [[0; 32], binding(&log)] {
        assert!(verify_baseline_history(&wrong, cp, &key(0), &history).is_none());
        assert!(verify_baseline_latest(&wrong, cp, &key(0), &latest).is_none());
        assert!(verify_baseline_source(&wrong, cp, 9, &source).is_none());
        assert!(!verify_baseline_extension(&wrong, archive.checkpoint(7).unwrap(), cp, &extension));
    }
    let mut bad = history.clone(); bad.chronology[0] ^= 1;
    assert!(verify_baseline_history(&log, cp, &key(0), &bad).is_none());
    let mut bad = history.clone(); bad.history.occurrences.pop();
    assert!(verify_baseline_history(&log, cp, &key(0), &bad).is_none());
    let mut bad = latest.clone(); bad.chronology = archive.chronology.checkpoint(24).unwrap().root;
    assert!(verify_baseline_latest(&log, cp, &key(0), &bad).is_none());
    let cp_new_count = Checkpoint { count: 24, ..cp };
    assert!(verify_baseline_history(&log, cp_new_count, &key(0), &history).is_none());
    assert!(verify_baseline_source(&log, cp_new_count, 9, &source).is_none());
    let mut bad = source.clone(); bad.inclusion.roots[0][0] ^= 1;
    assert!(verify_baseline_source(&log, cp, 9, &bad).is_none());
    let mut bad = extension.clone(); bad.old_roots[0][0] ^= 1;
    assert!(!verify_baseline_extension(&log, archive.checkpoint(7).unwrap(), cp, &bad));
    let mut bad = extension.clone(); bad.suffix_roots[0][0] ^= 1;
    assert!(!verify_baseline_extension(&log, archive.checkpoint(7).unwrap(), cp, &bad));
    let same = archive.prove_extension(23, 23).unwrap();
    assert!(!verify_baseline_extension(&log, cp, Checkpoint { root: [0; 32], ..cp }, &same));
    // Repeated identical events are valid at every occurrence position; this
    // ordinary event tree need not redundantly hash positions inside its leaves.
    let mut repeated = PersistentHistoryArchive::new(log);
    let source = event(0, 0);
    for _ in 0..17 { repeated.append(source).unwrap(); }
    for i in 0..17 {
        assert_eq!(verify_baseline_source(&log, repeated.checkpoint(17).unwrap(), i, &repeated.prove_source(17, i).unwrap()), Some(source));
    }
}

#[test]
fn chronological_extension_alone_cannot_authenticate_baseline_map_semantics() {
    let log = [219; 32];
    let context = binding(&log);
    let mut archive = PersistentHistoryArchive::new(log);
    let mut false_map = PersistentHistoryMap::new(context);
    let events: Vec<_> = (0..8).map(|i| event(i, i % 2)).collect();
    for (i, &source) in events.iter().enumerate() {
        archive.append(source).unwrap();
        false_map.append(event(i, 999)).unwrap();
    }
    let false_root = false_map.checkpoint(8).unwrap().root;
    let chronology = archive.chronology.checkpoint(8).unwrap().root;
    let false_cp = combined(&context, 8, false_root, chronology);
    let (history, _) = false_map.prove_history(8, &key(0)).unwrap();
    let proof = BaselineHistoryProof { history, chronology };
    assert_eq!(verify_baseline_history(&log, false_cp, &key(0), &proof), Some([].as_slice()));
    let mut extension = archive.prove_extension(4, 8).unwrap();
    extension.new_map = false_root;
    assert!(verify_baseline_extension(&log, archive.checkpoint(4).unwrap(), false_cp, &extension));
    // Source openings remain preserved, but raw/mapped semantic reconstruction
    // computes the genuine paired root and rejects the false checkpoint.
    let mut replay = PersistentHistoryArchive::new(log);
    for source in events { replay.append(source).unwrap(); }
    assert_eq!(replay.checkpoint(8).unwrap(), archive.checkpoint(8).unwrap());
    assert_ne!(replay.checkpoint(8).unwrap(), false_cp);
}
