use crate::*;
use crate::catalog_tests::{ReferenceTree, entries_from_source, key, source_hash};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

fn context(base_height: u32) -> LogContext {
    LogContext { log_id: [17; 32], profile_id: [39; 32], base_height }
}

// Exhaustive completed-node enumeration; arithmetic is wider than the native API.
fn brute_ready_range(start: usize, end: usize, count: usize, base: u32) -> Vec<Interval> {
    let mut nodes = Vec::new();
    for height in 0..usize::BITS {
        let size = 1u128 << height;
        if size > (end - start) as u128 { break; }
        let first = (start as u128).div_ceil(size) * size;
        let mut position = first;
        while position + size <= end as u128 {
            let deadline = position + size + if height > base { size >> base } else { 0 };
            if deadline <= count as u128 { nodes.push(Interval::new(position as usize, height).unwrap()); }
            position += size;
        }
    }
    let mut result: Vec<_> = nodes.iter().copied().filter(|node|
        !nodes.iter().any(|parent| parent != node && parent.contains(*node))).collect();
    result.sort_by_key(|node| node.start());
    result
}

// Greedily choose the largest ready aligned block at each left endpoint.
// Used at machine-word boundaries where enumerating source positions is impossible.
fn wide_ready_range(start: usize, end: usize, count: usize, base: u32) -> Vec<Interval> {
    let mut left = start as u128;
    let mut result = Vec::new();
    while left < end as u128 {
        let height = (0..usize::BITS).filter(|&h| {
            let size = 1u128 << h;
            left % size == 0 && left + size <= end as u128
                && left + size + if h > base { size >> base } else { 0 } <= count as u128
        }).max().unwrap();
        result.push(Interval::new(left as usize, height).unwrap());
        left += 1u128 << height;
    }
    result
}

fn oracle_node_hash(interval: Interval, opening: ChronicleOpening) -> DigestBytes {
    let mut bytes = match opening.body {
        ChronicleBody::Leaf { .. } => b"ats-grouped/chronicle-leaf/v1\0".to_vec(),
        ChronicleBody::Branch { .. } => b"ats-grouped/chronicle-branch/v1\0".to_vec(),
    };
    bytes.extend_from_slice(&(interval.start() as u64).to_be_bytes());
    bytes.extend_from_slice(&interval.height().to_be_bytes());
    bytes.extend_from_slice(&opening.catalog);
    match opening.body {
        ChronicleBody::Leaf { source } => bytes.extend_from_slice(&source),
        ChronicleBody::Branch { left, right } => {
            bytes.extend_from_slice(&left);
            bytes.extend_from_slice(&right);
        }
    }
    Sha256::digest(bytes).into()
}

fn oracle_checkpoint(context: LogContext, count: usize, roots: &[DigestBytes]) -> Checkpoint {
    let mut bytes = b"ats-grouped/checkpoint/v1\0".to_vec();
    bytes.extend_from_slice(&context.log_id);
    bytes.extend_from_slice(&context.profile_id);
    bytes.extend_from_slice(&context.base_height.to_be_bytes());
    bytes.extend_from_slice(&(count as u64).to_be_bytes());
    bytes.extend_from_slice(&(roots.len() as u64).to_be_bytes());
    for root in roots { bytes.extend_from_slice(root); }
    Checkpoint { count, digest: Sha256::digest(bytes).into() }
}

fn source_oracle(records: &[SourceRecord]) -> BTreeMap<Interval, (DigestBytes, ChronicleOpening, usize)> {
    let mut result: BTreeMap<Interval, (DigestBytes, ChronicleOpening, usize)> = BTreeMap::new();
    for height in 0..=records.len().ilog2() {
        let size = 1usize << height;
        for index in 0..records.len() / size {
            let interval = Interval::new(index * size, height).unwrap();
            let (entries, _) = entries_from_source(records, interval.start(), interval.end());
            let catalog = ReferenceTree::build(&entries, 0).digest;
            let body = if height == 0 {
                ChronicleBody::Leaf { source: source_hash(interval.start(), &records[interval.start()]) }
            } else {
                let [left, right] = interval.children().unwrap();
                ChronicleBody::Branch { left: result[&left].0, right: result[&right].0 }
            };
            let opening = ChronicleOpening { catalog, body };
            result.insert(interval, (oracle_node_hash(interval, opening), opening, entries.len()));
        }
    }
    result
}

#[test]
fn native_delayed_geometry_matches_completed_node_enumeration() {
    for base in 0..=5 {
        for count in 0..=96 {
            let actual = ready_cover(count, base).unwrap();
            assert_eq!(actual, brute_ready_range(0, count, count, base));
            assert_eq!(actual.len(), count.count_ones() as usize + pending_prefix(count, base).unwrap().len());
            for old in 0..=count {
                let plan = extension_plan(old, count, base).unwrap();
                assert_eq!(plan.old, wide_ready_range(0, old, old, base));
                assert_eq!(plan.suffix, wide_ready_range(old, count, count, base));
                assert_eq!(plan.new, actual);
                assert_eq!(plan.merges.len(), plan.old.len() + plan.suffix.len() - plan.new.len());
            }
        }
    }
    assert!(Interval::new(1, 1).is_err());
    assert!(Interval::new(0, usize::BITS).is_err());
    assert!(Interval::new(usize::MAX, 0).is_err());
    assert!(canonical_range(2, 1).is_err());
    assert!(ready_range(0, 3, 2, 0).is_err());
    assert!(extension_plan(2, 1, 0).is_err());
    assert!(ready_cover(1, usize::BITS).is_err());
}

#[test]
fn native_geometry_handles_overflowing_future_deadlines() {
    let high = Interval::new(0, usize::BITS - 1).unwrap();
    assert_eq!(high.ready_at(0), None);
    assert!(!high.ready(usize::MAX, 0));
    assert!(high.parent().is_none());
    for height in 0..usize::BITS {
        let power = 1usize << height;
        for count in [power - 1, power, power.saturating_add(1), usize::MAX] {
            for base in [0, 1, 2, 6, usize::BITS - 1] {
                let actual = ready_cover(count, base).unwrap();
                assert_eq!(actual, wide_ready_range(0, count, count, base));
                assert_eq!(actual.len(), count.count_ones() as usize + pending_prefix(count, base).unwrap().len());
                for old in [0, count / 2, count.saturating_sub(1), count] {
                    let plan = extension_plan(old, count, base).unwrap();
                    assert_eq!(plan.new, actual);
                    assert_eq!(plan.suffix, wide_ready_range(old, count, count, base));
                    assert_eq!(plan.merges.len(), plan.old.len() + plan.suffix.len() - plan.new.len());
                }
            }
        }
    }
}

#[test]
fn historical_checkpoints_queries_and_extensions_match_raw_source_oracle() {
    let len = 96;
    let records: Vec<_> = (0..len).map(|i| SourceRecord {
        key: key(2 * ((i * 5 + i / 11) % 9) + 1), payload: vec![i as u8; i % 19],
    }).collect();
    let oracle = source_oracle(&records);
    for base in [0, 1, 3, 7] {
        let context = context(base);
        let mut archive = ChronicleArchive::new(context).unwrap();
        let mut saved = Vec::new();
        assert!(archive.is_empty());
        for record in &records {
            archive.append(record.clone()).unwrap();
            if archive.len() <= 33 {
                let query = key(2 * (archive.len() % 9) + 1);
                saved.push((archive.checkpoint(archive.len()).unwrap(), query,
                    archive.prove_history(archive.len(), &query).unwrap()));
            }
        }
        assert_eq!(archive.context(), context);
        assert_eq!(archive.retained_chronicle_nodes(), 2 * len - len.count_ones() as usize);
        let before = (archive.chronicle_heap_bytes(), archive.catalogs().work(), archive.catalogs().catalog_heap_bytes());
        for count in 0..=len {
            let cover = wide_ready_range(0, count, count, base);
            let roots: Vec<_> = cover.iter().map(|interval| oracle[interval].0).collect();
            let checkpoint = oracle_checkpoint(context, count, &roots);
            assert_eq!(archive.root_vector(count).unwrap(), roots);
            assert_eq!(archive.checkpoint(count).unwrap(), checkpoint);
            assert!(verify_checkpoint_vector(&context, &checkpoint, &roots));
            for label in 0..=19 {
                let query = key(label);
                let result = archive.prove_history(count, &query).unwrap();
                assert!(verify_history(&context, &checkpoint, &query, &result.proof));
                let expected: Vec<_> = records.iter().enumerate().take(count).filter(|(_, record)| record.key == query)
                    .map(|(position, record)| PositionedRecord { position, record: record.clone() }).collect();
                let actual: Vec<_> = result.proof.parts.iter().flat_map(|part| part.records.iter().cloned()).collect();
                assert_eq!(actual, expected);
                assert_eq!(result.work.output_records, expected.len());
                assert_eq!(result.work.catalogs, cover.len());
                assert!(result.work.catalog_path_steps <= cover.iter().map(|i| i.height() as usize).sum());
                let recovery_bound: usize = cover.iter().map(|i| oracle[i].2.min(online_cutoff(i.end()))).sum();
                assert!(result.work.recovered_entries <= recovery_bound);
                let present = result.proof.parts.iter().filter(|part| !part.records.is_empty()).count();
                assert_eq!(result.work.group_node_visits, 2 * expected.len() - present);
                for (part, interval) in result.proof.parts.iter().zip(&cover) {
                    assert_eq!(part.opening, oracle[interval].1);
                }
            }
            for old_count in 0..=count {
                let old = archive.checkpoint(old_count).unwrap();
                let proof = archive.prove_extension(old_count, count).unwrap();
                let old_cover = wide_ready_range(0, old_count, old_count, base);
                let suffix = wide_ready_range(old_count, count, count, base);
                assert_eq!(proof.old_roots, old_cover.iter().map(|i| oracle[i].0).collect::<Vec<_>>());
                assert_eq!(proof.suffix_roots, suffix.iter().map(|i| oracle[i].0).collect::<Vec<_>>());
                assert_eq!(proof.merge_catalogs.len(), old_cover.len() + suffix.len() - cover.len());
                assert!(verify_extension(&context, &old, &checkpoint, &proof));
            }
            if count <= 16 || [31, 32, 33, 47, 48, 63, 64, 65, 95, 96].contains(&count) {
                for &interval in oracle.keys().filter(|i| i.end() <= count) {
                    let deadline = interval.end() as u128 + if interval.height() > base {
                        (interval.size() as u128) >> base
                    } else { 0 };
                    if deadline > count as u128 {
                        assert_eq!(archive.prove_interval(count, interval).unwrap_err(), ChronicleError::UnreadyInterval);
                    } else {
                        let proof = archive.prove_interval(count, interval).unwrap();
                        assert_eq!(proof.opening, oracle[&interval].1);
                        assert!(verify_interval(&context, &checkpoint, interval, &proof));
                    }
                }
            }
        }
        for (checkpoint, query, proof) in saved {
            assert_eq!(archive.checkpoint(checkpoint.count).unwrap(), checkpoint);
            assert_eq!(archive.prove_history(checkpoint.count, &query).unwrap(), proof);
        }
        assert_eq!(before, (archive.chronicle_heap_bytes(), archive.catalogs().work(), archive.catalogs().catalog_heap_bytes()));
        assert_eq!(archive.checkpoint(len + 1).unwrap_err(), ChronicleError::UnknownCheckpoint);
        assert_eq!(archive.prove_history(len + 1, &key(0)).unwrap_err(), ChronicleError::UnknownCheckpoint);
    }
}

fn repeated_archive(len: usize) -> ChronicleArchive {
    let mut archive = ChronicleArchive::new(context(0)).unwrap();
    for i in 0..len { archive.append(SourceRecord { key: key(1), payload: vec![i as u8] }).unwrap(); }
    archive
}

#[test]
fn chronology_and_full_history_reject_changed_context_paths_and_records() {
    let archive = repeated_archive(96);
    let context = archive.context();
    let old = archive.checkpoint(17).unwrap();
    let new = archive.checkpoint(96).unwrap();
    let extension = archive.prove_extension(17, 96).unwrap();
    assert!(!extension.old_roots.is_empty() && !extension.suffix_roots.is_empty() && !extension.merge_catalogs.is_empty());
    for which in 0..3 {
        let mut changed = extension.clone();
        let field = match which { 0 => &mut changed.old_roots, 1 => &mut changed.suffix_roots, _ => &mut changed.merge_catalogs };
        field[0][0] ^= 1;
        assert!(!verify_extension(&context, &old, &new, &changed));
        let field = match which { 0 => &mut changed.old_roots, 1 => &mut changed.suffix_roots, _ => &mut changed.merge_catalogs };
        field.pop();
        assert!(!verify_extension(&context, &old, &new, &changed));
    }
    let mut changed = extension.clone();
    changed.suffix_roots.push([0; 32]);
    assert!(!verify_extension(&context, &old, &new, &changed));
    assert!(!verify_extension(&context, &new, &old, &extension));

    let target = Interval::new(0, 2).unwrap();
    let interval = archive.prove_interval(96, target).unwrap();
    assert!(!interval.path.is_empty());
    for which in 0..4 {
        let mut changed = interval.clone();
        match which {
            0 => changed.path[0].sibling[0] ^= 1,
            1 => changed.path[0].parent_catalog[0] ^= 1,
            2 => { changed.path.pop(); },
            _ => changed.opening.body = ChronicleBody::Leaf { source: [0; 32] },
        }
        assert!(!verify_interval(&context, &new, target, &changed));
    }
    assert!(!verify_interval(&context, &new, Interval::new(4, 2).unwrap(), &interval));
    assert!(!verify_interval(&context, &new, Interval::new(0, 6).unwrap(), &interval));

    let query = key(1);
    let history = archive.prove_history(96, &query).unwrap().proof;
    assert!(history.parts[0].records.len() >= 3);
    for which in 0..10 {
        let mut changed = history.clone();
        match which {
            0 => { changed.parts[0].records.pop(); },
            1 => changed.parts[0].records.clear(),
            2 => {
                let extra = changed.parts[0].records[0].clone();
                changed.parts[0].records.insert(1, extra);
            },
            3 => changed.parts[0].records.swap(0, 1),
            4 => changed.parts[0].records[0].record.payload.push(7),
            5 => changed.parts[0].records[0].record.key = key(3),
            6 => changed.parts[0].records[0].position = 96,
            7 => changed.parts.swap(0, 1),
            8 => { changed.parts.pop(); },
            _ => changed.parts[0].opening.catalog[0] ^= 1,
        }
        assert!(!verify_history(&context, &new, &query, &changed), "mutation {which}");
    }
    let absent = archive.prove_history(96, &key(2)).unwrap().proof;
    assert!(verify_history(&context, &new, &key(2), &absent));
    assert!(!verify_history(&context, &new, &query, &absent));
    for changed_context in [
        LogContext { log_id: [0; 32], ..context },
        LogContext { profile_id: [0; 32], ..context },
        LogContext { base_height: 1, ..context },
        LogContext { base_height: usize::BITS, ..context },
    ] {
        assert!(!verify_history(&changed_context, &new, &query, &history));
        assert!(!verify_interval(&changed_context, &new, target, &interval));
        assert!(!verify_extension(&changed_context, &old, &new, &extension));
    }
    let changed_count = Checkpoint { count: 95, ..new };
    assert!(!verify_history(&context, &changed_count, &query, &history));
}

#[test]
fn chronology_preservation_alone_does_not_certify_source_semantics() {
    // A malicious publisher can attach an empty catalog to a preserved source
    // interval. This is accepted *relative to its new digest*, and must be caught
    // by the explicitly external semantic auditor or required owner monitoring.
    let archive = repeated_archive(8);
    let context = archive.context();
    let old = archive.checkpoint(4).unwrap();
    let target = Interval::new(0, 2).unwrap();
    let mut extension = archive.prove_extension(4, 8).unwrap();
    let plan = extension_plan(4, 8, 0).unwrap();
    let merge = plan.merges.iter().position(|i| *i == target).unwrap();
    extension.merge_catalogs[merge] = empty_catalog_hash();
    let cover = wide_ready_range(0, 8, 8, 0);
    let index = cover.iter().position(|i| *i == target).unwrap();
    let mut history = archive.prove_history(8, &key(1)).unwrap().proof;
    history.parts[index].opening.catalog = empty_catalog_hash();
    history.parts[index].catalog = CatalogProof { terminal: None, path: Vec::new() };
    history.parts[index].records.clear();
    let mut roots = archive.root_vector(8).unwrap();
    roots[index] = oracle_node_hash(target, history.parts[index].opening);
    let forged_checkpoint = oracle_checkpoint(context, 8, &roots);
    assert!(verify_extension(&context, &old, &forged_checkpoint, &extension));
    assert!(verify_history(&context, &forged_checkpoint, &key(1), &history));
    assert_eq!(history.parts.iter().map(|p| p.records.len()).sum::<usize>(), 4);
    assert_ne!(forged_checkpoint, archive.checkpoint(8).unwrap());
}
