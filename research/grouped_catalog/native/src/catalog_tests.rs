use crate::*;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

pub(crate) fn key(label: usize) -> CatalogKey {
    let mut result = [0; 32];
    result[..8].copy_from_slice(&(label as u64).to_be_bytes());
    result
}

pub(crate) fn source_hash(position: usize, record: &SourceRecord) -> DigestBytes {
    let mut bytes = b"record\0".to_vec();
    bytes.extend_from_slice(&record.key);
    bytes.extend_from_slice(&(position as u64).to_be_bytes());
    bytes.extend_from_slice(&(record.payload.len() as u64).to_be_bytes());
    bytes.extend_from_slice(&record.payload);
    Sha256::digest(bytes).into()
}

pub(crate) fn entries_from_source(records: &[SourceRecord], start: usize, end: usize)
    -> (Vec<CatalogEntry>, BTreeMap<CatalogKey, Vec<usize>>) {
    let mut positions = BTreeMap::<CatalogKey, Vec<usize>>::new();
    for (position, record) in records.iter().enumerate().take(end).skip(start) {
        positions.entry(record.key).or_default().push(position);
    }
    let entries = positions.iter().map(|(&key, group)| {
        let first = group[0];
        let last = *group.last().unwrap();
        let mut bytes = b"values\0".to_vec();
        bytes.extend_from_slice(&(group.len() as u64).to_be_bytes());
        for &position in group { bytes.extend_from_slice(&source_hash(position, &records[position])); }
        CatalogEntry { key, value: CommittedValue {
            count: group.len(), digest: Sha256::digest(bytes).into(), first, last,
            first_digest: source_hash(first, &records[first]),
            last_digest: source_hash(last, &records[last]),
        } }
    }).collect();
    (entries, positions)
}

// A fully materialized tree and one-shot encodings form an independent oracle.
// It does not call the compact builder, recovery path or archive value cache.
pub(crate) struct ReferenceTree {
    pub(crate) digest: DigestBytes,
    kind: ReferenceKind,
}

enum ReferenceKind {
    Empty,
    Leaf(CatalogEntry, usize),
    Branch(CatalogKey, Box<ReferenceTree>, Box<ReferenceTree>),
}

impl ReferenceTree {
    pub(crate) fn build(entries: &[CatalogEntry], rank: usize) -> Self {
        if entries.is_empty() {
            return Self { digest: Sha256::digest(b"empty\0").into(), kind: ReferenceKind::Empty };
        }
        if entries.len() == 1 {
            let entry = entries[0];
            let value = entry.value;
            let mut bytes = b"leaf\0".to_vec();
            bytes.extend_from_slice(&entry.key);
            bytes.extend_from_slice(&(value.count as u64).to_be_bytes());
            bytes.extend_from_slice(&value.digest);
            bytes.extend_from_slice(&(value.first as u64).to_be_bytes());
            bytes.extend_from_slice(&value.first_digest);
            bytes.extend_from_slice(&(value.last as u64).to_be_bytes());
            bytes.extend_from_slice(&value.last_digest);
            return Self { digest: Sha256::digest(bytes).into(), kind: ReferenceKind::Leaf(entry, rank) };
        }
        let middle = entries.len() / 2;
        let left = Box::new(Self::build(&entries[..middle], rank));
        let right = Box::new(Self::build(&entries[middle..], rank + middle));
        let separator = entries[middle].key;
        let mut bytes = b"internal\0".to_vec();
        bytes.extend_from_slice(&separator);
        bytes.extend_from_slice(&left.digest);
        bytes.extend_from_slice(&right.digest);
        Self { digest: Sha256::digest(bytes).into(), kind: ReferenceKind::Branch(separator, left, right) }
    }

    fn prove(&self, query: &CatalogKey) -> (CatalogProof, Option<usize>) {
        match &self.kind {
            ReferenceKind::Empty => (CatalogProof { terminal: None, path: Vec::new() }, None),
            ReferenceKind::Leaf(entry, rank) =>
                (CatalogProof { terminal: Some(*entry), path: Vec::new() }, Some(*rank)),
            ReferenceKind::Branch(separator, left, right) => {
                let (child, sibling) = if query < separator { (left, right) } else { (right, left) };
                let (mut proof, rank) = child.prove(query);
                proof.path.insert(0, CatalogStep { separator: *separator, sibling: sibling.digest });
                (proof, rank)
            }
        }
    }
}

fn distinct_entries(count: usize) -> Vec<CatalogEntry> {
    let records: Vec<_> = (0..count).map(|i| SourceRecord {
        key: key(2 * i + 1), payload: vec![i as u8; i % 19],
    }).collect();
    entries_from_source(&records, 0, records.len()).0
}

#[test]
fn compact_roots_and_proofs_match_full_trees_at_all_cutoffs() {
    for count in (0..=33).chain([63, 64, 65, 127, 128, 129]) {
        let entries = distinct_entries(count);
        let reference = ReferenceTree::build(&entries, 0);
        for cutoff in [1, 2, 3, 4, 7, 16, 31, 257] {
            let catalog = CompactCatalog::build(&entries, cutoff).unwrap();
            assert_eq!(catalog.root(), reference.digest);
            assert_eq!(catalog.distinct(), count);
            assert_eq!(catalog.cutoff(), cutoff);
            let work = catalog.work();
            assert_eq!((work.entries_checked, work.leaf_hashes, work.branch_hashes, work.empty_hashes),
                (count, count, count.saturating_sub(1), usize::from(count == 0)));
            assert_eq!(work.planned_nodes, catalog.retained_nodes());
            assert!(catalog.allocated_node_slots() >= catalog.retained_nodes());
            assert!(catalog.retained_nodes() <= 1 + 4 * count / cutoff);
            if count == 0 { assert_eq!(catalog.retained_nodes(), 0); }
            else if count <= cutoff { assert_eq!(catalog.retained_nodes(), 1); }
            else if cutoff == 1 { assert_eq!(catalog.retained_nodes(), 2 * count - 1); }
            for label in 0..=2 * count + 2 {
                let query = key(label);
                let mut recovered = Vec::new();
                let actual = catalog.prove(&query, |rank| {
                    recovered.push(rank);
                    entries.get(rank).copied()
                }).unwrap();
                let (proof, rank) = reference.prove(&query);
                let expected = entries.iter().find(|entry| entry.key == query).map(|entry| entry.value);
                assert_eq!((actual.proof.clone(), actual.terminal_rank), (proof, rank));
                assert!(verify_catalog(&catalog.root(), &query, expected, &actual.proof, catalog.depth_bound()));
                let rebuilt = recovered.len();
                assert_eq!(actual.work.recovered_entries, rebuilt);
                assert!(rebuilt <= cutoff.min(count));
                assert!(recovered.windows(2).all(|pair| pair[1] == pair[0] + 1));
                assert_eq!((actual.work.leaf_hashes, actual.work.branch_hashes, actual.work.rebuilt_nodes),
                    (rebuilt, rebuilt.saturating_sub(1), (2 * rebuilt).saturating_sub(1)));
                assert!(actual.work.upper_steps <= actual.proof.path.len());
                if count == 0 { assert!(recovered.is_empty()); }
            }
        }
    }
}

#[test]
fn compact_recovery_rejects_corrupted_or_missing_helpers() {
    let entries = distinct_entries(9);
    assert_eq!(CompactCatalog::build(&entries, 0).unwrap_err(), CatalogError::ZeroCutoff);
    let mut bad = entries.clone();
    bad.swap(0, 1);
    assert_eq!(CompactCatalog::build(&bad, 3).unwrap_err(), CatalogError::UnsortedKeys);
    bad = entries.clone();
    bad[1].key = bad[0].key;
    assert_eq!(CompactCatalog::build(&bad, 3).unwrap_err(), CatalogError::UnsortedKeys);
    for value in [
        CommittedValue { count: 0, ..entries[0].value },
        CommittedValue { count: 2, ..entries[0].value },
        CommittedValue { last: 1, ..entries[0].value },
        CommittedValue { last_digest: [9; 32], ..entries[0].value },
        CommittedValue { first: 0, last: usize::MAX, ..entries[0].value },
    ] {
        bad = entries.clone();
        bad[0].value = value;
        assert_eq!(CompactCatalog::build(&bad, 3).unwrap_err(), CatalogError::InvalidValue);
        let proof = CatalogProof { terminal: Some(bad[0]), path: vec![] };
        assert!(!verify_catalog(&catalog_leaf_hash(&bad[0]), &bad[0].key, Some(value), &proof, 0));
    }
    let catalog = CompactCatalog::build(&entries, 99).unwrap();
    assert_eq!(catalog.prove(&key(3), |rank| if rank == 5 { None } else { Some(entries[rank]) }).unwrap_err(),
        CatalogError::MissingLeaf);
    bad = entries.clone();
    bad[3].value.digest[7] ^= 1;
    assert_eq!(catalog.prove(&key(3), |rank| Some(bad[rank])).unwrap_err(), CatalogError::RootMismatch);
    bad.swap(1, 2);
    assert_eq!(catalog.prove(&key(3), |rank| Some(bad[rank])).unwrap_err(), CatalogError::UnsortedKeys);
    let empty = CompactCatalog::build(&[], 1).unwrap();
    assert!(empty.prove(&key(7), |_| panic!("empty tree requested a leaf")).is_ok());
}

#[test]
fn native_catalog_verifier_binds_answers_paths_and_roots() {
    let entries = distinct_entries(17);
    let catalog = CompactCatalog::build(&entries, 4).unwrap();
    let query = key(13);
    let proof = catalog.prove(&query, |rank| Some(entries[rank])).unwrap().proof;
    let expected = proof.answer(&query);
    let root = catalog.root();
    assert!(verify_catalog(&root, &query, expected, &proof, catalog.depth_bound()));
    assert!(!verify_catalog(&root, &query, None, &proof, catalog.depth_bound()));
    assert!(!verify_catalog(&root, &query, expected, &proof, proof.path.len() as u32 - 1));
    let mut changed = proof.clone();
    changed.terminal.as_mut().unwrap().value.digest[0] ^= 1;
    assert!(!verify_catalog(&root, &query, changed.answer(&query), &changed, catalog.depth_bound()));
    changed = proof.clone();
    changed.path[0].sibling[0] ^= 1;
    assert!(!verify_catalog(&root, &query, expected, &changed, catalog.depth_bound()));
    changed = proof.clone();
    changed.path[0].separator[31] ^= 1;
    assert!(!verify_catalog(&root, &query, expected, &changed, catalog.depth_bound()));
    changed = proof.clone();
    changed.path.pop();
    assert!(!verify_catalog(&root, &query, expected, &changed, catalog.depth_bound()));
    changed = proof.clone();
    changed.path.reverse();
    assert!(!verify_catalog(&root, &query, expected, &changed, catalog.depth_bound()));
    let mut bad_root = root;
    bad_root[0] ^= 1;
    assert!(!verify_catalog(&bad_root, &query, expected, &proof, catalog.depth_bound()));
    let absent = key(12);
    let absence = catalog.prove(&absent, |rank| Some(entries[rank])).unwrap().proof;
    assert!(verify_catalog(&root, &absent, None, &absence, catalog.depth_bound()));
    assert!(!verify_catalog(&root, &absent, expected, &absence, catalog.depth_bound()));
}

#[test]
fn archived_catalogs_match_source_history_and_exact_construction_counts() {
    let len = 257;
    let labels = [vec![1; len], (0..len).map(|i| (i * 131) % len).collect(),
        (0..len).map(|i| (i * 37 + i / 7) % 19).collect()];
    for labels in labels {
        let records: Vec<_> = labels.into_iter().enumerate().map(|(i, label)| SourceRecord {
            key: key(2 * label + 1), payload: (0..i % 73).map(|j| (j ^ i) as u8).collect(),
        }).collect();
        for fixed in [None, Some(1), Some(3), Some(16)] {
            let mut archive = fixed.map(|cutoff| CatalogArchive::with_cutoff(cutoff).unwrap())
                .unwrap_or_default();
            let mut old = Vec::new();
            assert!(archive.is_empty());
            for (position, record) in records.iter().enumerate() {
                archive.append(record.clone()).unwrap();
                if position + 1 == 129 {
                    for height in 0..=129usize.ilog2() {
                        for interval in 0..129usize >> height {
                            let query = records[interval << height].key;
                            old.push((height, interval, query, archive.catalog(height, interval).unwrap().root(),
                                archive.prove(height, interval, &query).unwrap()));
                        }
                    }
                }
            }
            assert_eq!(archive.len(), len);
            let before = (archive.work(), archive.retained_catalog_nodes(), archive.catalog_heap_bytes());
            let mut expected = ArchiveCatalogWork::default();
            let mut retained = 0;
            for height in 0..=len.ilog2() {
                let size = 1usize << height;
                for interval in 0..len / size {
                    let start = interval * size;
                    let end = start + size;
                    let (entries, positions) = entries_from_source(&records, start, end);
                    let reference = ReferenceTree::build(&entries, 0);
                    let catalog = archive.catalog(height, interval).unwrap();
                    assert_eq!(catalog.root(), reference.digest);
                    assert_eq!(catalog.cutoff(), fixed.unwrap_or_else(|| online_cutoff(end)));
                    retained += catalog.retained_nodes();
                    expected.catalogs += 1;
                    expected.transferred_entries += entries.len();
                    expected.build_body_steps += 5 * entries.len() - 3;
                    expected.build.entries_checked += entries.len();
                    expected.build.leaf_hashes += entries.len();
                    expected.build.branch_hashes += entries.len() - 1;
                    expected.build.planned_nodes += catalog.retained_nodes();
                    let mut queries: Vec<_> = entries.iter().map(|entry| entry.key).collect();
                    queries.extend([key(0), key(2), key(2 * len + 2)]);
                    for query in queries {
                        let actual = archive.prove(height, interval, &query).unwrap();
                        let (proof, rank) = reference.prove(&query);
                        assert_eq!((&actual.generated.proof, actual.generated.terminal_rank), (&proof, rank));
                        let answer = entries.iter().find(|entry| entry.key == query).map(|entry| entry.value);
                        assert!(verify_catalog(&catalog.root(), &query, answer, &actual.generated.proof,
                            catalog.depth_bound()));
                        assert!(actual.generated.work.recovered_entries <= catalog.cutoff().min(entries.len()));
                        let route_limit = if height == 0 { 0 } else { 4 * (1 + height.ilog2()) as usize };
                        assert!(actual.routing_jumps <= actual.generated.work.recovered_entries * route_limit);
                        let members = actual.group.map(|group| archive.values().groups().members(group).unwrap()
                            .collect::<Vec<_>>());
                        assert_eq!(members.as_ref(), positions.get(&query));
                    }
                }
            }
            assert_eq!(archive.work(), expected);
            assert_eq!(archive.values().work().entry_writes, expected.transferred_entries);
            assert_eq!(archive.values().work().entry_allocations, expected.catalogs);
            let grouped = archive.values().groups();
            let body_steps = grouped.routing().work().interval_body_steps + grouped.work().interval_body_steps
                + archive.values().work().interval_body_steps + archive.work().build_body_steps;
            let budget = 4 * len + (1..=len.ilog2()).map(|height| {
                let length = 1usize << height;
                48 * (len / length) * length * (1 + height.trailing_zeros() as usize)
            }).sum::<usize>();
            assert!(body_steps <= budget);
            assert_eq!(archive.retained_catalog_nodes(), retained);
            assert_eq!(before, (archive.work(), archive.retained_catalog_nodes(), archive.catalog_heap_bytes()));
            for (height, interval, query, root, proof) in old {
                assert_eq!(archive.catalog(height, interval).unwrap().root(), root);
                assert_eq!(archive.prove(height, interval, &query).unwrap(), proof);
            }
            assert_eq!(archive.prove(31, 0, &key(1)).unwrap_err(), CatalogError::UnknownInterval);
        }
    }
}

#[test]
fn online_cutoffs_cover_word_boundaries_without_capacity_predictions() {
    assert_eq!(online_cutoff(0), 1);
    assert_eq!(CatalogArchive::with_cutoff(0).unwrap_err(), CatalogError::ZeroCutoff);
    for height in 1..=usize::BITS {
        let end = if height == usize::BITS { usize::MAX } else { (1usize << height) - 1 };
        let expected = (height / (1 + (height + 1).ilog2())).max(1) as usize;
        assert_eq!(online_cutoff(end), expected);
        assert_eq!(online_cutoff(1usize << (height - 1)), expected);
    }
}

#[test]
fn resumable_catalog_hashing_matches_full_builds_with_bounded_actual_steps() {
    for count in (0..=33).chain([63, 64, 65, 127, 128, 129, 511]) {
        let entries = distinct_entries(count);
        let reference = ReferenceTree::build(&entries, 0);
        for cutoff in [1, 2, 3, 4, 7, 16, 31, 513] {
            let full = CompactCatalog::build(&entries, cutoff).unwrap();
            for single_step in [true, false] {
                let mut builder = CatalogBuilder::new(entries.clone(), cutoff).unwrap();
                let reserved = (builder.reserved_node_slots(), builder.reserved_stack_slots(), builder.reserved_heap_bytes());
                let mut round = 0;
                while !builder.is_complete() {
                    let budget = if single_step { 1 } else { [0, 7, 1, 2, 31][round % 5] };
                    let before = builder.work();
                    let steps = builder.steps();
                    let consumed = builder.advance(budget).unwrap();
                    assert!(consumed <= budget);
                    assert_eq!(builder.steps(), steps + consumed);
                    let after = builder.work();
                    assert!(after.leaf_hashes - before.leaf_hashes + after.branch_hashes - before.branch_hashes
                        + after.empty_hashes - before.empty_hashes <= consumed);
                    assert!(after.entries_checked - before.entries_checked <= consumed);
                    assert_eq!(reserved, (builder.reserved_node_slots(), builder.reserved_stack_slots(), builder.reserved_heap_bytes()));
                    round += 1;
                }
                assert_eq!(builder.steps(), if count == 0 { 1 } else { 5 * count - 3 });
                assert_eq!(builder.work(), full.work());
                assert!(builder.stack_peak() <= full.depth_bound() as usize + usize::from(count != 0));
                assert_eq!(builder.advance(usize::MAX).unwrap(), 0);
                let resumed = builder.finish().unwrap();
                assert_eq!(resumed.root(), reference.digest);
                assert_eq!(resumed.retained_nodes(), full.retained_nodes());
                let queries: Vec<_> = if count <= 33 { (0..=2 * count + 2).collect() }
                    else { [0, 1, count / 2, count, count + 1, 2 * count - 1, 2 * count, 2 * count + 2].to_vec() };
                for label in queries {
                    let query = key(label);
                    let proof = resumed.prove(&query, |rank| Some(entries[rank])).unwrap();
                    assert_eq!(proof.proof, reference.prove(&query).0);
                    assert_eq!(proof, full.prove(&query, |rank| Some(entries[rank])).unwrap());
                }
            }
        }
    }
}

#[test]
fn resumable_catalogs_do_not_publish_incomplete_or_invalid_builds() {
    let entries = distinct_entries(9);
    assert_eq!(CatalogBuilder::new(entries.clone(), 0).unwrap_err(), CatalogError::ZeroCutoff);
    let mut incomplete = CatalogBuilder::new(entries.clone(), 3).unwrap();
    assert_eq!(incomplete.advance(0).unwrap(), 0);
    assert_eq!(incomplete.work().entries_checked, 0);
    assert_eq!(incomplete.advance(5).unwrap(), 5);
    assert_eq!(incomplete.finish().unwrap_err(), CatalogError::IncompleteBuild);
    for invalid_value in [false, true] {
        let mut bad = entries.clone();
        let expected = if invalid_value {
            bad[6].value.count = 0;
            CatalogError::InvalidValue
        } else {
            bad[6].key = bad[5].key;
            CatalogError::UnsortedKeys
        };
        let mut builder = CatalogBuilder::new(bad, 3).unwrap();
        assert_eq!(builder.advance(6).unwrap(), 6);
        assert_eq!(builder.advance(1).unwrap_err(), expected);
        assert_eq!(builder.advance(100).unwrap_err(), expected);
        assert_eq!(builder.work().leaf_hashes + builder.work().branch_hashes + builder.work().empty_hashes, 0);
        assert_eq!(builder.finish().unwrap_err(), expected);
    }
}
