use super::*;
use super::value_build::{ValueBuildStage, ValueBuilder, ValueInputs};
use std::collections::BTreeMap;

fn direct_entries(records: &[SourceRecord], start: usize, length: usize) -> (Vec<CatalogEntry>, Vec<Vec<usize>>) {
    let mut groups = BTreeMap::<CatalogKey, Vec<usize>>::new();
    for position in start..start + length { groups.entry(records[position].key).or_default().push(position); }
    let entries = groups.iter().map(|(&key, positions)| {
        let mut bytes = b"values\0".to_vec();
        bytes.extend_from_slice(&(positions.len() as u64).to_be_bytes());
        for &position in positions { bytes.extend_from_slice(&record_digest(position, &records[position])); }
        let first = positions[0];
        let last = *positions.last().unwrap();
        CatalogEntry { key, value: CommittedValue { count: positions.len(), digest: Sha256::digest(bytes).into(),
            first, first_digest: record_digest(first, &records[first]),
            last, last_digest: record_digest(last, &records[last]) } }
    }).collect();
    (entries, groups.into_values().collect())
}

fn fixture(records: &[SourceRecord]) -> HashedGroupArchive {
    let mut archive = HashedGroupArchive::new();
    for record in records { archive.append(record.clone()).unwrap(); }
    archive
}

fn interval_refs(archive: &HashedGroupArchive, height: u32, interval: usize) -> Vec<GroupRef> {
    (0..archive.groups.routing().group_count(height, interval).unwrap())
        .map(|rank| archive.groups.locate_group(height, interval, rank).unwrap().reference).collect()
}

fn old_probes(reference: &HashedGroupArchive, height: u32, interval: usize) -> Vec<(u32, usize, usize, CommittedValue)> {
    let mut probes = Vec::new();
    let mut push = |at_height, at_interval| {
        let count = reference.groups.routing().group_count(at_height, at_interval).unwrap();
        for rank in [0, count / 2, count - 1] {
            probes.push((at_height, at_interval, rank, reference.historical_value(at_height, at_interval, rank).unwrap()));
        }
    };
    for old in 0..interval { push(height, old); }
    if height != 0 { for child in [2 * interval, 2 * interval + 1] { push(height - 1, child); } }
    if let Some(top) = (interval << height).checked_ilog2() {
        for old_height in height + 1..=top {
            for old in 0..(interval << height) >> old_height { push(old_height, old); }
        }
    }
    probes
}

#[test]
fn flat_value_steps_match_whole_list_oracles_without_group_tree_walks() {
    let mut stages = [false; 6];
    let mut completed = 0;
    let mut joined = 0;
    let mut aliased = 0;
    for height in 0..=9 {
        let length = 1usize << height;
        for pattern in 0..5 {
            let records: Vec<_> = (0..3 * length).map(|position| {
                let label = match pattern {
                    0 => 7,
                    1 => position,
                    2 => 3 * length - position,
                    3 => (position * 29 ^ (position / 7)) % 23,
                    _ => (position % length < length / 2) as usize * 100 + position % 7,
                };
                let mut key = [0; 32];
                key[..8].copy_from_slice(&(label as u64).to_be_bytes());
                SourceRecord { key, payload: (0..position % 81).map(|offset| (offset ^ position) as u8).collect() }
            }).collect();
            let reference = fixture(&records);
            for interval in 0..3 {
                let start = interval * length;
                let (expected, positions) = direct_entries(&records, start, length);
                let sorted: Vec<_> = positions.iter().flatten().copied().collect();
                let refs = interval_refs(&reference, height, interval);
                let base = if height == 0 { 0 } else { reference.groups.branch_range(height, interval).unwrap().start };
                let new_groups: Vec<_> = positions.iter().filter(|positions| height != 0
                    && positions[0] < start + length / 2 && *positions.last().unwrap() >= start + length / 2).collect();
                let members: usize = new_groups.iter().map(|positions| positions.len()).sum();
                let old = old_probes(&reference, height, interval);
                for collect_entries in [false, true] {
                    for single_step in [true, false] {
                        let mut archive = reference.clone();
                        archive.branch_hashes[height as usize] = reference.branch_hashes[height as usize].iter().take(base).copied().collect();
                        let inputs = ValueInputs { sorted: &sorted, groups: &refs, view: archive.groups.view(),
                            records: &archive.records, references: &archive.references, leaves: &archive.leaf_hashes };
                        let mut builder = ValueBuilder::new(height, length, expected.len(), collect_entries).unwrap();
                        let mut round = 0;
                        while !builder.is_complete() {
                            stages[builder.stage() as usize] = true;
                            let budget = if single_step { 1 } else { [0, 1, 3, 17, 64][round % 5] };
                            let before = builder.work();
                            let heap = builder.allocated_heap_bytes();
                            let consumed = builder.advance(&inputs, &mut archive.branch_hashes, budget).unwrap();
                            let after = builder.work();
                            assert!(consumed <= budget);
                            assert_eq!(after.interval_body_steps - before.interval_body_steps, consumed);
                            for delta in [after.groups_visited - before.groups_visited, after.joined_groups - before.joined_groups,
                                after.entry_writes - before.entry_writes, after.entry_allocations - before.entry_allocations,
                                after.list_references - before.list_references, after.list_hashes - before.list_hashes] {
                                assert!(delta <= consumed);
                            }
                            assert!(after.groups_visited - before.groups_visited + after.list_references - before.list_references
                                + after.list_hashes - before.list_hashes <= consumed);
                            assert!(after.list_bytes - before.list_bytes <= 32 * consumed);
                            assert!(after.cache_allocations - before.cache_allocations <= 2 * consumed);
                            assert_eq!(after.group_node_visits, 0);
                            if after.entry_allocations == before.entry_allocations { assert_eq!(builder.allocated_heap_bytes(), heap); }
                            for &(old_height, old_interval, rank, value) in &old {
                                assert_eq!(archive.historical_value(old_height, old_interval, rank), Some(value));
                            }
                            round += 1;
                        }
                        stages[ValueBuildStage::Complete as usize] = true;
                        assert_eq!(builder.advance(&inputs, &mut archive.branch_hashes, usize::MAX).unwrap(), 0);
                        let product = builder.finish().unwrap();
                        let work = product.work;
                        assert_eq!(work.interval_body_steps, 1 + expected.len() + members + new_groups.len());
                        assert!(work.interval_body_steps <= 4 * length);
                        assert_eq!(work.groups_visited, expected.len());
                        assert_eq!(work.joined_groups, new_groups.len());
                        assert_eq!(work.list_references, members);
                        assert_eq!(work.list_hashes, new_groups.len());
                        assert_eq!(work.list_bytes, 15 * new_groups.len() + 32 * members);
                        assert_eq!(work.group_node_visits, 0);
                        assert_eq!(work.record_bytes, 0);
                        assert_eq!(work.entry_allocations, usize::from(collect_entries));
                        assert_eq!(work.entry_writes, if collect_entries { expected.len() } else { 0 });
                        if collect_entries { assert_eq!(product.entries, expected); }
                        else { assert!(product.entries.is_empty()); }
                        for (rank, entry) in expected.iter().enumerate() {
                            assert_eq!(archive.historical_value(height, interval, rank), Some(entry.value));
                        }
                        assert_eq!(archive.branch_hashes[height as usize].len(), base + new_groups.len());
                        assert_eq!(archive.branch_hashes[height as usize].work().copied_items, 0);
                        joined += new_groups.len();
                        aliased += expected.len() - new_groups.len();
                        completed += 1;
                    }
                }
            }
        }
    }
    assert_eq!(completed, 600);
    assert!(joined > 0 && aliased > 0);
    assert!(stages[..ValueBuildStage::Failed as usize].iter().all(|&seen| seen));
}

#[test]
fn flat_value_builders_reject_bad_shapes_and_unfinished_results() {
    assert!(matches!(ValueBuilder::new(0, 0, 0, true), Err(BuildError::InvalidLength)));
    assert!(matches!(ValueBuilder::new(2, 4, 0, true), Err(BuildError::InvalidLength)));
    assert!(matches!(ValueBuilder::new(2, 4, 5, true), Err(BuildError::InvalidLength)));
    assert!(matches!(ValueBuilder::new(usize::BITS, 1, 1, true), Err(BuildError::SizeOverflow)));
    let records: Vec<_> = (0..128).map(|position|
        SourceRecord { key: [position as u8 % 19; 32], payload: vec![position as u8] }).collect();
    let reference = fixture(&records);
    let (_, positions) = direct_entries(&records, 0, 128);
    let sorted: Vec<_> = positions.iter().flatten().copied().collect();
    let refs = interval_refs(&reference, 7, 0);
    for stage in [ValueBuildStage::Reserve, ValueBuildStage::Groups, ValueBuildStage::Members, ValueBuildStage::Finalize] {
        let mut archive = reference.clone();
        archive.branch_hashes[7] = ObjectArena::default();
        let inputs = ValueInputs { sorted: &sorted, groups: &refs, view: archive.groups.view(),
            records: &archive.records, references: &archive.references, leaves: &archive.leaf_hashes };
        let mut builder = ValueBuilder::new(7, 128, refs.len(), true).unwrap();
        while builder.stage() != stage {
            assert!(!builder.is_complete());
            builder.advance(&inputs, &mut archive.branch_hashes, 1).unwrap();
        }
        let before = builder.work();
        assert_eq!(builder.advance(&inputs, &mut archive.branch_hashes, 0).unwrap(), 0);
        assert_eq!(builder.work(), before);
        assert!(matches!(builder.finish(), Err(BuildError::IncompleteBuild)));
    }
}
