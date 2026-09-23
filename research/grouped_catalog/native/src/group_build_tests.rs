use super::*;
use super::group_build::{GroupBuildStage, GroupBuilder};

fn reference_archive(keys: &[usize]) -> GroupedRoutingArchive<usize> {
    let mut archive = GroupedRoutingArchive::new();
    for &key in keys {
        let mut pending = Vec::new();
        let GroupedRoutingArchive { routing, state } = &mut archive;
        routing.append_observed(key, |height, interval, sorted, keys| {
            state.closed_reference(height, interval, sorted, keys, &mut pending);
        }).unwrap();
        let height = routing.len().trailing_zeros() as usize;
        state.ensure_height(height);
        assert!(state.cover[height].is_empty());
        state.cover[height] = pending;
    }
    archive
}

fn child_groups(archive: &GroupedRoutingArchive<usize>, height: u32, interval: usize) -> Vec<GroupRef> {
    (0..archive.routing.group_count(height, interval).unwrap())
        .map(|rank| archive.locate_group(height, interval, rank).unwrap().reference).collect()
}

fn unfinished_fixture(reference: &GroupedRoutingArchive<usize>, height: u32, interval: usize)
    -> GroupedRoutingArchive<usize> {
    let mut archive = reference.clone();
    let base = reference.state.directories[height as usize][interval].base;
    archive.state.branches[height as usize] = reference.state.branches[height as usize].iter().take(base).copied().collect();
    archive.state.directories[height as usize] = reference.state.directories[height as usize].iter().take(interval).cloned().collect();
    for position in interval << height..(interval + 1) << height {
        archive.state.masks[position] &= !(1u64 << height);
    }
    archive
}

fn assert_old_group_probes(archive: &GroupedRoutingArchive<usize>, reference: &GroupedRoutingArchive<usize>,
    height: u32, interval: usize) {
    let count = reference.routing.group_count(height, interval).unwrap();
    for rank in [0, count / 2, count - 1] {
        assert_eq!(archive.locate_group(height, interval, rank), reference.locate_group(height, interval, rank));
    }
}

#[test]
fn group_interval_steps_match_source_groups_and_preserve_partial_build_queries() {
    let mut stages = [false; 10];
    let mut completed = 0;
    let mut joined = 0;
    let mut aliased = 0;
    for height in 1..=9 {
        let length = 1usize << height;
        for pattern in 0..5 {
            let keys: Vec<_> = (0..3 * length).map(|position| match pattern {
                0 => 3,
                1 => position,
                2 => 3 * length - position,
                3 => (position * 19 ^ (position / 5)) % 31,
                _ => (position % length < length / 2) as usize * 100 + position % 7,
            }).collect();
            let source: ObjectArena<_> = keys.iter().copied().collect();
            let reference = reference_archive(&keys);
            for interval in 0..3 {
                let start = interval * length;
                let mut sorted: Vec<_> = (start..start + length).collect();
                sorted.sort_by_key(|&position| (keys[position], position));
                let mut expected = std::collections::BTreeMap::<usize, Vec<usize>>::new();
                for position in start..start + length { expected.entry(keys[position]).or_default().push(position); }
                for single_step in [true, false] {
                    let mut archive = unfinished_fixture(&reference, height, interval);
                    let base = archive.state.branches[height as usize].len();
                    let mut builder = GroupBuilder::new(height, interval, length, base,
                        child_groups(&reference, height - 1, 2 * interval),
                        child_groups(&reference, height - 1, 2 * interval + 1)).unwrap();
                    let mut round = 0;
                    while !builder.is_complete() {
                        stages[builder.stage() as usize] = true;
                        let budget = if single_step { 1 } else { [0, 1, 3, 17, 64][round % 5] };
                        let before = builder.work();
                        let consumed = builder.advance(&mut archive.state, &sorted, &source, budget).unwrap();
                        let after = builder.work();
                        assert!(consumed <= budget);
                        assert_eq!(after.interval_body_steps - before.interval_body_steps, consumed);
                        for delta in [after.temporary_allocations - before.temporary_allocations,
                            after.groups_emitted - before.groups_emitted, after.key_comparisons - before.key_comparisons,
                            after.record_scans - before.record_scans, after.mask_updates - before.mask_updates,
                            after.branch_nodes - before.branch_nodes, after.marker_writes - before.marker_writes,
                            after.marker_body_steps - before.marker_body_steps,
                            after.marker_zeroed_words - before.marker_zeroed_words,
                            after.marker_allocations - before.marker_allocations] { assert!(delta <= consumed); }
                        assert!(after.record_key_comparisons - before.record_key_comparisons <= 2 * consumed);
                        assert!(after.branch_allocations - before.branch_allocations <= 2 * consumed);
                        assert!(after.groups_emitted - before.groups_emitted + after.record_scans - before.record_scans
                            + after.marker_body_steps - before.marker_body_steps <= consumed);
                        assert!(builder.allocated_heap_bytes() <= 128 * length + 2048);
                        for old in 0..interval { assert_old_group_probes(&archive, &reference, height, old); }
                        if let Some(top) = start.checked_ilog2() {
                            for old_height in height + 1..=top {
                                for old in 0..start >> old_height {
                                    assert_old_group_probes(&archive, &reference, old_height, old);
                                }
                            }
                        }
                        for child in [2 * interval, 2 * interval + 1] {
                            assert_old_group_probes(&archive, &reference, height - 1, child);
                        }
                        // Routing is already published in this fixture. F and the
                        // corresponding masks are nevertheless not ready to query.
                        assert_eq!(archive.routing.group_count(height, interval), Some(expected.len()));
                        assert_eq!(archive.locate_group(height, interval, 0), None);
                        assert_eq!(archive.locate_group(height, interval, expected.len() - 1), None);
                        assert_eq!(archive.branch_range(height, interval), None);
                        round += 1;
                    }
                    stages[GroupBuildStage::Complete as usize] = true;
                    assert_eq!(builder.advance(&mut archive.state, &sorted, &source, usize::MAX).unwrap(), 0);
                    let product = builder.finish().unwrap();
                    let work = product.work;
                    assert_eq!(work.temporary_allocations, 3);
                    assert_eq!(work.groups_emitted, expected.len());
                    assert_eq!(work.record_scans, length);
                    assert_eq!(work.record_key_comparisons, length - 1 + expected.len());
                    let joins: Vec<_> = expected.values().filter(|positions|
                        positions[0] < start + length / 2 && *positions.last().unwrap() >= start + length / 2).collect();
                    assert_eq!(work.branch_nodes, joins.len());
                    assert_eq!(work.marker_writes, joins.len());
                    assert_eq!(work.mask_updates, joins.iter().map(|positions| positions.len()).sum());
                    assert_eq!(work.interval_body_steps, length + expected.len() + work.marker_body_steps + 5);
                    assert!(work.marker_body_steps <= 10 * length);
                    assert!(work.interval_body_steps <= 15 * length);
                    let reference_directory = &reference.state.directories[height as usize][interval];
                    assert_eq!(product.directory.base, reference_directory.base);
                    assert_eq!(product.directory.marks.ones(), reference_directory.marks.ones());
                    assert_eq!(product.directory.marks.payload_bits(), reference_directory.marks.payload_bits());
                    for rank in 0..product.directory.marks.ones() {
                        assert_eq!(product.directory.marks.select(rank), reference_directory.marks.select(rank));
                    }
                    for position in start..start + length {
                        assert_eq!(archive.state.masks[position], reference.state.masks[position]);
                    }
                    assert_eq!(archive.locate_group(height, interval, 0), None);
                    archive.state.directories[height as usize].push(product.directory);
                    for (rank, positions) in expected.values().enumerate() {
                        let located = archive.locate_group(height, interval, rank).unwrap();
                        assert_eq!(located, reference.locate_group(height, interval, rank).unwrap());
                        assert_eq!(located.reference, product.groups[rank]);
                        assert_eq!(located.summary, GroupSummary { count: positions.len(), first: positions[0], last: *positions.last().unwrap() });
                        assert_eq!(archive.members(located.reference).unwrap().collect::<Vec<_>>(), *positions);
                    }
                    joined += joins.len();
                    aliased += expected.len() - joins.len();
                    completed += 1;
                }
            }
        }
    }
    assert_eq!(completed, 270);
    assert!(joined > 0 && aliased > 0);
    assert!(stages[..GroupBuildStage::Failed as usize].iter().all(|&seen| seen));
}

#[test]
fn group_interval_rejects_invalid_shapes_and_every_unfinished_phase() {
    assert_eq!(GroupBuilder::new(0, 0, 1, 0, vec![], vec![]).unwrap_err(), BuildError::InvalidLength);
    assert_eq!(GroupBuilder::new(1, 0, 2, 0, vec![GroupRef::Leaf(0)], vec![]).unwrap_err(), BuildError::InvalidLength);
    assert_eq!(GroupBuilder::new(1, 0, 2, 0, vec![GroupRef::Leaf(0); 2], vec![GroupRef::Leaf(1)]).unwrap_err(), BuildError::InvalidLength);
    assert_eq!(GroupBuilder::new(usize::BITS, 0, 1, 0, vec![], vec![]).unwrap_err(), BuildError::SizeOverflow);
    assert_eq!(GroupBuilder::new(1, usize::MAX, 2, 0, vec![GroupRef::Leaf(0)], vec![GroupRef::Leaf(1)]).unwrap_err(), BuildError::SizeOverflow);
    let keys: Vec<_> = (0..128).map(|position| position % 19).collect();
    let source: ObjectArena<_> = keys.iter().copied().collect();
    let reference = reference_archive(&keys);
    let mut sorted: Vec<_> = (0..128).collect();
    sorted.sort_by_key(|&position| (keys[position], position));
    for stage in [GroupBuildStage::ReserveGroups, GroupBuildStage::ReserveJoins, GroupBuildStage::ReserveMarks,
        GroupBuildStage::Merge, GroupBuildStage::Scan, GroupBuildStage::BeginSelect,
        GroupBuildStage::Select, GroupBuildStage::FinishSelect] {
        let mut archive = unfinished_fixture(&reference, 7, 0);
        let mut builder = GroupBuilder::new(7, 0, 128, 0,
            child_groups(&reference, 6, 0), child_groups(&reference, 6, 1)).unwrap();
        while builder.stage() != stage {
            assert!(!builder.is_complete());
            builder.advance(&mut archive.state, &sorted, &source, 1).unwrap();
        }
        let before = builder.work();
        assert_eq!(builder.advance(&mut archive.state, &sorted, &source, 0).unwrap(), 0);
        assert_eq!(builder.work(), before);
        assert!(matches!(builder.finish(), Err(BuildError::IncompleteBuild)));
        assert_eq!(archive.locate_group(7, 0, 0), None);
    }
}
