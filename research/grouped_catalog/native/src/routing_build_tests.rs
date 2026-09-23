use super::*;
use crate::route_build::{RoutingBuildStage, RoutingBuilder};

fn sorted_positions(keys: &[usize], start: usize, end: usize) -> Vec<usize> {
    let mut positions: Vec<_> = (start..end).collect();
    positions.sort_by_key(|&position| (keys[position], position));
    positions
}

fn prepared_planes(keys: &[usize], height: u32, intervals: usize) -> Vec<RankPlane> {
    let length = 1usize << height;
    (0..=height.trailing_zeros()).map(|level| {
        let jump = 1u32 << level;
        let mut plane = RankPlane::new(RankLayout::new(length, jump).unwrap());
        for interval in 0..intervals {
            let start = interval * length;
            let sorted = sorted_positions(keys, start, start + length);
            let labels: Vec<_> = sorted.iter().map(|&p| ((p - start) >> (height - jump)) as u64).collect();
            plane.push_reference(&labels).unwrap();
        }
        plane
    }).collect()
}

#[test]
fn routing_interval_steps_preserve_old_queries_and_hide_unfinished_publication() {
    let mut stages = [false; 13];
    let mut completed = 0;
    for height in 1..=10u32 {
        let length = 1usize << height;
        for pattern in 0..5 {
            let keys: Vec<_> = (0..3 * length).map(|position| match pattern {
                0 => 7,
                1 => position,
                2 => 3 * length - position,
                3 => (position * 29 ^ (position / 5)) % 23,
                _ => (position % length < length / 2) as usize * 100 + position % 7,
            }).collect();
            let mut full = RoutingArchive::new();
            for &key in &keys { full.append(key).unwrap(); }
            for interval in 0..3 {
                let start = interval * length;
                let expected = sorted_positions(&keys, start, start + length);
                let expected_starts: Vec<_> = (0..length).filter(|&rank|
                    rank == 0 || keys[expected[rank - 1]] != keys[expected[rank]]).collect();
                let old_sorted: Vec<_> = (0..interval).map(|old|
                    sorted_positions(&keys, old * length, (old + 1) * length)).collect();
                for single_step in [true, false] {
                    let mut archive = full.clone();
                    // Keep all descendant helpers, but only the earlier slots at
                    // this height. Ancestor lookups are outside this fixture.
                    archive.planes[height as usize] = prepared_planes(&keys, height, interval);
                    archive.groups[height as usize] = full.groups[height as usize].iter().take(interval).cloned().collect();
                    let mut builder = RoutingBuilder::new(height, interval,
                        sorted_positions(&keys, start, start + length / 2),
                        sorted_positions(&keys, start + length / 2, start + length)).unwrap();
                    let mut round = 0;
                    while !builder.is_complete() {
                        stages[builder.stage() as usize] = true;
                        let budget = if single_step { 1 } else { [0, 1, 3, 17, 64][round % 5] };
                        let before = builder.work();
                        let consumed = builder.advance(&archive.keys, &mut archive.planes[height as usize], budget).unwrap();
                        let after = builder.work();
                        assert!(consumed <= budget);
                        assert_eq!(after.interval_body_steps - before.interval_body_steps, consumed);
                        for delta in [after.run_allocations - before.run_allocations,
                            after.label_allocations - before.label_allocations,
                            after.merged_records - before.merged_records,
                            after.key_comparisons - before.key_comparisons,
                            after.projected_labels - before.projected_labels,
                            after.group_key_comparisons - before.group_key_comparisons,
                            after.group_boundaries - before.group_boundaries,
                            after.rank_body_steps - before.rank_body_steps,
                            after.select_body_steps - before.select_body_steps] { assert!(delta <= consumed); }
                        assert!(after.merged_records - before.merged_records
                            + after.projected_labels - before.projected_labels
                            + after.rank_body_steps - before.rank_body_steps
                            + after.select_body_steps - before.select_body_steps <= consumed);
                        let pending: usize = archive.planes[height as usize].iter().map(RankPlane::pending_workspace_bytes).sum();
                        assert!(builder.allocated_heap_bytes() + pending <= 128 * length + 4096);
                        for (old, sorted) in old_sorted.iter().enumerate() {
                            for rank in [0, length / 3, length - 1] {
                                assert_eq!(archive.decode(height, old, rank).unwrap().position, sorted[rank]);
                                assert_eq!(archive.decode(height, old, rank), full.decode(height, old, rank));
                            }
                        }
                        assert_eq!(archive.decode(height, interval, 0), None);
                        assert_eq!(archive.route_to_height(height, interval, 0, height), None);
                        assert_eq!(archive.group_count(height, interval), None);
                        round += 1;
                    }
                    stages[RoutingBuildStage::Complete as usize] = true;
                    assert_eq!(builder.advance(&archive.keys, &mut archive.planes[height as usize], usize::MAX).unwrap(), 0);
                    let product = builder.finish().unwrap();
                    assert_eq!(product.sorted, expected);
                    assert_eq!(product.groups.ones(), expected_starts.len());
                    for (rank, &position) in expected_starts.iter().enumerate() {
                        assert_eq!(product.groups.select(rank), Some(position));
                    }
                    let work = product.work;
                    let sequences = 1 + height.trailing_zeros() as usize;
                    assert_eq!(work.run_allocations, 2);
                    assert_eq!(work.label_allocations, sequences);
                    assert_eq!(work.merged_records, length);
                    assert_eq!(work.group_key_comparisons, length - 1);
                    assert_eq!(work.group_boundaries, expected_starts.len());
                    assert_eq!(work.projected_labels, sequences * length);
                    assert!(work.rank_body_steps <= 7 * work.projected_labels);
                    assert_eq!(work.interval_body_steps, length + work.projected_labels
                        + work.rank_body_steps + work.select_body_steps + 3 * sequences + 4);
                    assert!(work.select_body_steps <= 10 * length);
                    assert!(work.interval_body_steps <= 24 * length * sequences);
                    for (level, plane) in archive.planes[height as usize].iter().enumerate() {
                        assert_eq!(plane.intervals(), interval + 1);
                        assert!(plane.pending_work().is_none());
                        let target = height - (1u32 << level);
                        let labels: Vec<_> = expected.iter().map(|&p| ((p - start) >> target) as u64).collect();
                        for (rank, &symbol) in labels.iter().enumerate() {
                            let count = labels[..rank].iter().filter(|&&prior| prior == symbol).count();
                            assert_eq!(plane.query(interval, rank), Some((symbol, count)));
                        }
                    }
                    // Even complete rank slots remain hidden until the final header.
                    assert_eq!(archive.decode(height, interval, 0), None);
                    archive.groups[height as usize].push(product.groups);
                    for (rank, &position) in expected.iter().enumerate() {
                        assert_eq!(archive.decode(height, interval, rank).unwrap().position, position);
                    }
                    assert_eq!(archive.group_count(height, interval), Some(expected_starts.len()));
                    completed += 1;
                }
            }
        }
    }
    assert_eq!(completed, 300);
    assert!(stages[..RoutingBuildStage::Failed as usize].iter().all(|&seen| seen));
}

#[test]
fn routing_interval_rejects_invalid_shapes_and_unfinished_results() {
    assert_eq!(RoutingBuilder::new(0, 0, vec![], vec![]).unwrap_err(), BuildError::InvalidLength);
    assert_eq!(RoutingBuilder::new(2, 0, vec![0], vec![2, 3]).unwrap_err(), BuildError::InvalidLength);
    assert_eq!(RoutingBuilder::new(usize::BITS, 0, vec![], vec![]).unwrap_err(), BuildError::SizeOverflow);
    assert_eq!(RoutingBuilder::new(1, usize::MAX, vec![0], vec![1]).unwrap_err(), BuildError::SizeOverflow);
    let keys: Vec<_> = (0..64).map(|position| position % 7).collect();
    let source: ObjectArena<_> = keys.iter().copied().collect();
    for stage in [RoutingBuildStage::ReserveMerged, RoutingBuildStage::ReserveStarts,
        RoutingBuildStage::Merge, RoutingBuildStage::ReserveLabels, RoutingBuildStage::Project,
        RoutingBuildStage::BeginRank, RoutingBuildStage::Rank, RoutingBuildStage::FinishRank,
        RoutingBuildStage::BeginSelect, RoutingBuildStage::Select, RoutingBuildStage::FinishSelect] {
        let mut planes = prepared_planes(&keys, 6, 0);
        let mut builder = RoutingBuilder::new(6, 0, sorted_positions(&keys, 0, 32),
            sorted_positions(&keys, 32, 64)).unwrap();
        while builder.stage() != stage {
            assert!(!builder.is_complete());
            builder.advance(&source, &mut planes, 1).unwrap();
        }
        let before = builder.work();
        assert_eq!(builder.advance(&source, &mut planes, 0).unwrap(), 0);
        assert_eq!(builder.work(), before);
        assert!(matches!(builder.finish(), Err(BuildError::IncompleteBuild)));
    }
    let mut planes = prepared_planes(&keys, 6, 0);
    planes[0].begin_push(vec![0; 64]).unwrap();
    let mut builder = RoutingBuilder::new(6, 0, sorted_positions(&keys, 0, 32),
        sorted_positions(&keys, 32, 64)).unwrap();
    assert_eq!(builder.advance(&source, &mut planes, usize::MAX), Err(BuildError::BuildPending));
    assert_eq!(builder.stage(), RoutingBuildStage::Failed);
    assert_eq!(builder.advance(&source, &mut planes, 0), Err(BuildError::BuildPending));
    assert!(matches!(builder.finish(), Err(BuildError::BuildPending)));
}
