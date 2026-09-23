use crate::*;

fn check_index(index: &SelectIndex, reference: &SelectIndex, length: usize, positions: &[usize]) {
    assert_eq!(index.len(), length);
    assert_eq!(index.ones(), positions.len());
    assert_eq!(index.kind(), reference.kind());
    assert_eq!(index.layout(), reference.layout());
    assert_eq!(index.payload_bits(), reference.payload_bits());
    assert!(index.allocated_heap_bytes() <= reference.allocated_heap_bytes());
    for (rank, &position) in positions.iter().enumerate() {
        assert_eq!(index.select(rank), Some(position));
        assert_eq!(index.select(rank), reference.select(rank));
        assert_eq!(index.rank_before(position), Some(rank));
        assert_eq!(index.rank_before(position + 1), Some(rank + 1));
        assert_eq!(index.bit(position), Some(true));
    }
    let stride = if length <= 4097 { 1 } else { 997 };
    for end in (0..=length).step_by(stride) {
        assert_eq!(index.rank_before(end), Some(positions.partition_point(|&p| p < end)));
        assert_eq!(index.rank_before(end), reference.rank_before(end));
        if end < length {
            assert_eq!(index.bit(end), Some(positions.binary_search(&end).is_ok()));
            assert_eq!(index.bit(end), reference.bit(end));
        }
    }
    assert_eq!(index.rank_before(length), Some(positions.len()));
    assert_eq!(index.rank_before(length + 1), None);
    assert_eq!(index.bit(length), None);
    assert_eq!(index.select(positions.len()), None);
}

fn check_work(index: &SelectIndex, work: SelectBuildWork, length: usize, positions: &[usize]) {
    assert_eq!(work.positions_checked, positions.len());
    if index.kind() != SelectKind::Directory {
        assert_eq!(work.steps, positions.len().max(1));
        assert_eq!(work.allocations, 0);
        assert_eq!(work.zeroed_words, 0);
        return;
    }
    let layout = index.layout();
    let h = usize::BITS - length.leading_zeros();
    let s = layout.superblock_ones;
    let r = layout.subblock_ones;
    let long_span = s * s;
    let offset_width = (usize::BITS - (length.min(long_span) - 1).leading_zeros()) as usize;
    let mut short_subblocks = 0;
    let mut explicit = 0;
    for block in positions.chunks(s) {
        if block[block.len() - 1] - block[0] + 1 > long_span { explicit += block.len(); }
        else {
            for sub in block.chunks(r) {
                short_subblocks += 1;
                if sub[sub.len() - 1] - sub[0] + 1 > layout.short_window { explicit += sub.len(); }
            }
        }
    }
    let bit_lengths = [length, layout.superblocks * h as usize, layout.subblock_slots * offset_width,
        layout.long_superblocks * s * h as usize, layout.long_subblocks * r * offset_width,
        layout.superblocks, layout.subblock_slots];
    let word_counts = bit_lengths.map(|bits| bits.div_ceil(64));
    let zero_steps: usize = word_counts.iter().map(|&words| words.max(1)).sum();
    let prefix_entries = word_counts[0] + word_counts[5] + word_counts[6] + 3;
    assert_eq!(work.planned_superblocks, layout.superblocks);
    assert_eq!(work.planned_subblocks, short_subblocks);
    assert_eq!(work.reservation_steps, 10);
    assert_eq!(work.allocations, word_counts.iter().filter(|&&words| words != 0).count() + 4);
    assert_eq!(work.zeroed_words, word_counts.iter().sum());
    assert_eq!(work.zero_steps, zero_steps);
    assert_eq!(work.raw_marks, positions.len());
    assert_eq!(work.directory_rows, layout.superblocks + short_subblocks);
    assert_eq!(work.explicit_positions, explicit);
    assert!(explicit <= positions.len());
    assert_eq!(work.packed_fields, layout.superblocks + short_subblocks + explicit);
    assert_eq!(work.flag_marks, layout.long_superblocks + layout.long_subblocks);
    assert_eq!(work.prefix_entries, prefix_entries);
    assert_eq!(work.prefix_word_reads, prefix_entries - 3);
    assert_eq!(work.steps, 2 * positions.len() + 2 * (layout.superblocks + short_subblocks)
        + explicit + 10 + zero_steps + prefix_entries);
    if length.is_power_of_two() { assert!(work.steps <= 10 * length); }
}

#[test]
fn select_steps_match_reference_layouts_queries_and_exact_budgets() {
    let mut fixtures = vec![
        (0, vec![]), (1, vec![]), (1, vec![0]), (8, (0..8).collect()), (8, vec![3, 7]),
        (64, vec![0, 31, 63]), (65, vec![0]), (65, vec![64]), (65, vec![0, 64]),
        (1024, (1..1024).step_by(2).collect()), (1024, (0..511).collect()),
        (4097, (0..4097).step_by(29).collect()), (1 << 18, vec![0, (1 << 18) - 1]),
    ];
    let mut clustered = Vec::new();
    for start in [0, 500000, 1100000, 1700000] { clustered.extend(start..start + 30000); }
    fixtures.push((1 << 21, clustered));
    fixtures.push((1 << 21, (0..20000).map(|i| i * 53).collect()));
    let mut stages = [false; 10];
    let mut observed_long_superblocks = 0;
    let mut observed_long_subblocks = 0;
    for (length, positions) in fixtures {
        let reference = SelectIndex::new_reference(length, &positions).unwrap();
        for single_step in [true, false] {
            let mut builder = SelectBuilder::new(length, positions.clone()).unwrap();
            let mut round = 0;
            while !builder.is_complete() {
                stages[builder.stage() as usize] = true;
                let budget = if single_step { 1 } else { [0, 1, 7, 2, 31, 64][round % 6] };
                let before = builder.work();
                let heap = builder.allocated_heap_bytes();
                let consumed = builder.advance(budget).unwrap();
                let after = builder.work();
                assert!(consumed <= budget);
                assert_eq!(after.steps - before.steps, consumed);
                for delta in [after.positions_checked - before.positions_checked,
                    after.planned_superblocks - before.planned_superblocks,
                    after.planned_subblocks - before.planned_subblocks,
                    after.reservation_steps - before.reservation_steps, after.allocations - before.allocations,
                    after.zero_steps - before.zero_steps, after.zeroed_words - before.zeroed_words,
                    after.raw_marks - before.raw_marks, after.directory_rows - before.directory_rows,
                    after.explicit_positions - before.explicit_positions, after.packed_fields - before.packed_fields,
                    after.flag_marks - before.flag_marks, after.prefix_entries - before.prefix_entries,
                    after.prefix_word_reads - before.prefix_word_reads] { assert!(delta <= consumed); }
                if after.allocations == before.allocations { assert_eq!(builder.allocated_heap_bytes(), heap); }
                round += 1;
            }
            stages[SelectBuildStage::Complete as usize] = true;
            assert_eq!(builder.advance(usize::MAX).unwrap(), 0);
            let work = builder.work();
            let index = builder.finish().unwrap();
            check_index(&index, &reference, length, &positions);
            check_work(&index, work, length, &positions);
            observed_long_superblocks += index.layout().long_superblocks;
            observed_long_subblocks += index.layout().long_subblocks;
        }
    }
    assert!(stages[..SelectBuildStage::Failed as usize].iter().all(|&seen| seen));
    assert!(observed_long_superblocks > 0 && observed_long_subblocks > 128);
}

#[test]
fn select_builders_reject_invalid_and_unfinished_results() {
    assert_eq!(SelectBuilder::new(0, vec![0]).unwrap_err(), SelectError::InvalidPositions);
    for (length, positions) in [(64, vec![1, usize::MAX]), (65, vec![1, 1]),
        (65, vec![3, 2]), (65, vec![5, 65]), (1 << 21, vec![10, 15, 17, 14])] {
        let mut builder = SelectBuilder::new(length, positions).unwrap();
        assert_eq!(builder.advance(usize::MAX), Err(SelectError::InvalidPositions));
        assert_eq!(builder.stage(), SelectBuildStage::Failed);
        assert_eq!(builder.work().allocations, 0);
        assert_eq!(builder.work().zeroed_words, 0);
        assert_eq!(builder.advance(0), Err(SelectError::InvalidPositions));
        assert_eq!(builder.finish().unwrap_err(), SelectError::InvalidPositions);
    }
    for stage in [SelectBuildStage::Validate, SelectBuildStage::Plan, SelectBuildStage::Reserve,
        SelectBuildStage::Zero, SelectBuildStage::RawMarks, SelectBuildStage::DirectoryRows,
        SelectBuildStage::ExplicitPositions, SelectBuildStage::Prefix] {
        let mut builder = SelectBuilder::new(1024, (0..1024).step_by(7).collect()).unwrap();
        while builder.stage() != stage {
            assert!(!builder.is_complete(), "missing stage {stage:?}");
            builder.advance(1).unwrap();
        }
        let before = builder.work();
        assert_eq!(builder.advance(0).unwrap(), 0);
        assert_eq!(builder.work(), before);
        assert_eq!(builder.finish().unwrap_err(), SelectError::IncompleteBuild);
    }
    assert_eq!(SelectBuilder::new(0, vec![]).unwrap().finish().unwrap_err(), SelectError::IncompleteBuild);
}
