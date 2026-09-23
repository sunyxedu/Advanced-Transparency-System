use crate::*;

fn shuffled_symbols(len: usize, bits: u32, salt: u64) -> Vec<u64> {
    let mut values: Vec<_> = (0..len).map(|i| (i % (1usize << bits)) as u64).collect();
    let mut state = salt;
    for i in (1..len).rev() {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        values.swap(i, state as usize % (i + 1));
    }
    values
}

fn check_sequence(plane: &RankPlane, interval: usize, symbols: &[u64]) {
    let mut counts = vec![0; 1usize << plane.layout().alphabet_bits()];
    for (position, &symbol) in symbols.iter().enumerate() {
        assert_eq!(plane.query(interval, position), Some((symbol, counts[symbol as usize])));
        counts[symbol as usize] += 1;
    }
}

#[test]
fn resumed_rank_slots_match_reference_and_preserve_old_queries_at_each_budget() {
    let mut layouts = vec![RankLayout::with_kind(64, 2, RankKind::TwoLevel, Some(3)).unwrap()];
    for height in 0..=10 {
        for bits in 0..=height {
            layouts.push(RankLayout::new(1usize << height, bits).unwrap());
        }
    }
    for height in 2..=9 {
        for bits in 1..=3.min(height) {
            for kind in [RankKind::WordHistograms, RankKind::LocalRanks, RankKind::TwoLevel] {
                layouts.push(RankLayout::with_kind(1usize << height, bits, kind, None).unwrap());
            }
        }
    }
    let mut stages = [false; 9];
    for (fixture, layout) in layouts.into_iter().enumerate() {
        let len = layout.len();
        let bits = layout.alphabet_bits();
        let mut reference = RankPlane::new(layout.clone());
        let mut plane = RankPlane::new(layout);
        let mut history = Vec::new();
        for version in 0..4 {
            let symbols = shuffled_symbols(len, bits, 313831 + version as u64 * 773);
            let expected_stats = reference.push_reference(&symbols).unwrap();
            let published_bits = plane.payload_bits();
            let initialized = plane.initialized_words();
            let mut probes = Vec::new();
            for interval in 0..version {
                for position in [0, len / 3, len - 1] {
                    probes.push((interval, position, plane.query(interval, position)));
                }
            }
            plane.begin_push(symbols.clone()).unwrap();
            let workspace = plane.pending_workspace_bytes();
            let mut round = 0;
            while !plane.pending_is_complete() {
                stages[plane.pending_stage().unwrap() as usize] = true;
                let budget = if fixture == 0 { 1 } else { [0, 1, 7, 2, 31][round % 5] };
                let before = plane.pending_work().unwrap();
                let arena_before = plane.arena_work();
                let consumed = plane.advance_push(budget).unwrap();
                let after = plane.pending_work().unwrap();
                let arena_after = plane.arena_work();
                assert!(consumed <= budget);
                assert_eq!(after.steps - before.steps, consumed);
                assert!(after.initialized_counters - before.initialized_counters <= 2 * consumed);
                assert!(after.frequencies_checked - before.frequencies_checked <= consumed);
                assert!(after.zeroed_words - before.zeroed_words <= consumed);
                assert!(after.histogram_boundaries - before.histogram_boundaries <= consumed);
                assert!(after.stats.symbol_visits - before.stats.symbol_visits <= consumed);
                assert!(after.stats.histogram_cells_written - before.stats.histogram_cells_written <= consumed);
                assert!(after.stats.counter_reset_cells - before.stats.counter_reset_cells <= consumed);
                assert!(after.stats.packed_fields_written - before.stats.packed_fields_written <= 2 * consumed);
                assert_eq!(arena_after.pushed_words - arena_before.pushed_words, after.zeroed_words - before.zeroed_words);
                assert!(arena_after.block_allocations - arena_before.block_allocations <= after.zeroed_words - before.zeroed_words);
                assert!(arena_after.directory_allocations - arena_before.directory_allocations <= after.zeroed_words - before.zeroed_words);
                assert_eq!(arena_after.copied_words, 0);
                assert_eq!(plane.pending_workspace_bytes(), workspace);
                assert_eq!(plane.payload_bits(), published_bits);
                assert_eq!(plane.intervals(), version);
                assert_eq!(plane.query(version, 0), None);
                for &(interval, position, expected) in &probes {
                    assert_eq!(plane.query(interval, position), expected);
                }
                round += 1;
            }
            stages[RankAppendStage::Complete as usize] = true;
            assert_eq!(plane.advance_push(usize::MAX).unwrap(), 0);
            let work = plane.finish_push().unwrap();
            assert_eq!(work.stats, expected_stats);
            let added = ((version + 1) * plane.layout().slot_bits()).div_ceil(64).saturating_sub(initialized);
            assert_eq!(work.zeroed_words, added);
            let alphabet = 1usize << bits;
            if bits == 0 {
                assert_eq!(work.steps, len);
                assert_eq!(work.initialized_counters, 0);
                assert_eq!(work.frequencies_checked, 0);
            } else {
                let rows = expected_stats.histogram_cells_written / alphabet;
                assert_eq!(work.histogram_boundaries, rows);
                assert_eq!(work.steps, 2 * alphabet + 2 * len + added.max(1) + rows * (alphabet + 1));
                assert_eq!(work.frequencies_checked, alphabet);
                let local = matches!(plane.layout().kind(), RankKind::LocalRanks | RankKind::TwoLevel);
                assert_eq!(work.initialized_counters, alphabet * (1 + usize::from(local)));
            }
            assert_eq!(plane.pending_stage(), None);
            assert_eq!(plane.pending_workspace_bytes(), 0);
            history.push(symbols);
            for (interval, symbols) in history.iter().enumerate() { check_sequence(&plane, interval, symbols); }
        }
    }
    assert!(stages[..RankAppendStage::Failed as usize].iter().all(|&visited| visited));
}

#[test]
fn aborted_rank_work_never_publishes_and_replacements_overwrite_all_fields() {
    let layout = RankLayout::with_kind(128, 2, RankKind::TwoLevel, Some(3)).unwrap();
    let old = shuffled_symbols(128, 2, 3133);
    let pending = shuffled_symbols(128, 2, 8913);
    let replacement = shuffled_symbols(128, 2, 9011);
    let mut base = RankPlane::new(layout.clone());
    base.push_reference(&old).unwrap();
    let mut reference = base.clone();
    let expected = reference.push_reference(&replacement).unwrap();
    for stage in [RankAppendStage::Initialize, RankAppendStage::Validate, RankAppendStage::Frequencies,
        RankAppendStage::ZeroOutput, RankAppendStage::Symbols, RankAppendStage::GlobalRow,
        RankAppendStage::MinorRow, RankAppendStage::Complete] {
        let mut plane = base.clone();
        plane.begin_push(pending.clone()).unwrap();
        while plane.pending_stage() != Some(stage) {
            assert!(!plane.pending_is_complete(), "missing stage {stage:?}");
            plane.advance_push(1).unwrap();
        }
        if stage != RankAppendStage::Complete { plane.advance_push(1).unwrap(); }
        assert_eq!(plane.begin_push(replacement.clone()), Err(BuildError::BuildPending));
        assert_eq!(plane.push(&replacement), Err(BuildError::BuildPending));
        assert_eq!(plane.push_owned(replacement.clone()), Err(BuildError::BuildPending));
        if !plane.pending_is_complete() { assert_eq!(plane.finish_push(), Err(BuildError::IncompleteBuild)); }
        assert_eq!(plane.query(1, 0), None);
        assert_eq!(plane.intervals(), 1);
        assert_eq!(plane.payload_bits(), base.payload_bits());
        assert!(plane.abort_push().is_some());
        assert_eq!(plane.abort_push(), None);
        assert_eq!(plane.pending_stage(), None);
        assert_eq!(plane.payload_bits(), base.payload_bits());
        check_sequence(&plane, 0, &old);
        let words = plane.initialized_words();
        let actual = plane.push_owned(replacement.clone()).unwrap();
        assert_eq!(actual.stats, expected);
        assert_eq!(actual.zeroed_words, (2 * layout.slot_bits()).div_ceil(64).saturating_sub(words));
        check_sequence(&plane, 0, &old);
        check_sequence(&plane, 1, &replacement);
        for interval in 0..2 {
            for position in 0..128 { assert_eq!(plane.query(interval, position), reference.query(interval, position)); }
        }
    }
}

#[test]
fn invalid_rank_slots_fail_before_touching_published_plane_storage() {
    for bits in [0, 2] {
        let symbols = shuffled_symbols(16, bits, 19873);
        let mut plane = RankPlane::new(RankLayout::new(16, bits).unwrap());
        plane.push(&symbols).unwrap();
        assert_eq!(plane.finish_push(), Err(BuildError::NoPendingBuild));
        assert_eq!(plane.advance_push(1), Err(BuildError::NoPendingBuild));
        assert_eq!(plane.begin_push(vec![0; 15]), Err(BuildError::InvalidLength));
        let before = (plane.payload_bits(), plane.initialized_words(), plane.arena_work(), plane.allocated_heap_bytes());
        for out_of_range in [true, false] {
            if bits == 0 && !out_of_range { continue; }
            let bad = if out_of_range {
                let mut bad = symbols.clone();
                bad[7] = 1 << bits;
                bad
            } else { vec![0; 16] };
            plane.begin_push(bad).unwrap();
            let error = if out_of_range { BuildError::SymbolOutOfRange } else { BuildError::UnbalancedFrequency };
            assert_eq!(plane.advance_push(usize::MAX), Err(error));
            assert_eq!(plane.pending_stage(), Some(RankAppendStage::Failed));
            assert_eq!(plane.advance_push(0), Err(error));
            assert_eq!(plane.finish_push(), Err(error));
            assert_eq!((plane.payload_bits(), plane.initialized_words(), plane.arena_work()), (before.0, before.1, before.2));
            assert_eq!(plane.pending_work().unwrap().stats.packed_fields_written, 0);
            check_sequence(&plane, 0, &symbols);
            plane.abort_push().unwrap();
            assert_eq!(plane.allocated_heap_bytes(), before.3);
        }
        plane.push(&symbols).unwrap();
        check_sequence(&plane, 0, &symbols);
        check_sequence(&plane, 1, &symbols);
    }
}

#[test]
fn cloning_partly_initialized_rank_jobs_preserves_their_reserved_workspace() {
    let symbols = shuffled_symbols(256, 4, 19011);
    for stage in [RankAppendStage::Initialize, RankAppendStage::Frequencies, RankAppendStage::Symbols] {
        let mut original = RankPlane::new(RankLayout::new(256, 4).unwrap());
        original.begin_push(symbols.clone()).unwrap();
        while original.pending_stage() != Some(stage) { original.advance_push(1).unwrap(); }
        original.advance_push(1).unwrap();
        let mut copied = original.clone();
        let reserved = copied.pending_workspace_bytes();
        while !original.pending_is_complete() { original.advance_push(17).unwrap(); }
        while !copied.pending_is_complete() {
            copied.advance_push(1).unwrap();
            assert_eq!(copied.pending_workspace_bytes(), reserved);
        }
        assert_eq!(original.finish_push().unwrap(), copied.finish_push().unwrap());
        check_sequence(&original, 0, &symbols);
        check_sequence(&copied, 0, &symbols);
    }
}
