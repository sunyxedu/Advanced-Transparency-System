use super::*;
use super::super::tests::{cases, explicit_bits, oracle};
use crate::WideCounterTree;

#[test]
fn root_only_counter_matches_independent_bits_complete_trees_and_exact_paused_work() {
    let mut checked = 0;
    for counters in cases() {
        let bits = explicit_bits(&counters);
        for width in [1, 2, 7, 8, 31, 32, 63, 64, 65, 127, 128, 129, 255, 256] {
            let expected = oracle(&bits, width as usize);
            let (full, mut full_work) = WideCounterTree::build(&counters, width).unwrap();
            full_work.packed_words = 0;
            let blocks = bits.len().div_ceil(width as usize);
            let frames = (usize::BITS - (blocks - 1).leading_zeros()) as usize + 1;
            for budget in [1, 7, usize::MAX] {
                let input = counters.clone(); let input_bytes = input.capacity() * std::mem::size_of::<usize>();
                let mut job = WideCounterRootBuilder::new(input, counters.iter().sum(), width).unwrap();
                assert_eq!(job.heap_bytes(), input_bytes); assert_eq!(job.work(), WideCounterRootWork::default());
                assert_eq!(job.successful_steps(), counters.len() + 4 * blocks);
                while !job.complete() {
                    assert_eq!(job.root(), None); let before = job.work(); let before_stage = job.stage();
                    assert_eq!(job.advance(0), Ok(0)); assert_eq!(job.work(), before); assert_eq!(job.stage(), before_stage);
                    let used = job.advance(budget).unwrap(); let work = job.work();
                    assert!(used > 0 && used <= budget); assert_eq!(work.steps - before.steps, used);
                    assert!(work.encoding.hashes() - before.encoding.hashes() <= used);
                    assert!(work.encoding.counters - before.encoding.counters <= used);
                    assert!(work.encoding.marker_writes - before.encoding.marker_writes <= used);
                    assert!(job.heap_bytes() <= input_bytes + frames * std::mem::size_of::<Frame>());
                    assert_eq!(work.encoding.packed_words, 0);
                }
                let work = job.work();
                assert_eq!(job.root(), Some(full.root())); assert_eq!(full.root().node, expected.0);
                assert_eq!(work.encoding, full_work);
                assert_eq!((work.encoding.leaf_hashes, work.encoding.branch_hashes, work.encoding.hashed_bytes, work.encoding.sha256_compressions),
                    (expected.1, expected.2, expected.3, expected.4));
                assert_eq!(work.steps, job.successful_steps()); assert_eq!(work.tree_visits, counters.len() + 4 * blocks - 2);
                assert_eq!(work.allocations, 1); assert_eq!(work.stack_pushes, 2 * blocks - 1); assert_eq!(work.peak_stack, frames);
                assert_eq!(job.heap_bytes(), frames * std::mem::size_of::<Frame>());
                assert_eq!(job.advance(1), Ok(0)); assert_eq!(job.work(), work); assert_eq!(job.finish(), Ok(full.root())); checked += 1;
            }
        }
    }
    assert_eq!(checked, 5964);
}

#[test]
fn root_only_counter_rejects_unfinished_mismatched_and_overflowed_inputs() {
    assert_eq!(WideCounterRootBuilder::new(vec![1], 1, 256).unwrap().finish(), Err(CounterBuildError::Incomplete));
    for width in [0, 257, u32::MAX] {
        assert_eq!(WideCounterRootBuilder::new(vec![], 0, width).err(), Some(Error::InvalidBlockWidth.into()));
    }
    for (counts, total, width) in [(vec![], usize::MAX, 256), (vec![0], usize::MAX - 1, 256), (vec![], usize::MAX / 2, 1)] {
        assert_eq!(WideCounterRootBuilder::new(counts, total, width).err(), Some(Error::SizeOverflow.into()));
    }
    let mut cases = 0;
    for counts in [vec![], vec![0], vec![0, 0, 0], vec![1, 63, 256], vec![0, 0, 513, 0]] {
        let actual = counts.iter().sum::<usize>();
        let mut totals = vec![actual + 1, actual + 17]; if actual > 0 { totals.push(actual - 1); }
        for total in totals { for width in [1, 7, 256] { for budget in [1, 7, usize::MAX] {
            let mut job = WideCounterRootBuilder::new(counts.clone(), total, width).unwrap();
            let result = loop {
                assert_eq!(job.root(), None);
                if let Err(error) = job.advance(budget) { break error; }
                assert!(!job.complete());
            };
            assert_eq!(result, CounterBuildError::TotalMismatch);
            assert_eq!(job.stage(), WideCounterRootStage::Failed); assert_eq!(job.root(), None);
            assert_eq!(job.advance(0), Err(CounterBuildError::Failed)); assert_eq!(job.advance(1), Err(CounterBuildError::Failed));
            assert_eq!(job.finish(), Err(CounterBuildError::Failed)); cases += 1;
        } } }
    }
    assert_eq!(cases, 108);
    let mut overflow = WideCounterRootBuilder::new(vec![usize::MAX], 0, 256).unwrap();
    assert_eq!(overflow.advance(usize::MAX), Err(Error::SizeOverflow.into()));
    assert_eq!(overflow.root(), None); assert_eq!(overflow.advance(1), Err(CounterBuildError::Failed));
}

#[test]
fn root_only_counter_long_zero_runs_keep_only_owned_counts_and_logarithmic_stack() {
    let counts = vec![0, 1 << 18, 1, 0]; let total = counts.iter().sum();
    let (full, expected_work) = WideCounterTree::build(&counts, 256).unwrap();
    let expected = oracle(&explicit_bits(&counts), 256);
    let mut input = Vec::with_capacity(1024); input.extend(counts);
    let input_bytes = input.capacity() * std::mem::size_of::<usize>();
    let mut job = WideCounterRootBuilder::new(input, total, 256).unwrap();
    assert_eq!(job.heap_bytes(), input_bytes);
    let mut maximum = input_bytes;
    while !job.complete() { job.advance(1).unwrap(); maximum = maximum.max(job.heap_bytes()); }
    assert_eq!(job.root(), Some(full.root())); assert_eq!(full.root().node, expected.0);
    assert_eq!(job.work().encoding.hashes(), expected_work.hashes()); assert_eq!(job.work().encoding.marker_writes, 5);
    assert_eq!(job.work().encoding.packed_words, 0); assert_eq!(job.work().peak_stack, 12);
    assert_eq!(maximum, input_bytes + 12 * std::mem::size_of::<Frame>());
    assert!(maximum < full.heap_bytes());
    assert_eq!(job.heap_bytes(), 12 * std::mem::size_of::<Frame>());
    assert_eq!(job.finish(), Ok(full.root()));
}
