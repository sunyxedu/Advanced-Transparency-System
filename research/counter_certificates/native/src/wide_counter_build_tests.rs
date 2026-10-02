use super::*;
use crate::{verify_wide_counter, verify_wide_select};

#[test]
fn resumed_wide_counters_match_synchronous_roots_proofs_and_exact_stage_work() {
    let mut cases = 0; let mut pauses = [0; 9];
    for len in [0, 1, 2, 3, 7, 16, 33, 64] {
        for pattern in 0..3 {
            let counts: Vec<usize> = (0..len).map(|i| match pattern {
                0 => 0, 1 => (i * 7 + 3) % 13, _ => if i == len / 2 { 513 } else { 1 },
            }).collect();
            let total: usize = counts.iter().sum();
            for width in [1, 7, 64, 65, 127, 128, 255, 256] {
                let (reference, work) = WideCounterTree::build(&counts, width).unwrap();
                let bits = total + len + 1; let words = bits.div_ceil(64); let blocks = bits.div_ceil(width as usize);
                for budget in [1, 2, 7, usize::MAX] {
                    let mut job = WideCounterBuilder::new(counts.clone(), total, width).unwrap();
                    assert_eq!(job.work(), WideCounterJobWork::default()); assert!(job.root().is_none());
                    assert_eq!(job.advance(0), Ok(0));
                    assert_eq!(job.successful_steps(), Some(len + words + 4 * blocks + 2));
                    while !job.complete() {
                        if budget == 1 { pauses[job.stage() as usize] += 1; }
                        assert!(job.root().is_none()); let before = job.work();
                        let used = job.advance(budget).unwrap(); assert!(used > 0 && used <= budget);
                        assert_eq!(job.work().steps - before.steps, used);
                        assert!(job.work().encoding.hashes() - before.encoding.hashes() <= used);
                    }
                    let measured = job.work();
                    assert_eq!(measured.steps, len + words + 4 * blocks + 2);
                    assert_eq!(measured.encoding, work);
                    assert_eq!(measured.allocations, 2 + usize::from(blocks > 1));
                    assert_eq!(measured.tree_visits, 4 * blocks - 3);
                    assert_eq!(measured.stack_pushes, 2 * blocks - 1);
                    assert!(measured.peak_stack <= (usize::BITS - (blocks - 1).leading_zeros()) as usize + 1);
                    assert_eq!(job.root(), Some(reference.root()));
                    assert_eq!(job.advance(1), Ok(0)); assert_eq!(job.work(), measured);
                    let tree = job.finish().unwrap();
                    assert_eq!(tree.packed, reference.packed); assert_eq!(tree.nodes, reference.nodes);
                    assert_eq!(tree.heap_bytes(), reference.heap_bytes());
                    if budget == 1 {
                        for (index, &value) in counts.iter().enumerate() {
                            let actual = tree.open_counter(index).unwrap(); assert_eq!(actual, reference.open_counter(index).unwrap());
                            assert_eq!(actual.0, value); assert!(verify_wide_counter(tree.root(), index, value, &actual.1));
                        }
                        for ordinal in [0, len / 2, len] {
                            let actual = tree.open_select(ordinal).unwrap(); assert_eq!(actual, reference.open_select(ordinal).unwrap());
                            assert_eq!(verify_wide_select(tree.root(), ordinal, &actual.1), Some(actual.0));
                        }
                    }
                    cases += 1;
                }
            }
        }
    }
    assert_eq!(cases, 768); assert!(pauses[..7].iter().all(|&count| count != 0));
}

#[test]
fn resumed_wide_counter_errors_never_expose_unchecked_roots_and_remain_failed() {
    for (counts, total) in [(vec![], 1), (vec![1], 0), (vec![1], 2), (vec![0, 0], 1), (vec![usize::MAX], 0)] {
        let mut job = WideCounterBuilder::new(counts, total, 256).unwrap();
        while job.advance(1).is_ok() { assert!(!job.complete()); assert!(job.root().is_none()); }
        assert_eq!(job.stage(), WideCounterBuildStage::Failed); assert!(job.root().is_none());
        assert_eq!(job.advance(0), Err(CounterBuildError::Failed));
        assert!(matches!(job.finish(), Err(CounterBuildError::Failed)));
    }
    for width in [0, 257, u32::MAX] { assert!(matches!(WideCounterBuilder::new(Vec::new(), 0, width), Err(CounterBuildError::Counter(Error::InvalidBlockWidth)))); }
    assert!(matches!(WideCounterBuilder::new(vec![0], usize::MAX, 256), Err(CounterBuildError::Counter(Error::SizeOverflow))));
    assert!(matches!(WideCounterBuilder::new(Vec::new(), usize::MAX - 1, 1), Err(CounterBuildError::Counter(Error::SizeOverflow))));
    let job = WideCounterBuilder::new(vec![2, 3], 5, 256).unwrap();
    assert!(matches!(job.finish(), Err(CounterBuildError::Incomplete)));
}
