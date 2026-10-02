use super::*;
use std::collections::BTreeSet;

fn state(job: &ImplicitInverseBuilder) -> (InverseBuildStage, InverseJobWork, usize, bool) {
    (job.stage(), job.work(), job.heap_bytes(), job.index().is_some())
}
fn drive(values: &[usize], stride: usize, budget: usize, stages: &mut BTreeSet<String>) -> (ImplicitInverseIndex, InverseJobWork) {
    let n = values.len(); let mut job = ImplicitInverseBuilder::new(n, stride).unwrap();
    assert_eq!(job.heap_bytes(), 0); assert_eq!(job.work(), InverseJobWork::default());
    let mut visits = vec![0; n]; let mut observed_peak = 0;
    while !job.complete() {
        stages.insert(format!("{:?}", job.stage())); let before = state(&job);
        assert!(job.index().is_none());
        assert_eq!(job.advance(0, |_| panic!("zero budget must not invoke oracle")), Ok(0)); assert_eq!(state(&job), before);
        let mut calls = 0;
        let used = job.advance(budget, |i| { calls += 1; visits[i] += 1; Some(values[i]) }).unwrap();
        assert!(used > 0 && used <= budget); assert!(calls <= used); assert_eq!(job.work().steps - before.1.steps, used);
        assert_eq!(job.work().build.forward_evaluations - before.1.build.forward_evaluations, calls);
        observed_peak = observed_peak.max(job.heap_bytes());
    }
    stages.insert("Complete".into()); let completed = state(&job);
    assert_eq!(job.advance(usize::MAX, |_| panic!("completed job must not invoke oracle")), Ok(0)); assert_eq!(state(&job), completed);
    assert!(visits.iter().all(|&n| n == 1));
    let work = job.work(); let m = job.index().unwrap().memory(); let w = n.div_ceil(64); let p = m.pointer_bits.div_ceil(64);
    assert_eq!(work.steps, 4 * n + 2 * w + work.build.shortcuts + p + 4);
    assert!(n == 0 || work.steps <= 12 * n); assert_eq!(work.build.forward_evaluations, n);
    assert_eq!(work.bit_words, w); assert_eq!(work.pointer_words, p); assert_eq!(work.rank_entries, w + 1);
    assert_eq!((work.initialized_back, work.start_inspections, work.packed_inspections), (n, n, n));
    assert_eq!(work.allocations, 4 * usize::from(n > 0) + 1 + usize::from(p > 0));
    let scratch = 2 * w * size_of::<u64>() + 2 * n * size_of::<usize>();
    let encoding = (w + p) * size_of::<u64>() + (n + w + 1) * size_of::<usize>();
    assert_eq!(work.peak_heap_bytes, scratch.max(encoding));
    if budget == 1 { assert_eq!(work.peak_heap_bytes, observed_peak); }
    assert_eq!(job.heap_bytes(), m.heap_bytes);
    assert!(work.build.shortcuts <= n && work.build.sampled_cycles <= work.build.cycles);
    let index = job.finish().unwrap(); assert_eq!(index.memory(), m); (index, work)
}
fn same(actual: &ImplicitInverseIndex, reference: &ImplicitInverseIndex) {
    assert_eq!(actual.memory(), reference.memory()); assert_eq!(actual.marks, reference.marks);
    assert_eq!(actual.rank, reference.rank); assert_eq!(actual.pointers, reference.pointers);
    assert_eq!((actual.length, actual.stride, actual.width), (reference.length, reference.stride, reference.width));
}
fn next_permutation(values: &mut [usize]) -> bool {
    let Some(i) = (1..values.len()).rev().find(|&i| values[i - 1] < values[i]) else { return false; };
    let j = (i..values.len()).rev().find(|&j| values[j] > values[i - 1]).unwrap();
    values.swap(i - 1, j); values[i..].reverse(); true
}

#[test]
fn inverse_jobs_match_every_small_permutation_and_exact_paused_work() {
    let (mut permutations, mut jobs, mut queries) = (0, 0, 0); let mut stages = BTreeSet::new();
    for n in 0..=6 {
        let mut values: Vec<_> = (0..n).collect();
        loop {
            permutations += 1;
            for stride in 1..=n + 1 {
                let (reference, expected_work) = ImplicitInverseIndex::new(n, stride, |i| Some(values[i])).unwrap();
                for budget in [1, 7, usize::MAX] {
                    let (index, work) = drive(&values, stride, budget, &mut stages); jobs += 1;
                    same(&index, &reference); assert_eq!(work.build, expected_work);
                    for value in 0..n {
                        let expected = values.iter().position(|&v| v == value).unwrap(); let mut calls = 0;
                        let (actual, q) = index.invert(value, |i| { calls += 1; Some(values[i]) }).unwrap(); queries += 1;
                        assert_eq!(actual, expected); assert_eq!(q.forward_evaluations, calls); assert!(calls <= stride.min(n));
                    }
                }
            }
            if !next_permutation(&mut values) { break; }
        }
    }
    assert_eq!((permutations, jobs, queries), (874, 17739, 103218));
    let expected: BTreeSet<_> = ["ReserveScratch", "ZeroWords", "ZeroBack", "ScanStart", "Walk", "Sample", "ReserveEncoding",
        "ZeroPointers", "Rank", "Pack", "Finish", "Complete"].into_iter().map(String::from).collect();
    assert_eq!(stages, expected);
}

#[test]
fn inverse_jobs_preserve_long_cycle_shortcuts_and_cross_word_pointer_layouts() {
    let mut jobs = 0; let mut stages = BTreeSet::new();
    for n in [63usize, 64, 65, 129, 1025, 4099, 65539] {
        let height = (usize::BITS - n.leading_zeros()) as usize;
        for stride in [1, 3, height, n, usize::MAX] { for pattern in 0..2 {
            let mut values: Vec<_> = (0..n).collect();
            if pattern == 0 { for (i, v) in values.iter_mut().enumerate() { *v = (i + 1) % n; } }
            else {
                let (mut start, mut size) = (0, 1);
                while start < n {
                    let length = size.min(n - start);
                    for i in 0..length { values[start + i] = start + (i + 1) % length; }
                    start += length; size = 1 + size % (2 * height + 1);
                }
            }
            let (reference, expected_work) = ImplicitInverseIndex::new(n, stride, |i| Some(values[i])).unwrap();
            let mut inverse = vec![0; n]; for (i, &v) in values.iter().enumerate() { inverse[v] = i; }
            for budget in [1, 7, usize::MAX] {
                let (index, work) = drive(&values, stride, budget, &mut stages); jobs += 1;
                same(&index, &reference); assert_eq!(work.build, expected_work);
                if stride == height { assert!(index.memory().pointer_bits <= 2 * n); }
                for value in (0..=16).map(|i| i * (n - 1) / 16) {
                    let (actual, q) = index.invert(value, |i| Some(values[i])).unwrap();
                    assert_eq!(actual, inverse[value]); assert!(q.forward_evaluations <= stride.min(n));
                }
            }
        } }
    }
    assert_eq!(jobs, 210);
}

#[test]
fn inverse_jobs_reject_invalid_oracles_and_poison_interrupted_mutation() {
    assert!(matches!(ImplicitInverseBuilder::new(0, 0), Err(InverseIndexError::ZeroStride)));
    assert!(matches!(ImplicitInverseBuilder::new(usize::MAX, 1), Err(InverseIndexError::SizeOverflow)));
    assert!(matches!(ImplicitInverseBuilder::new(17, 3).unwrap().finish(), Err(InverseIndexError::Incomplete)));
    let (mut maps, mut rejected) = (0, 0);
    for n in 0usize..=4 {
        for code in 0..if n == 0 { 1 } else { n.pow(n as u32) } {
            let mut rest = code; let mut values = vec![0; n];
            for value in &mut values { *value = rest % n; rest /= n; }
            let valid = values.iter().copied().collect::<BTreeSet<_>>().len() == n;
            let mut job = ImplicitInverseBuilder::new(n, 2).unwrap(); let result = job.advance(usize::MAX, |i| Some(values[i])); maps += 1;
            assert_eq!(result.is_ok(), valid);
            if !valid {
                rejected += 1; assert_eq!(result, Err(InverseIndexError::NotPermutation)); assert_eq!(job.stage(), InverseBuildStage::Failed);
                assert!(job.index().is_none()); let failed = state(&job);
                assert_eq!(job.advance(0, |_| panic!()), Err(InverseIndexError::Failed)); assert_eq!(state(&job), failed);
                assert!(matches!(job.finish(), Err(InverseIndexError::Failed)));
            }
        }
    }
    assert_eq!((maps, rejected), (289, 255));
    for missing in 0..17 { for unavailable in [false, true] {
        let mut job = ImplicitInverseBuilder::new(17, 3).unwrap();
        let result = job.advance(usize::MAX, |i| if i == missing { if unavailable { None } else { Some(17) } } else { Some((i + 1) % 17) });
        assert_eq!(result, Err(if unavailable { InverseIndexError::Unavailable } else { InverseIndexError::NotPermutation }));
        assert!(job.index().is_none()); let failed = state(&job);
        assert_eq!(job.advance(1, |_| panic!()), Err(InverseIndexError::Failed)); assert_eq!(state(&job), failed);
    } }
    let mut job = ImplicitInverseBuilder::new(17, 3).unwrap();
    let interrupted = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| job.advance(usize::MAX, |i| {
        if i == 8 { panic!("fixture forward callback interruption"); } Some((i + 1) % 17)
    })));
    assert!(interrupted.is_err()); assert_eq!(job.stage(), InverseBuildStage::Failed); assert!(job.index().is_none());
    let failed = state(&job); assert_eq!(job.advance(1, |_| panic!()), Err(InverseIndexError::Failed)); assert_eq!(state(&job), failed);
    assert!(matches!(job.finish(), Err(InverseIndexError::Failed)));
    let mut job = ImplicitInverseBuilder::new(17, 3).unwrap();
    while job.stage() != InverseBuildStage::Pack { job.advance(1, |i| Some((i + 1) % 17)).unwrap(); }
    job.back[0] = 17; // Drop a shortcut in private scratch state after validation.
    assert_eq!(job.advance(usize::MAX, |_| panic!()), Err(InverseIndexError::Invariant)); assert!(job.index().is_none());
    assert_eq!(job.stage(), InverseBuildStage::Failed);
}
