use std::collections::BTreeMap;
use sha2::{Digest, Sha256};
use super::*;
use crate::{INTERVAL_STEP_FACTOR, IntervalBuildStage, summarize_group, verify_history};

fn parameters(interval: Interval) -> BucketSeed {
    BucketSeed { coefficients: [17, 31, 47, 1u128 << 126], offset: interval.start as u128 }
}

fn entries(context: &Hash, events: &[Event], interval: Interval) -> Vec<BatchEntry> {
    let mut grouped = BTreeMap::<Hash, Vec<Occurrence>>::new();
    for position in interval.start..interval.end().unwrap() {
        let event = events[position];
        grouped.entry(event.key).or_default().push(Occurrence { position, record: event.record });
    }
    grouped.into_iter().map(|(key, occurrences)| BatchEntry { key,
        group: summarize_group(context, &key, &occurrences).unwrap().0.unwrap() }).collect()
}

fn fixture(height: u32, offset: usize, pattern: usize) -> (EagerArchive, Vec<Event>, Interval, Vec<BatchEntry>, Vec<BatchEntry>) {
    let context = [157; 32];
    let interval = Interval { start: offset << height, height };
    let events: Vec<_> = (0..interval.end().unwrap()).map(|i| {
        let label = match pattern { 0 => i, 1 => 0, 2 => i % 7, _ => i / 5 ^ i % 3 };
        Event { key: Sha256::digest(label.to_be_bytes()).into(), record: Sha256::digest(i.to_be_bytes()).into() }
    }).collect();
    let mut archive = EagerArchive::new(context);
    for &event in &events { archive.append(event, parameters).unwrap(); }
    let (a, b) = interval.children().unwrap();
    let left = entries(&context, &events, a);
    let right = entries(&context, &events, b);
    // Keep the original immutable nodes/checkpoints as an oracle, but remove
    // this interval's not-yet-published birth refs. Exact prior capacity forces
    // all growth copies to be exercised, including initially empty lists.
    for position in interval.start..interval.end().unwrap() {
        let old: Vec<_> = archive.records[position].born.iter().copied().filter(|item| item.height < height).collect();
        let mut exact = Vec::with_capacity(old.len());
        exact.extend_from_slice(&old);
        archive.records[position].born = exact;
    }
    (archive, events, interval, left, right)
}

fn check(height: u32, offset: usize, pattern: usize, budget: usize) -> usize {
    let (mut archive, events, interval, left, right) = fixture(height, offset, pattern);
    let size = 1usize << height;
    let expected_root = archive.root(interval).unwrap();
    let expected_header = archive.node(interval).unwrap().header;
    let expected_batch = archive.node(interval).unwrap().batch.clone();
    let expected_entries = entries(&archive.context, &events, interval);
    let buckets = crate::bucket_count(expected_entries.len()).unwrap();
    let mut counts = vec![0usize; buckets];
    for entry in &expected_entries {
        counts[parameters(interval).bucket(&entry.key, buckets).unwrap()] += entry.group.count;
    }
    let independent_counters = CounterTree::build(&counts, usize::BITS - interval.end().unwrap().leading_zeros()).unwrap();
    let independent_batch = Batch::build(&archive.context, interval,
        expected_entries.iter().copied().filter(|entry| entry.group.birth() == Some(interval)).collect()).unwrap();
    assert_eq!(independent_batch.hashes, expected_batch.hashes);
    assert_eq!(independent_counters.root(), expected_header.counters);
    let before_refs: Vec<_> = expected_batch.entries.iter().map(|entry| (entry.group.first, archive.records[entry.group.first].born.clone())).collect();
    let old_count = interval.end().unwrap() - 1;
    let old_cp = archive.checkpoint(old_count).unwrap();
    let key = events[interval.start].key;
    let expected: Vec<_> = events[..old_count].iter().enumerate().filter_map(|(position, event)|
        (event.key == key).then_some(Occurrence { position, record: event.record })).collect();
    let saved = archive.prove_history(old_count, &key).unwrap().0;
    let mut job = IntervalJob::new(archive.context, interval, left, right, archive.children(interval).unwrap(), parameters(interval)).unwrap();
    assert_eq!(job.work(), IntervalBuildWork::default());
    let mut stages = 0usize;
    let mut previous_stage = None;
    while !job.complete() {
        let stage = job.stage();
        stages |= 1 << stage as usize;
        assert_eq!(job.root(), None);
        assert_eq!(job.advance(&mut archive.records, 0), Ok(0));
        let before = job.work();
        let used = job.advance(&mut archive.records, budget).unwrap();
        let after = job.work();
        assert!(used <= budget);
        assert_eq!(after.steps - before.steps, used);
        assert!(after.index_hashes() - before.index_hashes() <= used);
        assert!(after.birth_reference_copies - before.birth_reference_copies <= used);
        assert!(after.initialized_counters - before.initialized_counters <= used);
        assert!(job.heap_bytes() <= 4096 * size);
        for (index, (first, old)) in before_refs.iter().enumerate() {
            let actual = &archive.records[*first].born;
            assert!(actual.len() == old.len() || actual.len() == old.len() + 1);
            assert!(actual.iter().zip(old).all(|(a, b)| a.height == b.height && a.index == b.index));
            if actual.len() != old.len() {
                assert_eq!((actual.last().unwrap().height, actual.last().unwrap().index), (height, index));
            }
        }
        // Queries only at older prefixes cannot use this unfinished interval.
        // Their complete proofs stay byte-for-byte identical during copies.
        if height <= 2 || previous_stage != Some(stage) {
            let proof = archive.prove_history(old_count, &key).unwrap().0;
            assert_eq!(proof, saved);
            assert_eq!(verify_history(&archive.context, old_cp, &key, &proof), Some(expected.clone()));
        }
        previous_stage = Some(stage);
    }
    assert_eq!(job.root(), Some(expected_root));
    assert_eq!(job.advance(&mut archive.records, 1), Ok(0));
    let built = job.finish().unwrap();
    let work = built.work;
    let births = built.node.batch.entries.len();
    let buckets = built.node.header.counters.counters().unwrap();
    let words = built.node.counters.packed_words();
    let exact = 14 + 2 * built.entries.len() + 2 * buckets + 5 * words
        + (4 * births).saturating_sub(3) + births + work.birth_reference_copies + work.birth_buffer_growths;
    assert_eq!(work.steps, exact);
    assert!(work.steps < INTERVAL_STEP_FACTOR * size);
    assert_eq!(work.group_joins, births);
    assert_eq!(work.birth_visits, births);
    assert!(work.birth_reference_copies + 2 * work.birth_buffer_growths <= size);
    assert_eq!(work.counter_steps, buckets + 5 * words + 2);
    assert_eq!(work.counter_hashes, 2 * words - 1);
    assert_eq!(work.batch_leaf_hashes, births);
    assert_eq!(work.batch_branch_hashes, births.saturating_sub(1));
    assert_eq!(work.batch_empty_hashes, 1);
    assert_eq!(work.header_hashes, 1);
    assert_eq!(work.chronicle_hashes, 1);
    assert_eq!(built.entries, expected_entries);
    assert_eq!(built.node.root, expected_root);
    assert_eq!(built.node.header, expected_header);
    assert_eq!(built.node.batch.entries, expected_batch.entries);
    assert_eq!(built.node.batch.hashes, expected_batch.hashes);
    for bucket in 0..buckets {
        assert_eq!(built.node.counters.open_counter(bucket).unwrap(), independent_counters.open_counter(bucket).unwrap());
    }
    for (index, (first, old)) in before_refs.iter().enumerate() {
        assert_eq!(archive.records[*first].born.len(), old.len() + 1);
        assert_eq!(archive.records[*first].born.last().unwrap().index, index);
    }
    stages
}

#[test]
fn complete_interval_jobs_match_replay_roots_and_exact_costs_at_every_pause() {
    let mut stages = 0usize;
    for height in 1..=6 {
        for pattern in 0..4 {
            for offset in [0, 2] { stages |= check(height, offset, pattern, 1); }
        }
    }
    for budget in [2, 7, 1024] {
        for pattern in 0..4 { check(7, 2, pattern, budget); }
    }
    check(10, 0, 1, 1);
    assert_eq!(stages, (1 << IntervalBuildStage::Complete as usize) - 1);
}

#[test]
fn interval_jobs_reject_unordered_incomplete_and_invalid_child_or_reference_state() {
    for case in 0..6 {
        let (mut archive, _, interval, mut left, right) = fixture(3, 0, if case >= 2 { 1 } else { 0 });
        match case {
            0 => left.swap(0, 1),
            1 => { left[1].key = left[0].key; }
            2 => { left[0].group.count -= 1; }
            3 => { left[0].group.first = 4; left[0].group.last = 7; }
            4 => { archive.records[0].born.push(BornAt { height: interval.height, index: 0 }); }
            5 => { archive.records[0].born = vec![BornAt { height: 1, index: 0 }; 7]; }
            _ => unreachable!(),
        }
        let mut job = IntervalJob::new(archive.context, interval, left, right, archive.children(interval).unwrap(), parameters(interval)).unwrap();
        let mut failed = false;
        while !failed {
            assert!(!job.complete());
            assert_eq!(job.root(), None);
            failed = job.advance(&mut archive.records, 1).is_err();
        }
        assert_eq!(job.stage(), IntervalBuildStage::Failed);
        assert_eq!(job.root(), None);
        assert_eq!(job.advance(&mut archive.records, 0), Err(ArchiveError::Failed));
        assert_eq!(job.finish().unwrap_err(), ArchiveError::Failed);
    }
    let (archive, _, interval, left, right) = fixture(2, 0, 1);
    let roots = archive.children(interval).unwrap();
    assert_eq!(IntervalJob::new(archive.context, interval, vec![], right.clone(), roots, parameters(interval)).unwrap_err(), ArchiveError::Invariant);
    assert_eq!(IntervalJob::new(archive.context, Interval { height: 0, ..interval }, left.clone(), right.clone(), roots, parameters(interval)).unwrap_err(), ArchiveError::InvalidInterval);
    assert_eq!(IntervalJob::new(archive.context, interval, left, right, roots, parameters(interval)).unwrap().finish().unwrap_err(), ArchiveError::Invariant);
}
