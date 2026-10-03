use super::*;
use crate::{ImplicitInverseIndex, PackedSetJob, PackedSetMode, PackedSetProduct,
    RepresentativeIndex, verify_packed_set_collision, verify_packed_set_slot};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

fn label(value: usize) -> Hash { Sha256::digest((value as u64).to_be_bytes()).into() }
fn literal(run: &SetRun, source: &[Hash], start: usize) {
    let mut expected = BTreeMap::new();
    for (offset, &key) in source.iter().enumerate() { expected.entry(key).or_insert(start + offset); }
    let actual: BTreeMap<_, _> = run.entries().iter().map(|entry| (entry.key, entry.first)).collect();
    assert_eq!(actual, expected);
    assert_eq!(run.entries.len(), expected.len());
    assert!(run.entries.windows(2).all(|pair| pair[0].key < pair[1].key));
    let mut positions: Vec<_> = expected.values().copied().collect(); positions.sort_unstable();
    assert_eq!(run.chronological_positions().collect::<Vec<_>>(), positions);
    let mut iterator = run.chronological_positions();
    for remaining in (1..=positions.len()).rev() { assert_eq!(iterator.len(), remaining); assert!(iterator.next().is_some()); }
    assert_eq!(iterator.len(), 0); assert_eq!(iterator.next(), None);
    assert_eq!(run.interval(), Interval { start, height: source.len().trailing_zeros() });
    let memory = run.memory();
    assert!(memory.entry_capacity <= 2 * memory.entries);
    assert_eq!(memory.heap_bytes, run.entries.capacity() * size_of::<SetRunEntry>());
    assert_eq!(memory.header_bytes, size_of::<SetRun>());
}

fn drive(left: SetRun, right: SetRun, budget: usize, stages: &mut BTreeSet<String>) -> (SetRun, SetRunWork) {
    let total = left.entries.len() + right.entries.len();
    let input_bytes = left.memory().heap_bytes + right.memory().heap_bytes;
    let mut job = SetRunBuilder::new(left, right).unwrap();
    assert_eq!(job.heap_bytes(), input_bytes); assert_eq!(job.work().steps, 0);
    let mut peak = input_bytes;
    while !job.complete() {
        stages.insert(format!("{:?}", job.stage()));
        let before = (job.stage(), job.work(), job.heap_bytes());
        assert!(job.run().is_none()); assert_eq!(job.advance(0), Ok(0));
        assert_eq!((job.stage(), job.work(), job.heap_bytes()), before);
        let used = job.advance(budget).unwrap();
        assert!(used > 0 && used <= budget);
        assert_eq!(job.work().steps - before.1.steps, used);
        assert!(job.work().output_rows - before.1.output_rows <= used);
        assert!(job.work().chronology_rows - before.1.chronology_rows <= used);
        assert!(job.work().child_key_reads - before.1.child_key_reads <= 2 * used);
        peak = peak.max(job.heap_bytes());
    }
    stages.insert("Complete".into());
    let work = job.work(); let memory = job.run().unwrap().memory();
    assert_eq!(work.steps, memory.entries + total + 2); assert!(work.steps <= 5 * memory.entries);
    assert_eq!(work.output_rows, memory.entries); assert_eq!(work.linked_rows, memory.entries);
    assert_eq!(work.consumed_rows, total); assert_eq!(work.chronology_rows, total);
    assert!(work.child_key_reads <= 2 * memory.entries);
    assert_eq!(work.allocations, 3); assert_eq!(memory.entry_capacity, total);
    assert_eq!(work.input_capacity_bytes, input_bytes);
    assert_eq!(work.peak_heap_bytes, input_bytes + total * (size_of::<SetRunEntry>() + size_of::<usize>()));
    if budget == 1 { assert_eq!(peak, work.peak_heap_bytes); }
    assert_eq!(job.heap_bytes(), memory.heap_bytes);
    assert_eq!(job.advance(usize::MAX), Ok(0)); assert_eq!(job.work(), work);
    let run = job.finish().unwrap(); assert_eq!(run.memory(), memory);
    (run, work)
}

fn build(source: &[Hash], start: usize, budget: usize, stages: &mut BTreeSet<String>, jobs: &mut usize) -> SetRun {
    let run = if source.len() == 1 { SetRun::leaf(start, source[0]).unwrap() }
    else {
        let middle = source.len() / 2;
        let left = build(&source[..middle], start, budget, stages, jobs);
        let right = build(&source[middle..], start + middle, budget, stages, jobs);
        *jobs += 1;
        drive(left, right, budget, stages).0
    };
    literal(&run, source, start); run
}

#[test]
fn live_set_runs_exhaust_small_equality_patterns_and_exact_paused_work() {
    fn visit(length: usize, values: &mut Vec<usize>, maximum: usize, f: &mut impl FnMut(&[usize])) {
        if values.len() == length { f(values); return; }
        for next in 0..=maximum + 1 {
            values.push(next); visit(length, values, maximum.max(next), f); values.pop();
        }
    }
    let labels: Vec<_> = (0..8).map(label).collect();
    let (mut cases, mut jobs) = (0, 0); let mut stages = BTreeSet::new();
    for length in [1, 2, 4, 8] {
        visit(length, &mut vec![0], 0, &mut |values| {
            cases += 1;
            let source: Vec<_> = values.iter().map(|&i| labels[i]).collect();
            let mut reference = None;
            for budget in [1, 7, usize::MAX] {
                let run = build(&source, 32, budget, &mut stages, &mut jobs);
                if let Some((ref rows, head, memory)) = reference {
                    assert_eq!(&run.entries, rows); assert_eq!(run.head, head); assert_eq!(run.memory(), memory);
                } else { reference = Some((run.entries.clone(), run.head, run.memory())); }
            }
        });
    }
    assert_eq!((cases, jobs), (4158, 87081));
    let expected: BTreeSet<_> = ["Reserve", "Merge", "LeftOrder", "RightOrder", "Finish", "Complete"]
        .into_iter().map(String::from).collect();
    assert_eq!(stages, expected);
}

#[test]
fn live_set_run_chronology_feeds_packed_set_ef_and_inverse_without_sorting_positions() {
    let mut stages = BTreeSet::new(); let mut jobs = 0;
    let (mut roots, mut queries, mut absent_occupied, mut absent_empty) = (0, 0, 0, 0);
    for size in [2usize, 16, 128, 1024] {
        for pattern in 0..6 {
            let mut source: Vec<_> = (0..size).map(|i| label(match pattern {
                0 => i, 1 => 0, 2 => i % 17, 3 => i / 23,
                4 if i % 16 == 0 => i + 1, 4 => 0, _ => (i * 37) % 31,
            })).collect();
            for budget in [1, 11, usize::MAX] {
                let start = 4096;
                let run = build(&source, start, budget, &mut stages, &mut jobs);
                let positions: Vec<_> = run.chronological_positions().map(|p| p - start).collect();
                let (representatives, _) = RepresentativeIndex::new(size, positions).unwrap();
                let keys: Vec<_> = run.entries().iter().map(|entry| entry.key).collect();
                let table = (0..4096).find_map(|trial| {
                    let mut job = PackedSetJob::new(keys.clone(), label(100000 + trial), PackedSetMode::Table).unwrap();
                    job.advance_graph(usize::MAX).unwrap(); if job.is_cyclic() { return None; }
                    job.advance_encoding(usize::MAX).unwrap();
                    match job.finish().unwrap() { PackedSetProduct::Table(table) => Some(table), _ => None }
                }).unwrap();
                let (inverse, _) = ImplicitInverseIndex::new(keys.len(), size.trailing_zeros() as usize,
                    |i| table.ordinal(&source[representatives.select(i)?])).unwrap();
                let saved: Vec<_> = keys.iter().copied().chain((20000..20033).map(label))
                    .map(|key| (key, table.open(&key))).collect();
                for round in 0..2 {
                    for (query, proof) in &saved {
                        assert_eq!(table.open(query), *proof);
                        let slot = verify_packed_set_slot(table.root(), query, proof).unwrap();
                        if let Some(ordinal) = table.ordinal(query) {
                            let (rank, work) = inverse.invert(ordinal, |i| table.ordinal(&source[representatives.select(i)?])).unwrap();
                            let position = representatives.select(rank).unwrap();
                            let owner = source[position];
                            assert_eq!(source[..size].iter().position(|key| key == &owner), Some(position));
                            assert!(work.forward_evaluations <= size.trailing_zeros() as usize);
                            if source[..size].contains(query) { assert_eq!(owner, *query); }
                            else { assert!(verify_packed_set_collision(table.root(), query, proof, &owner, &table.open(&owner))); absent_occupied += 1; }
                        } else { assert!(!slot.occupied && !source[..size].contains(query)); absent_empty += 1; }
                        queries += 1;
                    }
                    if round == 0 { source.extend((0..17).map(|i| label(30000 + i))); }
                }
                source.truncate(size); roots += 1;
            }
        }
    }
    assert_eq!(roots, 72); assert_eq!(queries, 13374);
    assert!(absent_occupied > 0 && absent_empty > 0);
    assert_eq!(jobs, 20988);
}

fn four(start: usize) -> SetRun {
    build(&(0..4).map(label).collect::<Vec<_>>(), start, usize::MAX, &mut BTreeSet::new(), &mut 0)
}

#[test]
fn live_set_runs_reject_bad_geometry_order_positions_and_threads() {
    assert!(matches!(SetRun::leaf(usize::MAX, label(0)), Err(SetRunError::SizeOverflow)));
    for (left, right) in [(0, 2), (1, 2), (1, 0)] {
        assert!(matches!(SetRunBuilder::new(SetRun::leaf(left, label(0)).unwrap(), SetRun::leaf(right, label(1)).unwrap()), Err(SetRunError::InvalidChildren)));
    }
    assert!(matches!(SetRunBuilder::new(four(0), SetRun::leaf(4, label(4)).unwrap()), Err(SetRunError::InvalidChildren)));
    let mut empty = four(0); empty.entries.clear();
    assert!(matches!(SetRunBuilder::new(empty, four(4)), Err(SetRunError::InvalidRun)));
    let mut head = four(0); head.head = END;
    assert!(matches!(SetRunBuilder::new(head, four(4)), Err(SetRunError::InvalidRun)));
    let mut cases = 0;
    for side in 0..2 {
        for change in 0..7 {
            for budget in [1, 7, usize::MAX] {
                let (mut left, mut right) = (four(0), four(4));
                let bad = if side == 0 { &mut left } else { &mut right };
                let other = (bad.head + 1) % bad.entries.len();
                match change {
                    0 => bad.entries[1].key = bad.entries[0].key,
                    1 => bad.entries[other].first = bad.interval.end().unwrap(),
                    2 => bad.entries[other].first = bad.interval.start,
                    3 => bad.entries[other].next = bad.entries.len(),
                    4 => bad.entries[bad.head].next = END,
                    5 => { let last = bad.entries.iter().position(|entry| entry.next == END).unwrap(); bad.entries[last].next = bad.head; }
                    _ => bad.entries[bad.head].next = bad.head,
                }
                let mut job = SetRunBuilder::new(left, right).unwrap();
                loop { match job.advance(budget) {
                    Err(SetRunError::InvalidRun) => break,
                    Ok(used) => { assert!(used > 0 && !job.complete()); assert!(job.work().steps < 32); }
                    other => panic!("unexpected result {other:?}"),
                } }
                assert_eq!(job.stage(), SetRunStage::Failed); assert!(job.run().is_none());
                assert_eq!(job.advance(0), Err(SetRunError::Failed));
                assert!(matches!(job.finish(), Err(SetRunError::Failed)));
                cases += 1;
            }
        }
    }
    assert_eq!(cases, 42);
    let mut complete = SetRunBuilder::new(four(0), four(4)).unwrap(); complete.advance(usize::MAX).unwrap();
    for budget in 0..complete.work().steps {
        let mut job = SetRunBuilder::new(four(0), four(4)).unwrap(); job.advance(budget).unwrap();
        assert!(matches!(job.finish(), Err(SetRunError::Incomplete)));
    }
    let mut overflow = SetRunBuilder::new(four(0), four(4)).unwrap();
    overflow.work.steps = usize::MAX;
    assert_eq!(overflow.advance(1), Err(SetRunError::SizeOverflow));
    assert_eq!(overflow.advance(0), Err(SetRunError::Failed));
}

#[test]
fn live_set_runs_release_maps_children_and_excess_input_capacity() {
    let mut left = SetRun::leaf(0, label(0)).unwrap();
    let mut right = SetRun::leaf(1, label(1)).unwrap();
    left.entries.reserve_exact(4098); right.entries.reserve_exact(8194);
    let bytes = left.memory().heap_bytes + right.memory().heap_bytes;
    let (run, work) = drive(left, right, 1, &mut BTreeSet::new());
    assert_eq!(work.input_capacity_bytes, bytes);
    assert_eq!(run.memory().heap_bytes, 2 * size_of::<SetRunEntry>());
    assert!(run.memory().heap_bytes < bytes);
    literal(&run, &[label(0), label(1)], 0);
    let mut near_limit = SetRunBuilder::new(SetRun::leaf(usize::MAX - 3, label(0)).unwrap(),
        SetRun::leaf(usize::MAX - 2, label(0)).unwrap()).unwrap();
    near_limit.advance(usize::MAX).unwrap();
    assert_eq!(near_limit.run().unwrap().chronological_positions().collect::<Vec<_>>(), vec![usize::MAX - 3]);
}
