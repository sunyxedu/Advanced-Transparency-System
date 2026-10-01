use super::*;
use crate::{ArchiveLayout, RootReplay, ScheduledArchive, verify_extension, verify_history, verify_interval};
use std::collections::BTreeSet;

fn key(number: usize) -> CatalogKey {
    let mut key = [0; 32];
    key[..8].copy_from_slice(&(number as u64).to_be_bytes());
    key
}

fn fixture(pattern: usize, position: usize) -> SourceRecord {
    let number = match pattern {
        0 => 7,
        1 => 2 * position + 2,
        2 => 2 * (257 - position),
        3 => ((position % 17) * 7 + position / 31) % 23,
        4 => ((position as u16).reverse_bits() >> 7) as usize,
        _ => unreachable!(),
    };
    SourceRecord { key: key(number), payload: vec![position as u8; position % 19] }
}

#[test]
fn materialized_old_proofs_match_both_layouts_and_independent_replay() {
    let mut compared = 0;
    let mut pending_seen = false;
    for base_height in [0, 2, 4] {
        for pattern in 0..5 {
            let context = LogContext { log_id: [11; 32], profile_id: [23; 32], base_height };
            let mut full = MaterializedArchive::new(context).unwrap();
            let mut fast = ScheduledArchive::new(context).unwrap();
            let mut linear = ScheduledArchive::with_layout(context, ArchiveLayout::linear(2).unwrap()).unwrap();
            let mut replay = RootReplay::new(context).unwrap();
            let mut checkpoints = vec![full.checkpoint(0).unwrap()];
            let mut stable_links: Vec<Option<NonZeroUsize>> = Vec::new();
            for position in 0..257 {
                let record = fixture(pattern, position);
                let before = full.work();
                let appended = full.append(record.clone()).unwrap();
                fast.append(record.clone()).unwrap();
                linear.append(record.clone()).unwrap();
                replay.append(&record).unwrap();
                let count = position + 1;
                let checkpoint = full.checkpoint(count).unwrap();
                assert_eq!(checkpoint, fast.checkpoint(count).unwrap());
                assert_eq!(checkpoint, linear.checkpoint(count).unwrap());
                assert_eq!(checkpoint, replay.checkpoint(count).unwrap());
                checkpoints.push(checkpoint);
                assert_eq!(full.work().steps - before.steps, appended.steps);
                assert_eq!(appended.steps_bound, (32u128 << base_height) * (count.ilog2() as u128 + 1));
                assert!(appended.steps as u128 <= appended.steps_bound);
                assert!(full.work().peak_queue_len <= 4);
                assert_eq!(full.len(), count);
                assert!(!full.is_empty());
                assert_eq!(full.context(), context);
                for (previous, record) in stable_links.iter().zip(full.records.iter()) {
                    if previous.is_some() { assert_eq!(*previous, record.next); }
                }
                stable_links = full.records.iter().map(|record| record.next).collect();
                // Stop with whatever jobs are still active. Queries must not advance them.
                pending_seen |= full.pending_jobs() != 0;
                let memory = full.memory();
                let work = full.work();
                let query = key(if position % 2 == 0 { 7 } else { 1000 });
                let generated = full.prove_history(count / 2, &query).unwrap();
                assert!(verify_history(&context, &checkpoints[count / 2], &query, &generated.proof));
                assert_eq!(generated.proof, linear.prove_history(count / 2, &query).unwrap().proof);
                assert_eq!(memory, full.memory());
                assert_eq!(work, full.work());
            }
            let memory = full.memory();
            let work = full.work();
            let keys = [key(0), key(7), key(22), key(101), key(1000)];
            for count in 0..=257 {
                assert_eq!(full.checkpoint(count).unwrap(), checkpoints[count]);
                for query in &keys {
                    let generated = full.prove_history(count, query).unwrap();
                    assert_eq!(generated.work.recovered_entries, 0);
                    assert_eq!(generated.work.routing_jumps, 0);
                    assert!(verify_history(&context, &checkpoints[count], query, &generated.proof));
                    assert_eq!(generated.proof, fast.prove_history(count, query).unwrap().proof);
                    assert_eq!(generated.proof, linear.prove_history(count, query).unwrap().proof);
                    let actual: Vec<_> = generated.proof.parts.iter().flat_map(|part| &part.records)
                        .map(|record| record.position).collect();
                    let expected: Vec<_> = (0..count).filter(|&position| fixture(pattern, position).key == *query).collect();
                    assert_eq!(actual, expected);
                    compared += 1;
                }
                let extension = full.prove_extension(count, 257).unwrap();
                assert!(verify_extension(&context, &checkpoints[count], &checkpoints[257], &extension));
                assert_eq!(extension, fast.prove_extension(count, 257).unwrap());
                if count != 0 {
                    for position in [0, count / 2, count - 1] {
                        let target = Interval::new(position, 0).unwrap();
                        let inclusion = full.prove_interval(count, target).unwrap();
                        assert!(verify_interval(&context, &checkpoints[count], target, &inclusion));
                        assert_eq!(inclusion, fast.prove_interval(count, target).unwrap());
                    }
                }
            }
            assert_eq!(memory, full.memory());
            assert_eq!(work, full.work());
            assert!(full.root_vector(258).is_err());
            assert!(full.prove_history(258, &key(0)).is_err());
            assert!(full.prove_extension(257, 258).is_err());
            assert!(full.prove_extension(257, 256).is_err());
            let mut expected_entries = 0;
            for (height, level) in full.levels.iter().enumerate() {
                for (index, node) in level.nodes.iter().enumerate() {
                    let interval = Interval::new(index << height, height as u32).unwrap();
                    let distinct = (interval.start()..interval.end()).map(|position| fixture(pattern, position).key)
                        .collect::<BTreeSet<_>>().len();
                    assert_eq!(node.catalog.len(), distinct);
                    assert_eq!(node.catalog.heap_bytes(), distinct * std::mem::size_of::<CatalogEntry>()
                        + (2 * distinct - 1) * std::mem::size_of::<DigestBytes>());
                    expected_entries += distinct;
                }
            }
            assert_eq!(full.retained_entries(), expected_entries);
            assert!(full.retained_entries() <= 257 * 9);
            if pattern == 0 { assert_eq!(full.retained_entries(), full.work().intervals); }
            assert!(full.work().link_assignments <= 256);
            assert!(memory.total_heap_bytes() >= memory.source_heap_bytes + memory.catalog_heap_bytes);
        }
    }
    assert!(pending_seen);
    assert_eq!(compared, 19_350);
}

#[test]
fn materialized_interval_steps_can_pause_at_every_stage() {
    let mut stages = BTreeSet::new();
    for pattern in 0..5 {
        let mut records: ObjectArena<_> = (0..65).map(|position| {
            let source = fixture(pattern, position);
            let digest = record_digest(position, &source);
            Record { source, digest, next: None }
        }).collect();
        let mut rows: Vec<ObjectArena<Node>> = (0..7).map(|_| ObjectArena::default()).collect();
        let mut runs: Vec<Option<Run>> = (0..7).map(|_| None).collect();
        for position in 0..65 {
            let mut job = Job::leaf(position, records[position].digest);
            for height in 0..=(position + 1).trailing_zeros() {
                if height != 0 {
                    let right = runs[height as usize - 1].take().unwrap();
                    let left_count = right.interval.index() - 1;
                    let left_interval = Interval::new(left_count << (height - 1), height - 1).unwrap();
                    let mut sorted: Vec<_> = (left_interval.start()..left_interval.end()).collect();
                    sorted.sort_unstable_by_key(|&p| (records[p].source.key, p));
                    let left = Run { interval: left_interval, sorted };
                    let left_root = rows[height as usize - 1][left.interval.index()].digest;
                    let right_root = rows[height as usize - 1][right.interval.index()].digest;
                    job = Job::parent(left, right, left_root, right_root);
                }
                assert_eq!(job.advance(&mut records, &mut rows[height as usize], 0), 0);
                while !job.complete() {
                    stages.insert(job.stage as usize);
                    assert_eq!(job.advance(&mut records, &mut rows[height as usize], 1), 1);
                }
                let interval = job.interval;
                let expected_steps = if height == 0 { 9 } else { 3 * interval.size() + 5 * job.distinct + 3 };
                assert_eq!(job.work.steps, expected_steps);
                assert!(job.work.steps <= STEP_FACTOR * interval.size());
                let node = &rows[height as usize][interval.index()];
                assert_eq!(node.digest, chronicle_hash(interval, &node.opening).unwrap());
                let (run, _) = job.finish();
                runs[height as usize] = Some(run);
                // The next loop iteration replaces this placeholder before use.
                job = Job::leaf(position, records[position].digest);
            }
        }
    }
    assert_eq!(stages, (0..Stage::Complete as usize).collect());
}
