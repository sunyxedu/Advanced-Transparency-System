use super::*;
use crate::{ChronicleArchive, CompactCatalog, ScheduledArchive};
use std::collections::BTreeMap;

fn context(base_height: u32) -> LogContext {
    LogContext { log_id: [101; 32], profile_id: [109; 32], base_height }
}

fn record(position: usize, pattern: usize) -> SourceRecord {
    let label = match pattern { 0 => 5, 1 => position, _ => (position * 13 + position / 3) % 17 };
    let mut key = [0; 32];
    key[..8].copy_from_slice(&(label as u64).to_be_bytes());
    SourceRecord { key, payload: (0..position % 47).map(|offset| (position ^ offset) as u8).collect() }
}

fn tuples(interval: Interval, pattern: usize) -> Vec<Tuple> {
    let mut result: Vec<_> = (interval.start()..interval.end()).map(|position| {
        let input = record(position, pattern);
        Tuple { key: input.key, position, digest: record_digest(position, &input) }
    }).collect();
    result.sort_by_key(|entry| (entry.key, entry.position));
    result
}

fn oracle(interval: Interval, pattern: usize) -> DigestBytes {
    let mut groups = BTreeMap::<CatalogKey, Vec<(usize, DigestBytes)>>::new();
    for position in interval.start()..interval.end() {
        let input = record(position, pattern);
        groups.entry(input.key).or_default().push((position, record_digest(position, &input)));
    }
    let entries: Vec<_> = groups.into_iter().map(|(key, entries)| {
        let mut hash = Sha256::new();
        hash.update(b"values\0");
        hash.update((entries.len() as u64).to_be_bytes());
        for &(_, digest) in &entries { hash.update(digest); }
        let &(first, first_digest) = entries.first().unwrap();
        let &(last, last_digest) = entries.last().unwrap();
        CatalogEntry { key, value: CommittedValue { count: entries.len(), digest: hash.finalize().into(),
            first, first_digest, last, last_digest } }
    }).collect();
    let catalog = CompactCatalog::build(&entries, 1).unwrap().root();
    let body = if let Some([left, right]) = interval.children() {
        ChronicleBody::Branch { left: oracle(left, pattern), right: oracle(right, pattern) }
    } else {
        ChronicleBody::Leaf { source: record_digest(interval.start(), &record(interval.start(), pattern)) }
    };
    chronicle_hash(interval, &ChronicleOpening { catalog, body }).unwrap()
}

#[test]
fn replay_jobs_match_independent_roots_and_exact_step_formula_at_every_pause() {
    let mut seen = [false; 12];
    for height in 0..=9 {
        for pattern in 0..3 {
            for single_step in [true, false] {
                let interval = Interval::new(2usize << height, height).unwrap();
                let mut roots = ObjectArena::default();
                for index in 0..2 {
                    roots.push(oracle(Interval::new(index << height, height).unwrap(), pattern));
                }
                let old: Vec<_> = roots.iter().copied().collect();
                let mut job = if let Some([left, right]) = interval.children() {
                    Job::parent(Run { interval: left, sorted: tuples(left, pattern) },
                        Run { interval: right, sorted: tuples(right, pattern) }, oracle(left, pattern), oracle(right, pattern))
                } else {
                    let input = record(interval.start(), pattern);
                    Job::leaf(interval.start(), input.key, record_digest(interval.start(), &input))
                };
                let mut round = 0;
                while !job.complete() {
                    seen[job.stage as usize] = true;
                    let budget = if single_step { 1 } else { [0, 1, 3, 11, 79][round % 5] };
                    let before = job.work.steps;
                    let used = job.advance(&mut roots, budget).unwrap();
                    assert!(used <= budget);
                    assert_eq!(job.work.steps - before, used);
                    assert_eq!(roots.iter().take(2).copied().collect::<Vec<_>>(), old);
                    assert_eq!(roots.len(), if job.complete() { 3 } else { 2 });
                    assert!(job.heap_bytes() <= 512 * interval.size() + 4096);
                    round += 1;
                }
                seen[Stage::Complete as usize] = true;
                assert_eq!(job.advance(&mut roots, usize::MAX).unwrap(), 0);
                let (run, work) = job.finish();
                let expected = tuples(interval, pattern);
                assert_eq!(run.sorted.iter().map(|t| (t.key, t.position, t.digest)).collect::<Vec<_>>(),
                    expected.iter().map(|t| (t.key, t.position, t.digest)).collect::<Vec<_>>());
                let distinct = 1 + expected.windows(2).filter(|pair| pair[0].key != pair[1].key).count();
                assert_eq!(work.list_hashes, distinct);
                assert_eq!(work.transitions, if height == 0 { 4 } else { 5 });
                assert_eq!(work.merged_tuples, if height == 0 { 0 } else { interval.size() });
                assert_eq!(work.scanned_tuples, interval.size());
                assert_eq!(work.hashed_references, interval.size());
                assert_eq!(work.catalog_steps, 5 * distinct - 3);
                assert_eq!(work.catalog_hashes, 2 * distinct - 1);
                assert_eq!(work.steps, if height == 0 { 10 } else { 3 * interval.size() + 7 * distinct + 2 });
                assert_eq!(work.chronicle_hashes, 1);
                assert_eq!(work.intervals, 1);
                assert_eq!(roots[2], oracle(interval, pattern));
            }
        }
    }
    assert!(seen.into_iter().all(|value| value));
}

#[test]
fn scheduled_replay_matches_all_original_checkpoints_with_linear_workspace() {
    let mut interrupted_queries = 0;
    for base in [0, 1, 3, usize::BITS - 1] {
        for pattern in 0..3 {
            let mut replay = RootReplay::new(context(base)).unwrap();
            let mut server = ScheduledArchive::new(context(base)).unwrap();
            let mut eager = ChronicleArchive::new(context(base)).unwrap();
            assert!(replay.is_empty());
            assert_eq!(replay.memory(), ReplayMemory::default());
            let mut old = vec![eager.checkpoint(0).unwrap()];
            assert_eq!(replay.checkpoint(0).unwrap(), old[0]);
            let mut total_steps = 0;
            let mut total_bytes = 0;
            for position in 0..513 {
                let input = record(position, pattern);
                let tick = replay.append(&input).unwrap();
                server.append(input.clone()).unwrap();
                eager.append(input).unwrap();
                let count = position + 1;
                assert_eq!(replay.len(), count);
                assert_eq!(tick.record_bytes, 55 + position % 47);
                assert_eq!(tick.height_visits, count.ilog2() as usize + 1);
                assert!(tick.steps as u128 <= tick.steps_bound);
                assert!(tick.descriptor_bytes_bound <= tick.height_visits * std::mem::size_of::<Level>());
                total_steps += tick.steps;
                total_bytes += tick.record_bytes;
                let work = replay.work();
                assert_eq!(work.steps, total_steps);
                assert_eq!(work.record_bytes, total_bytes);
                assert_eq!(work.records, count);
                assert_eq!(work.steps, work.transitions + work.merged_tuples + work.scanned_tuples
                    + work.hashed_references + 2 * work.list_hashes + work.catalog_steps
                    + replay.levels.iter().filter_map(|level| level.job.as_ref())
                        .filter(|job| matches!(job.stage, Stage::HashGroup | Stage::FinishValue)).count());
                assert!(work.peak_queue_len <= 4);
                let checkpoint = eager.checkpoint(count).unwrap();
                assert_eq!(replay.checkpoint(count).unwrap(), checkpoint);
                assert_eq!(server.checkpoint(count).unwrap(), checkpoint);
                old.push(checkpoint);
                let mut active_size = 0;
                let mut queued = 0;
                let mut nodes = 0;
                for (height, level) in replay.levels.iter().enumerate() {
                    nodes += level.roots.len();
                    for run in level.ready.iter().flatten() { queued += run.sorted.len(); }
                    if let Some(job) = &level.job {
                        active_size += job.interval.size();
                        assert!(job.interval.ready_at(base).unwrap() > count);
                    }
                    for index in 0..count >> height {
                        let interval = Interval::new(index << height, height as u32).unwrap();
                        if interval.ready(count, base) { assert!(level.roots.get(index).is_some()); }
                    }
                }
                assert_eq!(work.intervals, nodes);
                assert_eq!(work.queue_pushes, nodes);
                assert!(nodes < 2 * count);
                assert!(queued < 8 * count && active_size < 2 * count);
                let memory = replay.memory();
                assert!(memory.queued_heap_bytes < 8 * count * std::mem::size_of::<Tuple>());
                assert!(memory.active_heap_bytes <= 512 * active_size + 4096 * tick.height_visits);
                assert!(memory.digest_heap_bytes <= 4 * count * std::mem::size_of::<DigestBytes>()
                    + tick.height_visits * usize::BITS as usize * std::mem::size_of::<Vec<DigestBytes>>());
                assert!(memory.total_heap_bytes() >= memory.queued_heap_bytes);
                if count <= 16 || count % 37 == 0 || count == 513 {
                    for checkpoint in &old {
                        assert!(replay.matches(&context(base), checkpoint));
                        assert_eq!(replay.root_vector(checkpoint.count).unwrap(), server.root_vector(checkpoint.count).unwrap());
                    }
                    interrupted_queries += usize::from(active_size != 0);
                    assert_eq!(replay.work(), work);
                    assert_eq!(replay.memory(), memory);
                }
            }
        }
    }
    assert!(interrupted_queries > 0);
}

#[test]
fn event_replay_rejects_mismatched_contexts_roots_and_source_sequences() {
    assert!(matches!(RootReplay::new(context(usize::BITS)), Err(GeometryError::InvalidBaseHeight)));
    let mut replay = RootReplay::new(context(0)).unwrap();
    for position in 0..19 { replay.append(&record(position, 2)).unwrap(); }
    let checkpoint = replay.checkpoint(19).unwrap();
    assert!(replay.matches(&context(0), &checkpoint));
    let mut changed = context(0);
    changed.log_id[0] ^= 1;
    assert!(!replay.matches(&changed, &checkpoint));
    changed = context(0);
    changed.profile_id[0] ^= 1;
    assert!(!replay.matches(&changed, &checkpoint));
    assert!(!replay.matches(&context(1), &checkpoint));
    let mut changed = checkpoint;
    changed.digest[0] ^= 1;
    assert!(!replay.matches(&context(0), &changed));
    changed = checkpoint;
    changed.count -= 1;
    assert!(!replay.matches(&context(0), &changed));
    assert_eq!(replay.checkpoint(20), Err(ChronicleError::UnknownCheckpoint));
    for mutation in 0..5 {
        let mut other = RootReplay::new(context(0)).unwrap();
        for position in 0..19 {
            if mutation == 0 && position == 3 { continue; }
            let from = if mutation == 1 { if position == 3 { 4 } else if position == 4 { 3 } else { position } }
                else if mutation == 2 && position == 3 { 2 } else { position };
            let mut input = record(from, 2);
            if position == 3 && mutation == 3 { input.key[0] ^= 1; }
            if position == 3 && mutation == 4 { input.payload.push(97); }
            other.append(&input).unwrap();
        }
        assert!(!other.matches(&context(0), &checkpoint));
    }
}
