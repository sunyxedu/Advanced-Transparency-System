use super::*;
use crate::{ScheduledCompactArchive, verify_scheduled_compact_history, verify_scheduled_compact_latest, verify_scheduled_compact_extension};
use crate::compact_oracle::{Oracle, digest, events, key, seed};
use crate::raw_test_oracle::IndexOracle;
use std::collections::BTreeSet;

fn fixture(base: u32, density: u8, limit: u8, pattern: usize, count: usize, zero: bool) -> (ScheduledCompactContext, IndexOracle) {
    let context = ScheduledCompactContext::new([25; 32], density, limit, base).unwrap();
    let mut bytes = b"ats-compact/scheduled-profile/v1\0".to_vec(); bytes.extend([25; 32]); bytes.extend((base as u64).to_be_bytes());
    let oracle = Oracle::for_log(digest(&bytes), density, limit, events(pattern, count), zero);
    assert_eq!(context.compact(), oracle.context); (context, IndexOracle::Compact { oracle, base })
}
fn contents(reference: &IndexOracle) -> &Oracle {
    match reference { IndexOracle::Compact { oracle, .. } => oracle, _ => unreachable!() }
}
fn append(full: &mut ScheduledCompactArchive, stream: &mut StreamingCompactArchive, event: Event, zero: bool) {
    let mut released = Vec::new();
    full.append(event, |i| { let value = seed(i, zero); released.push((i, value)); value }).unwrap();
    let count = full.len(); let mut actual = released.iter(); let before = stream.index_hashes();
    let work = stream.append(event, |i| {
        let &(expected, value) = actual.next().expect("same released Large intervals"); assert_eq!(i, expected); value
    }).unwrap();
    assert!(actual.next().is_none());
    assert_eq!(full.seed_transcript(count).unwrap(), released.iter().map(|&(_, value)| value).collect::<Vec<_>>());
    assert_eq!(stream.checkpoint(), full.checkpoint(count));
    assert_eq!(stream.index_hashes() - before, work.hashes());
    assert_eq!(stream.index_hashes(), stream.compact_work().index_hashes());
    assert_eq!((work.source_run_allocations, work.scheduler.count), (1, count));
    assert!(work.scheduler.job_steps as u128 <= work.scheduler.job_step_limit);
    assert_eq!(work.scheduler.height_visits, count.ilog2() as usize + 1);
    assert_eq!(work.scheduler.storage_descriptors_at_growth, 0);
    assert_eq!(work.scheduler.publication_hashes, work.recent_root_reads + 1);
    assert_eq!(stream.compact_work().counter_words, 0); assert_eq!(stream.compact_work().source_event_reads, 0);
}
fn memory_and_roots(stream: &StreamingCompactArchive, oracle: &Oracle, distinct: usize) {
    let count = stream.len(); let memory = stream.memory(); let levels = if count == 0 { 0 } else { count.ilog2() as usize + 1 };
    assert_eq!(memory.heights, levels); assert_eq!(memory.pending_jobs, stream.live_jobs);
    assert_eq!(memory.pending_jobs, stream.levels.iter().filter(|l| l.active.is_some()).count());
    assert!(memory.recent_roots <= 4 * levels); assert!(memory.queued_runs <= 4 * levels);
    assert!(memory.levels <= 4 * levels * std::mem::size_of::<Level>());
    assert!(memory.publication <= 512 * levels);
    let envelope: usize = (0..levels).map(|h| distinct.min(1usize << h)).sum();
    assert!(memory.live_entries <= memory.entry_capacity); assert!(memory.entry_capacity <= 14 * envelope);
    for level in &stream.levels {
        assert!(level.ready.len <= 4);
        for stored in level.recent.iter().flatten() { assert_eq!(stored.root, oracle.root(stored.interval)); }
        for run in level.ready.slots.iter().flatten() {
            assert_eq!(run.root, oracle.root(run.interval));
            assert_eq!(run.entries, oracle.nodes[&(run.interval.start, run.interval.height)].entries);
        }
        if let Some(job) = &level.active {
            assert!(stream.context.timing().ready_at(job.interval()).unwrap() > count);
            assert!(!job.complete());
        }
    }
}

#[test]
fn streaming_compact_matches_source_only_checkpoints_seeds_and_live_roots_under_original_schedules() {
    let mut checkpoints = 0; let mut pending = 0; let mut queries = 0; let mut extensions = 0;
    for base in [0, 1, 2, 4] { for (density, limit) in [(3, 2), (4, 4), (16, 2)] { for pattern in 0..9 { for zero in [false, true] {
        let (context, reference) = fixture(base, density, limit, pattern, 65, zero); let oracle = contents(&reference);
        let mut full = ScheduledCompactArchive::new(context); let mut stream = StreamingCompactArchive::new(context); let mut keys = BTreeSet::new();
        assert!(stream.is_empty()); assert_eq!(stream.context(), context); assert_eq!(stream.index_hashes(), 2);
        assert_eq!(stream.checkpoint(), Ok(reference.checkpoint(0))); checkpoints += 1;
        for &event in &oracle.events {
            keys.insert(event.key); append(&mut full, &mut stream, event, zero);
            assert_eq!(stream.checkpoint(), Ok(reference.checkpoint(stream.len()))); checkpoints += 1;
            memory_and_roots(&stream, oracle, keys.len()); pending += usize::from(stream.live_jobs != 0);
        }
        assert_eq!(stream.work().appends, 65); assert!(stream.work().peak_queue_len <= 4);
        for count in [0, 1, 17, 65] {
            let cp = full.checkpoint(count).unwrap(); assert_eq!(cp, reference.checkpoint(count));
            for label in [0, 1, 6, 999] {
                let query = key(label); let expected = oracle.history(count, query);
                assert_eq!(verify_scheduled_compact_history(context, cp, &query, &full.prove_history(count, &query).unwrap().0), Some(expected.clone()));
                assert_eq!(verify_scheduled_compact_latest(context, cp, &query, &full.prove_summary(count, &query).unwrap().0), Some(expected.last().copied())); queries += 2;
            }
            assert!(verify_scheduled_compact_extension(context, cp, stream.checkpoint().unwrap(), &full.prove_extension(count, 65).unwrap().0)); extensions += 1;
        }
    } } } }
    assert_eq!((checkpoints, queries, extensions), (14256, 6912, 864)); assert!(pending > 0);
}

#[test]
fn streaming_compact_large_pending_jobs_keep_only_live_entries_and_reuse_recent_root_rings() {
    let cases = [(0, 16, 2, 0), (2, 16, 2, 4), (0, 3, 2, 5), (2, 4, 4, 8), (1, 3, 2, 1), (4, 4, 4, 3)];
    let mut pending = 0; let mut different_progress = 0; let mut checked = 0;
    for (base, density, limit, pattern) in cases {
        let (context, reference) = fixture(base, density, limit, pattern, 4099, false); let oracle = contents(&reference);
        let mut full = ScheduledCompactArchive::new(context); let mut stream = StreamingCompactArchive::new(context); let mut keys = BTreeSet::new();
        for &event in &oracle.events {
            keys.insert(event.key); append(&mut full, &mut stream, event, false);
            memory_and_roots(&stream, oracle, keys.len()); pending += usize::from(stream.live_jobs != 0);
            different_progress += usize::from(stream.work().job_hashes != full.work().job_hashes); checked += 1;
            if stream.len() <= 145 || stream.len().is_power_of_two() || stream.len() % 257 == 0 || stream.len() == 4099 {
                assert_eq!(stream.checkpoint(), Ok(reference.checkpoint(stream.len())));
            }
        }
        assert!(stream.memory().heap_bytes() < full.memory().heap_bytes());
        assert!(stream.work().job_steps <= full.work().job_steps);
        assert_eq!(stream.publication_work(), full.publication_work());
        for count in [1, 7, 145, 4099] {
            let cp = full.checkpoint(count).unwrap(); assert_eq!(cp, reference.checkpoint(count));
            let query = key(0); let expected = oracle.history(count, query);
            assert_eq!(verify_scheduled_compact_history(context, cp, &query, &full.prove_history(count, &query).unwrap().0), Some(expected));
        }
    }
    assert_eq!(checked, 24594); assert!(pending > 0); assert!(different_progress > 0);
}

#[test]
fn streaming_compact_overflow_missing_roots_and_interrupted_seeds_poison_publication() {
    let (context, reference) = fixture(0, 16, 2, 0, 37, false); let oracle = contents(&reference);
    let mut interrupted = StreamingCompactArchive::new(context);
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        for &event in &oracle.events { interrupted.append(event, |_| panic!("seed interruption")).unwrap(); }
    }));
    assert!(result.is_err()); assert_eq!(interrupted.checkpoint(), Err(ArchiveError::Failed));
    assert_eq!(interrupted.append(oracle.events[0], |_| seed(Interval { start: 0, height: 1 }, false)), Err(ArchiveError::Failed));
    let mut overflow = StreamingCompactArchive::new(context); overflow.count = usize::MAX;
    assert_eq!(overflow.append(oracle.events[0], |_| panic!()), Err(ArchiveError::SizeOverflow));
    assert_eq!(overflow.checkpoint(), Err(ArchiveError::Failed));
    let mut poisoned = StreamingCompactArchive::new(context);
    poisoned.append(oracle.events[0], |_| panic!()).unwrap();
    // Corrupt an internally required child, not an externally accepted root.
    poisoned.levels[0].ready.slots[0] = None;
    for &event in &oracle.events[1..] {
        if poisoned.append(event, |i| seed(i, false)).is_err() { break; }
    }
    assert_eq!(poisoned.checkpoint(), Err(ArchiveError::Failed));
    let fake = Interval { start: 400, height: 0 };
    assert_eq!(recent(&poisoned.levels, fake), Err(ArchiveError::Invariant));
}
