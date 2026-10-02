use super::*;
use crate::compact_archive::tests::oracle::{Oracle, digest, events, key, seed};

fn fixture(base: u32, density: u8, limit: u8, pattern: usize, count: usize, zero: bool) -> (ScheduledCompactContext, Oracle) {
    let context = ScheduledCompactContext::new([25; 32], density, limit, base).unwrap();
    let mut bytes = b"ats-compact/scheduled-profile/v1\0".to_vec(); bytes.extend([25; 32]); bytes.extend((base as u64).to_be_bytes());
    let oracle = Oracle::for_log(digest(&bytes), density, limit, events(pattern, count), zero);
    assert_eq!(context.compact, oracle.context); (context, oracle)
}
fn ready(interval: Interval, count: usize, base: u32) -> bool {
    let size = 1u128 << interval.height;
    interval.start as u128 + size + if interval.height <= base { 0 } else { size >> base } <= count as u128
}
fn released(interval: Interval, base: u32) -> u128 {
    let size = 1u128 << interval.height; let end = interval.start as u128 + size;
    if interval.height <= base { end } else { end + (size >> (base + 1)) + 1 }
}
// Independent leaf-by-leaf reduction; no production cover/release helpers.
fn cover_at(start: usize, end: usize, count: usize, base: u32) -> Vec<Interval> {
    let mut stack = Vec::<Interval>::new();
    for position in start..end {
        stack.push(Interval { start: position, height: 0 });
        while stack.len() >= 2 {
            let n = stack.len(); let a = stack[n - 2]; let b = stack[n - 1];
            if a.height != b.height || a.start as u128 % (2u128 << a.height) != 0 { break; }
            let parent = Interval { start: a.start, height: a.height + 1 };
            if !ready(parent, count, base) { break; }
            stack.truncate(n - 2); stack.push(parent);
        }
    }
    stack
}
fn checkpoint(context: ScheduledCompactContext, oracle: &Oracle, count: usize) -> Checkpoint {
    let binding = oracle.context.chronology().binding();
    let mut bytes = b"ats-counter/peak-empty/v1\0".to_vec(); bytes.extend(binding); let mut folded = digest(&bytes);
    let intervals = cover_at(0, count, count, context.base_height()); assert_eq!(intervals, context.cover(count));
    for interval in intervals {
        let mut bytes = b"ats-counter/peak-fold/v1\0".to_vec(); bytes.extend(binding);
        bytes.extend((interval.start as u64).to_be_bytes()); bytes.extend((interval.height as u64).to_be_bytes());
        bytes.extend(folded); bytes.extend(oracle.root(interval)); folded = digest(&bytes);
    }
    let mut bytes = b"ats-counter/checkpoint/v2\0".to_vec(); bytes.extend(binding); bytes.extend((count as u64).to_be_bytes()); bytes.extend(folded);
    Checkpoint { count, root: digest(&bytes) }
}
fn append(archive: &mut ScheduledCompactArchive, oracle: &Oracle, position: usize, zero: bool) -> Vec<BucketSeed> {
    let mut samples = Vec::new(); let before = archive.index_hashes();
    let work = archive.append(oracle.events[position], |interval| { let value = seed(interval, zero); samples.push(value); value }).unwrap();
    let count = position + 1; let height = count.ilog2() as usize + 1;
    assert_eq!(work.count, count); assert_eq!(work.height_visits, height); assert!(work.job_steps as u128 <= work.job_step_limit);
    assert_eq!(work.job_step_limit, (128u128 << archive.context.base_height()) * height as u128);
    assert_eq!(archive.index_hashes() - before, 1 + work.job_hashes + work.publication_hashes);
    let scheduler = archive.work(); let all = archive.compact_work();
    assert_eq!((all.job_steps, all.job_allocations), (scheduler.job_steps, scheduler.job_allocations));
    assert_eq!(all.index_hashes(), archive.index_hashes()); assert_eq!(all.source_hashes, count);
    assert!(all.seed_preview_reads <= 2 * (usize::from(archive.context.compact.small().max_keys()) + 1) * scheduler.jobs_started);
    assert!(scheduler.peak_queue_len <= 4 && scheduler.peak_live_jobs <= height);
    assert_eq!(all.single_nodes + all.pair_nodes + all.small_nodes + all.large_nodes, scheduler.jobs_completed);
    assert_eq!(archive.live_jobs, archive.levels.iter().filter(|level| level.active.is_some()).count());
    assert!(archive.levels.iter().filter_map(|level| level.active.as_ref()).all(|job| !ready(job.interval(), count, archive.context.base_height())));
    assert!(archive.publication_work().fold_hashes <= 12 * count);
    assert!(archive.publication_work().hashes() <= 13 * count + 2);
    assert!(archive.publication_recomputed_hashes() <= archive.publication_work().fold_hashes);
    assert_eq!(archive.seed_transcript(count).unwrap(), samples);
    samples
}

#[test]
fn scheduled_compact_original_queries_and_seed_releases_match_independent_source_reconstruction() {
    let (mut checkpoints, mut queries, mut suffixes) = (0, 0, 0); let mut pending = 0;
    for (base, density, limit) in [(0, 3, 2), (2, 4, 4), (4, 16, 2)] {
        for pattern in 0..9 {
            let (context, oracle) = fixture(base, density, limit, pattern, 65, false);
            let mut archive = ScheduledCompactArchive::new(context); let mut transcripts = vec![Vec::new()]; let mut saved = Vec::new();
            assert_eq!(archive.index_hashes(), 2); assert_eq!(archive.checkpoint(0).unwrap(), checkpoint(context, &oracle, 0)); checkpoints += 1;
            for position in 0..oracle.events.len() {
                let count = position + 1; let actual = append(&mut archive, &oracle, position, false); pending += archive.live_jobs;
                let mut expected: Vec<_> = oracle.nodes.iter().filter_map(|(&(start, height), node)| {
                    let interval = Interval { start, height };
                    (height > 0 && released(interval, base) == count as u128 && node.header.is_some()).then_some(interval)
                }).collect(); expected.sort_by_key(|interval| interval.height);
                assert_eq!(actual, expected.into_iter().map(|interval| seed(interval, false)).collect::<Vec<_>>());
                transcripts.push(actual); assert_eq!(archive.checkpoint(count).unwrap(), checkpoint(context, &oracle, count)); checkpoints += 1;
                if [1, 7, 8, 17, 33, 65].contains(&count) {
                    saved.push((count, archive.prove_history(count, &key(0)).unwrap().0, archive.prove_summary(count, &key(1)).unwrap().0));
                }
            }
            for count in 0..=65 {
                let cp = archive.checkpoint(count).unwrap(); assert_eq!(cp, checkpoint(context, &oracle, count));
                assert_eq!(archive.seed_transcript(count).unwrap(), transcripts[count]);
                for label in [0, 1, 3, 6, 100, 999] {
                    let query = key(label); let expected = oracle.history(count, query);
                    let (proof, work) = archive.prove_history(count, &query).unwrap();
                    assert_eq!(verify_scheduled_compact_history(context, cp, &query, &proof), Some(expected.clone()));
                    assert_eq!(work.output, expected.len()); assert!(work.maximum_position_search <= count && work.maximum_batch_search <= count);
                    let (summary, work) = archive.prove_summary(count, &query).unwrap();
                    assert_eq!(verify_scheduled_compact_summary(context, cp, &query, &summary), Some(CompactAnswer { count: expected.len(), latest: expected.last().copied() }));
                    assert_eq!(verify_scheduled_compact_latest(context, cp, &query, &summary), Some(expected.last().copied()));
                    assert_eq!(work.output, 0); assert!(work.maximum_position_search <= count && work.maximum_batch_search <= count);
                    for start in [0, count / 2, count, count + 1] {
                        let absent = start <= count && expected.last().is_none_or(|last| last.position < start);
                        assert_eq!(verify_scheduled_compact_suffix_absence(context, cp, &query, start, &summary), absent);
                        assert_eq!(archive.prove_suffix_absence(count, &query, start).is_ok(), absent); suffixes += 1;
                    }
                    queries += 1;
                }
            }
            for (count, history, summary) in saved {
                assert_eq!(archive.prove_history(count, &key(0)).unwrap().0, history);
                assert_eq!(archive.prove_summary(count, &key(1)).unwrap().0, summary);
            }
        }
    }
    assert_eq!((checkpoints, queries, suffixes), (1782, 10692, 42768)); assert!(pending > 0);
}

#[test]
fn scheduled_compact_source_and_extension_proofs_use_both_original_ready_covers() {
    let (mut sources, mut extensions) = (0, 0);
    for base in [0, 1, 3] {
        for pattern in [0, 1, 4, 5, 7, 8] {
            let (context, oracle) = fixture(base, 3, 2, pattern, 25, false); let mut archive = ScheduledCompactArchive::new(context);
            for position in 0..25 { append(&mut archive, &oracle, position, false); }
            for count in 0..=25 {
                let cp = archive.checkpoint(count).unwrap(); assert_eq!(cp, checkpoint(context, &oracle, count));
                for position in 0..count {
                    let (proof, work) = archive.prove_source(count, position).unwrap();
                    assert_eq!(verify_scheduled_compact_source(context, cp, position, &proof), Some(oracle.events[position]));
                    assert_eq!((work.small_catalogs, work.maximum_position_search, work.visited), (0, 0, 0)); sources += 1;
                }
                for old in 0..=count {
                    assert_eq!(context.timing.range(old, count, count).unwrap(), cover_at(old, count, count, base));
                    let (proof, work) = archive.prove_extension(old, count).unwrap();
                    assert!(verify_scheduled_compact_extension(context, archive.checkpoint(old).unwrap(), cp, &proof));
                    assert_eq!((work.small_catalogs, work.maximum_position_search, work.visited), (0, 0, 0)); extensions += 1;
                }
            }
        }
    }
    assert_eq!((sources, extensions), (5850, 6318));
}

#[test]
fn scheduled_compact_larger_pending_jobs_obey_deadlines_storage_and_original_roots() {
    let mut pending_ticks = 0; let mut roots = 0; let mut widest = 0;
    for base in [0, 2] {
        for pattern in [0, 4, 5, 8] {
            let (context, oracle) = fixture(base, 16, 2, pattern, 513, false); let mut archive = ScheduledCompactArchive::new(context);
            for position in 0..513 {
                append(&mut archive, &oracle, position, false); pending_ticks += usize::from(archive.live_jobs > 0);
                let count = position + 1; let memory = archive.memory(); let levels = count.ilog2() as usize + 1;
                assert_eq!(memory.pending_jobs, archive.live_jobs); assert_eq!(memory.archive.frontier_entries, 0);
                assert!(memory.queued_runs <= 8 * count * std::mem::size_of::<RunEntry>());
                // Conservative component bounds; not a process allocation or
                // throughput measurement. Full native layout costs stay charged.
                assert!(memory.active_jobs <= 4096 * count);
                assert!(memory.levels <= 4 * levels * std::mem::size_of::<Level>());
                assert!(memory.publication <= 512 * levels);
                assert_eq!(archive.checkpoint(count).unwrap(), checkpoint(context, &oracle, count));
            }
            for (&(start, height), node) in &oracle.nodes {
                let interval = Interval { start, height };
                if ready(interval, 513, base) {
                    assert_eq!(archive.core.root(interval, &mut CompactQueryWork::default()).unwrap(), node.root); roots += 1;
                }
                if let Some(header) = node.header { widest = widest.max(header.counters.bit_len); }
            }
            for count in [1, 7, 8, 17, 33, 64, 129, 257, 513] {
                let cp = archive.checkpoint(count).unwrap();
                for label in [0, 1, 6, 999] {
                    let query = key(label); let expected = oracle.history(count, query);
                    assert_eq!(verify_scheduled_compact_history(context, cp, &query, &archive.prove_history(count, &query).unwrap().0), Some(expected.clone()));
                    assert_eq!(verify_scheduled_compact_latest(context, cp, &query, &archive.prove_summary(count, &query).unwrap().0), Some(expected.last().copied()));
                }
            }
        }
    }
    assert_eq!(roots, 8128); assert!(pending_ticks > 100 && widest > 4096);
}

#[test]
fn scheduled_compact_all_collisions_and_wrong_original_profiles_do_not_change_answers() {
    let mut collision_cases = 0;
    for base in [0, 2] {
        for pattern in [0, 4, 5] {
            let (context, oracle) = fixture(base, 3, 2, pattern, 65, true); let mut archive = ScheduledCompactArchive::new(context);
            for position in 0..65 { append(&mut archive, &oracle, position, true); }
            for count in [0, 1, 7, 8, 17, 33, 64, 65] {
                let cp = archive.checkpoint(count).unwrap();
                for label in [0, 1, 3, 999] {
                    let query = key(label); let expected = oracle.history(count, query);
                    let (history, work) = archive.prove_history(count, &query).unwrap();
                    assert_eq!(verify_scheduled_compact_history(context, cp, &query, &history), Some(expected.clone()));
                    assert_eq!(work.groups, 0); assert_eq!(work.counter_openings, work.splits);
                    let summary = archive.prove_summary(count, &query).unwrap().0;
                    assert_eq!(verify_scheduled_compact_latest(context, cp, &query, &summary), Some(expected.last().copied()));
                    for other in [ScheduledCompactContext::new([25; 32], 3, 2, base + 1).unwrap(),
                        ScheduledCompactContext::new([26; 32], 3, 2, base).unwrap(),
                        ScheduledCompactContext::new([25; 32], 4, 2, base).unwrap(),
                        ScheduledCompactContext::new([25; 32], 3, 3, base).unwrap()] {
                        assert!(verify_scheduled_compact_history(other, cp, &query, &history).is_none());
                        assert!(verify_scheduled_compact_summary(other, cp, &query, &summary).is_none());
                    }
                    assert!(crate::verify_compact_history(CompactContext::new([25; 32], 3, 2).unwrap(), cp, &query, &history).is_none());
                    if count != 0 {
                        let mut bad = history.clone(); bad.roots.pop(); assert!(verify_scheduled_compact_history(context, cp, &query, &bad).is_none());
                        let mut bad = history.clone(); bad.roots.push(bad.roots[0].clone()); assert!(verify_scheduled_compact_history(context, cp, &query, &bad).is_none());
                        assert!(verify_scheduled_compact_history(context, Checkpoint { count: count - 1, ..cp }, &query, &history).is_none());
                    }
                    collision_cases += 1;
                }
            }
            let old = archive.checkpoint(3).unwrap(); let new = archive.checkpoint(25).unwrap();
            let (mut source, _) = archive.prove_source(25, 0).unwrap(); source.event.record[0] ^= 1;
            assert!(verify_scheduled_compact_source(context, new, 0, &source).is_none());
            let (mut extension, _) = archive.prove_extension(3, 25).unwrap(); extension.suffix_roots[0][0] ^= 1;
            assert!(!verify_scheduled_compact_extension(context, old, new, &extension));
            let (mut extension, _) = archive.prove_extension(3, 25).unwrap(); extension.merge_labels.pop();
            assert!(!verify_scheduled_compact_extension(context, old, new, &extension));
            assert!(archive.prove_source(3, 3).is_err()); assert!(archive.prove_extension(25, 3).is_err());
            assert!(archive.checkpoint(66).is_err()); assert!(archive.core.seed_transcript(3).is_err());
        }
    }
    assert_eq!(collision_cases, 192);
}

#[test]
fn scheduled_compact_seed_interruption_and_native_profiles_fail_closed() {
    let (context, oracle) = fixture(0, 16, 2, 0, 8, false); let mut archive = ScheduledCompactArchive::new(context);
    for position in 0..6 { assert!(append(&mut archive, &oracle, position, false).is_empty()); }
    let panic = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _ = archive.append(oracle.events[6], |_| panic!("interrupted deferred compact seed"));
    }));
    assert!(panic.is_err()); assert_eq!(archive.checkpoint(0), Err(ArchiveError::Failed)); assert_eq!(archive.checkpoint(6), Err(ArchiveError::Failed));
    assert!(archive.prove_history(6, &key(0)).is_err()); assert!(archive.prove_summary(6, &key(0)).is_err());
    assert!(archive.seed_transcript(6).is_err()); assert!(archive.append(oracle.events[7], |i| seed(i, false)).is_err());
    assert!(ScheduledCompactContext::new([0; 32], 3, 2, usize::BITS).is_err());
    assert!(ScheduledCompactContext::new([0; 32], 2, 2, 0).is_err());
    assert!(ScheduledCompactContext::new([0; 32], 3, 5, 0).is_err());
    let extreme = ScheduledCompactContext::new([0; 32], 16, 4, usize::BITS - 1).unwrap();
    assert_eq!(quota(extreme.base_height()), usize::MAX);
    assert_eq!(extreme.cover(usize::MAX), crate::cover(usize::MAX));
    let mut guarded = ScheduledCompactArchive::new(context);
    assert_eq!(guarded.core.append(oracle.events[0], |i| seed(i, false)), Err(ArchiveError::Invariant));
    assert_eq!(guarded.len(), 0); append(&mut guarded, &oracle, 0, false);
}

#[test]
fn scheduled_compact_false_counter_is_still_rejected_only_by_semantic_reconstruction() {
    use crate::{CompactQueryProof, SharedLabel};
    use crate::compact_protocol::large_root;
    let (context, oracle) = fixture(0, 3, 2, 0, 8, false); let mut archive = ScheduledCompactArchive::new(context);
    for position in 0..8 { append(&mut archive, &oracle, position, false); }
    let interval = Interval { start: 0, height: 2 }; let query = key(0);
    let mut opening = archive.core.large_opening(interval, &mut CompactQueryWork::default()).unwrap();
    let r = opening.header.counters.counters().unwrap(); let bucket = opening.header.seed.bucket(&query, r).unwrap();
    let mut counts = vec![0; r]; counts[(bucket + 1) % r] = 4;
    let (tree, _) = WideCounterTree::build(&counts, 256).unwrap(); opening.header.counters = tree.root();
    let false_root = large_root(context.compact, interval, opening).unwrap();
    let mut roots: Vec<_> = context.cover(8).into_iter().map(|i| oracle.root(i)).collect(); assert_eq!(context.cover(8)[0], interval); roots[0] = false_root;
    let false_cp = context.checkpoint(8, &roots).unwrap(); assert_ne!(false_cp, checkpoint(context, &oracle, 8));
    let (mut proof, _) = archive.prove_history(8, &query).unwrap();
    proof.roots[0] = CompactQueryProof::Zero { opening, counter: tree.open_counter(bucket).unwrap().1 };
    assert_eq!(verify_scheduled_compact_history(context, false_cp, &query, &proof), Some(Vec::new()));
    assert_eq!(oracle.history(8, query).len(), 1);
    let (mut source, _) = archive.prove_source(8, 0).unwrap(); source.inclusion.roots[0] = false_root;
    source.inclusion.path.last_mut().unwrap().label = SharedLabel::Indexed(opening.header.hash(context.compact, interval));
    assert_eq!(verify_scheduled_compact_source(context, false_cp, 0, &source), Some(oracle.events[0]));
}
