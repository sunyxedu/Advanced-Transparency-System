use super::*;
use crate::compact_archive::tests::oracle::{Oracle, events, seed};
use std::collections::BTreeMap;

fn source(input: &[Event]) -> (Segments<Event>, Directory, BTreeMap<Hash, usize>) {
    let mut events = Segments::default(); let mut directory = Directory::default(); let mut ids = BTreeMap::new();
    for (position, &event) in input.iter().enumerate() {
        events.push(event).unwrap(); ids.insert(event.key, directory.append(event.key, position).unwrap());
    }
    (events, directory, ids)
}
fn run(oracle: &Oracle, interval: Interval, ids: &BTreeMap<Hash, usize>) -> Vec<RunEntry> {
    oracle.nodes[&(interval.start, interval.height)].entries.iter()
        .map(|entry| RunEntry { group: entry.group, posting: ids[&entry.key] }).collect()
}
fn expected_steps(d: usize, g: usize, interval: Interval, context: CompactContext) -> usize {
    if d == 1 { d + 2 }
    else if interval.height == 1 { d + 3 }
    else if d <= usize::from(context.small().max_keys()) { 2 * d + 5 }
    else {
        let r = context.buckets(d).unwrap(); let bits = (1usize << interval.height) + r + 1;
        2 * d + 2 * r + bits.div_ceil(64) + 4 * bits.div_ceil(256) + 13
            + if g == 0 { 0 } else { 4 * g - 3 }
    }
}

#[test]
fn compact_resumed_interval_forms_match_independent_source_bytes_at_every_stage() {
    let mut cases = 0; let mut paused = [0; 20]; let mut forms = [0; 4]; let mut shapes = [0; 3];
    for (density, limit) in [(3, 2), (4, 4), (16, 2)] {
        for pattern in 0..9 {
            let oracle = Oracle::new(density, limit, events(pattern, 65), false);
            let (events, directory, ids) = source(&oracle.events);
            for (&(start, height), expected) in &oracle.nodes {
                if height == 0 { continue; }
                let interval = Interval { start, height }; let (a, b) = interval.children().unwrap();
                let roots = [oracle.root(a), oracle.root(b)];
                let d = expected.entries.len(); let g = expected.entries.iter().filter(|entry| entry.group.birth() == Some(interval)).count();
                for budget in [1, 7, usize::MAX] {
                    let mut samples = 0;
                    let mut job = CompactIntervalJob::new(oracle.context, interval, run(&oracle, a, &ids), run(&oracle, b, &ids),
                        roots, &directory, &mut |requested| { assert_eq!(requested, interval); samples += 1; seed(requested, false) }).unwrap();
                    assert_eq!(samples, usize::from(d > limit as usize));
                    assert!(job.work.seed_preview_reads <= 2 * (limit as usize + 1)); assert_eq!(job.work.job_steps, 0);
                    assert_eq!(job.advance(&events, &directory, 0), Ok(0)); assert!(job.root().is_none());
                    while !job.complete() {
                        if budget == 1 { paused[job.stage() as usize] += 1; }
                        let before = job.work; assert!(job.root().is_none());
                        let used = job.advance(&events, &directory, budget).unwrap(); assert!(used > 0 && used <= budget);
                        assert_eq!(job.work.job_steps - before.job_steps, used);
                        assert!(job.work.index_hashes() - before.index_hashes() <= used);
                        assert!(job.work.peak_job_bytes >= job.heap_bytes());
                    }
                    assert_eq!(job.root(), Some(expected.root));
                    assert_eq!(job.work.job_steps, expected_steps(d, g, interval, oracle.context));
                    assert!(job.work.job_steps as u128 <= COMPACT_INTERVAL_STEP_FACTOR as u128 * (1u128 << height));
                    assert_eq!((job.work.merged_keys, job.work.group_joins), (d, g));
                    assert_eq!(job.work.seed_requests, samples);
                    let work = job.work; assert_eq!(job.advance(&events, &directory, 1), Ok(0)); assert_eq!(job.work, work);
                    let result = job.finish().unwrap();
                    assert_eq!(result.entries.iter().map(|entry| (directory.at(entry.posting).unwrap().0, entry.group)).collect::<Vec<_>>(),
                        expected.entries.iter().map(|entry| (entry.key, entry.group)).collect::<Vec<_>>());
                    match result.node {
                        CompactNodeProduct::Terminal { kind, root } => {
                            forms[kind] += 1; assert_eq!(root, expected.root); assert_eq!(work.job_allocations, 1);
                            assert_eq!(work.index_hashes(), g + usize::from(kind == PAIR));
                        }
                        CompactNodeProduct::Small { root, header, entries } => {
                            forms[SMALL] += 1; assert_eq!(root, expected.root); assert_eq!(expected.label, Some(SharedLabel::Indexed(header)));
                            assert_eq!(entries.len(), d); assert_eq!(work.job_allocations, 3); assert_eq!(work.index_hashes(), g + 2);
                            for (stored, original) in entries.iter().zip(&expected.entries) {
                                assert_eq!((directory.at(stored.posting).unwrap().0, stored.hash), (original.key, original.group.hash));
                            }
                        }
                        CompactNodeProduct::Large(node) => {
                            forms[LARGE] += 1; shapes[g.min(2)] += 1;
                            let header = expected.header.unwrap(); let r = header.counters.counters().unwrap();
                            let bits = header.counters.bit_len; let blocks = bits.div_ceil(256);
                            assert_eq!(node.root, expected.root); assert_eq!(node.counters.root(), header.counters);
                            assert_eq!(node.batch.root(oracle.context, interval, &events, &mut CompactQueryWork::default()).unwrap(), header.batch);
                            assert_eq!(node.batch.entries, expected.entries.iter().filter(|entry| entry.group.birth() == Some(interval)).map(|entry| entry.group).collect::<Vec<_>>());
                            assert_eq!(work.job_allocations, 4 + usize::from(blocks > 1) + 2 * usize::from(g > 0) + usize::from(g > 1));
                            assert_eq!((work.counter_words, work.counter_markers, work.counter_hashes), (bits.div_ceil(64), r + 1, 2 * blocks - 1));
                            assert_eq!(work.batch_hashes, if g == 0 { 0 } else { 2 * g - 1 });
                            assert_eq!(work.index_hashes(), g + 2 + work.counter_hashes + work.batch_hashes);
                        }
                    }
                    cases += 1;
                }
            }
        }
    }
    assert_eq!(cases, 5103); assert!(paused[..18].iter().all(|&count| count != 0), "missing stage {paused:?}");
    assert!(forms.iter().all(|&count| count != 0)); assert!(shapes.iter().all(|&count| count != 0));
}

#[test]
fn compact_interval_jobs_survive_future_appends_and_reject_malformed_child_runs() {
    for pattern in 0..9 {
        let oracle = Oracle::new(3, 2, events(pattern, 65), false); let interval = Interval { start: 0, height: 5 };
        let (a, b) = interval.children().unwrap(); let roots = [oracle.root(a), oracle.root(b)];
        let (mut source, mut directory, ids) = source(&oracle.events[..32]); let mut appended = 32;
        let mut job = CompactIntervalJob::new(oracle.context, interval, run(&oracle, a, &ids), run(&oracle, b, &ids),
            roots, &directory, &mut |i| seed(i, false)).unwrap();
        while !job.complete() {
            job.advance(&source, &directory, 1).unwrap();
            if appended < oracle.events.len() {
                let event = oracle.events[appended]; source.push(event).unwrap(); directory.append(event.key, appended).unwrap(); appended += 1;
            }
        }
        assert_eq!(job.root(), Some(oracle.root(interval))); job.finish().unwrap();
    }
    let oracle = Oracle::new(3, 2, events(0, 16), false); let (events, directory, ids) = source(&oracle.events);
    let interval = Interval { start: 0, height: 4 }; let (a, b) = interval.children().unwrap(); let roots = [oracle.root(a), oracle.root(b)];
    let original = run(&oracle, a, &ids); let right = run(&oracle, b, &ids);
    let mut rejected = 0;
    for kind in 0..6 {
        let mut left = original.clone();
        match kind {
            0 => left.swap(0, 1), 1 => { left.pop(); }, 2 => left[1] = left[0],
            3 => left[0].group.count = 0, 4 => left[0].group.first = 100, _ => left[0].posting = usize::MAX,
        }
        match CompactIntervalJob::new(oracle.context, interval, left, right.clone(), roots, &directory, &mut |i| seed(i, false)) {
            Err(_) => rejected += 1,
            Ok(mut job) => {
                loop {
                    if job.advance(&events, &directory, 1).is_err() { break; }
                    assert!(!job.complete(), "accepted malformed child {kind}"); assert!(job.root().is_none());
                }
                assert!(job.root().is_none()); assert_eq!(job.stage(), CompactIntervalStage::Failed);
                assert_eq!(job.advance(&events, &directory, 0), Err(ArchiveError::Failed));
                assert!(matches!(job.finish(), Err(ArchiveError::Failed))); rejected += 1;
            }
        }
    }
    assert_eq!(rejected, 6);
    assert!(CompactIntervalJob::new(oracle.context, interval, Vec::new(), right.clone(), roots, &directory, &mut |i| seed(i, false)).is_err());
    assert!(CompactIntervalJob::new(oracle.context, Interval { start: 1, height: 4 }, original.clone(), right.clone(), roots, &directory, &mut |i| seed(i, false)).is_err());
    let job = CompactIntervalJob::new(oracle.context, interval, original, right, roots, &directory, &mut |i| seed(i, false)).unwrap();
    assert!(matches!(job.finish(), Err(ArchiveError::Invariant)));
}
