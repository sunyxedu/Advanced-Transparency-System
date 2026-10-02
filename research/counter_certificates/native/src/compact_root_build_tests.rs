use super::*;
use crate::compact_oracle::{Oracle, events, seed};

fn expected_steps(d: usize, g: usize, interval: Interval, context: CompactContext) -> usize {
    if d == 1 { d + 2 }
    else if interval.height == 1 { d + 3 }
    else if d <= usize::from(context.small().max_keys()) { d + 4 }
    else {
        let r = context.buckets(d).unwrap(); let bits = (1usize << interval.height) + r + 1;
        2 * d + 2 * r + 4 * bits.div_ceil(256) + 10 + if g == 0 { 0 } else { 4 * g - 3 }
    }
}

#[test]
fn compact_root_jobs_match_independent_source_groups_roots_and_exact_paused_costs() {
    let mut cases = 0; let mut paused = [0; 17]; let mut forms = [0; 4]; let mut births = [0; 3];
    for (density, limit) in [(3, 2), (4, 4), (16, 2)] {
        for pattern in 0..9 {
            let oracle = Oracle::new(density, limit, events(pattern, 65), false);
            for (&(start, height), expected) in &oracle.nodes {
                if height == 0 { continue; }
                let interval = Interval { start, height }; let (a, b) = interval.children().unwrap();
                let roots = [oracle.root(a), oracle.root(b)];
                let left = &oracle.nodes[&(a.start, a.height)].entries;
                let right = &oracle.nodes[&(b.start, b.height)].entries;
                let d = expected.entries.len(); let g = expected.entries.iter().filter(|entry| entry.group.birth() == Some(interval)).count();
                for budget in [1, 7, usize::MAX] {
                    let mut samples = 0;
                    let mut job = CompactRootIntervalBuilder::new(oracle.context, interval, left.clone(), right.clone(), roots,
                        &mut |requested| { assert_eq!(requested, interval); samples += 1; seed(requested, false) }).unwrap();
                    assert_eq!(samples, usize::from(d > limit as usize)); assert!(job.work.seed_preview_reads <= 2 * (limit as usize + 1));
                    assert_eq!(job.work.job_steps, 0); assert_eq!(job.interval(), interval);
                    assert_eq!(job.seed(), (d > limit as usize).then(|| seed(interval, false)));
                    while !job.complete() {
                        if budget == 1 { paused[job.stage() as usize] += 1; }
                        let before = job.work(); assert!(job.root().is_none()); let before_stage = job.stage();
                        assert_eq!(job.advance(0), Ok(0)); assert_eq!(job.work(), before); assert_eq!(job.stage(), before_stage);
                        let used = job.advance(budget).unwrap(); assert!(used > 0 && used <= budget);
                        assert_eq!(job.work.job_steps - before.job_steps, used);
                        assert!(job.work.index_hashes() - before.index_hashes() <= used);
                        assert!(job.work.peak_job_bytes >= job.heap_bytes());
                        assert!(job.live_entries() <= 2 * (left.len() + right.len()));
                        assert!(job.entry_capacity() <= 2 * (left.len() + right.len()));
                    }
                    let work = job.work(); assert_eq!(job.root(), Some(expected.root));
                    assert_eq!(work.job_steps, expected_steps(d, g, interval, oracle.context));
                    assert!(work.job_steps as u128 <= COMPACT_INTERVAL_STEP_FACTOR as u128 * (1u128 << height));
                    assert_eq!((work.merged_keys, work.group_joins), (d, g)); assert_eq!(work.seed_requests, samples);
                    assert_eq!((work.counter_words, work.source_event_reads), (0, 0));
                    assert_eq!(job.heap_bytes(), job.entry_capacity() * std::mem::size_of::<SmallCatalogEntry>());
                    assert_eq!(job.advance(1), Ok(0)); assert_eq!(job.work(), work);
                    let result = job.finish().unwrap(); assert_eq!(result.entries, expected.entries); assert_eq!(result.root, expected.root); assert_eq!(result.work, work);
                    let form = if d == 1 { 0 } else if height == 1 { 1 } else if d <= limit as usize { 2 } else { 3 };
                    forms[form] += 1;
                    if form < 3 {
                        assert_eq!(work.job_allocations, 1); assert_eq!(work.index_hashes(), g + [0, 1, 2][form]);
                    } else {
                        births[g.min(2)] += 1; let header = expected.header.unwrap();
                        let r = header.counters.counters().unwrap(); let blocks = header.counters.bit_len.div_ceil(256);
                        assert_eq!(work.job_allocations, 3 + 2 * usize::from(g != 0));
                        assert_eq!((work.buckets, work.bucket_additions, work.counter_markers), (r, d, r + 1));
                        assert_eq!(work.counter_hashes, 2 * blocks - 1); assert_eq!(work.counter_sha256_compressions, (3 * blocks - 2) as u128);
                        let last_bits = header.counters.bit_len - (blocks - 1) * 256;
                        let leaf_bytes = (blocks - 1) * (b"ats-wide/leaf/v1\0".len() + 2 + 32) + b"ats-wide/leaf/v1\0".len() + 2 + 8 * last_bits.div_ceil(64);
                        assert_eq!(work.counter_hashed_bytes, (leaf_bytes + (blocks - 1) * (b"ats-wide/branch/v1\0".len() + 96)) as u128);
                        assert_eq!(work.batch_hashes, if g == 0 { 0 } else { 2 * g - 1 }); assert_eq!(work.large_birth_entries, g);
                        assert_eq!(work.index_hashes(), g + 2 + work.counter_hashes + work.batch_hashes);
                    }
                    cases += 1;
                }
            }
        }
    }
    assert_eq!(cases, 5103); assert!(paused[..15].iter().all(|&count| count != 0), "missing stage {paused:?}");
    assert!(forms.iter().all(|&count| count != 0)); assert!(births.iter().all(|&count| count != 0));
}

#[test]
fn compact_root_jobs_reject_bad_child_order_totals_geometry_and_incomplete_use() {
    let oracle = Oracle::new(3, 2, events(0, 16), false); let interval = Interval { start: 0, height: 4 };
    let (a, b) = interval.children().unwrap(); let roots = [oracle.root(a), oracle.root(b)];
    let left = oracle.nodes[&(a.start, a.height)].entries.clone(); let right = oracle.nodes[&(b.start, b.height)].entries.clone();
    assert!(CompactRootIntervalBuilder::new(oracle.context, Interval { start: 0, height: 0 }, left.clone(), right.clone(), roots,
        &mut |i| seed(i, false)).is_err());
    assert!(CompactRootIntervalBuilder::new(oracle.context, interval, vec![], right.clone(), roots, &mut |i| seed(i, false)).is_err());
    assert!(CompactRootIntervalBuilder::new(oracle.context, interval, left.clone(), right.clone(), roots, &mut |i| seed(i, false)).unwrap().finish().is_err());
    for variant in 0..6 {
        let mut broken = left.clone();
        match variant {
            0 => broken.swap(0, 1), 1 => { broken.pop(); }, 2 => broken[1] = broken[0],
            3 => broken[0].group.count = 0, 4 => broken[0].group.first = 100, _ => broken[0].group.count = 100,
        }
        let mut job = CompactRootIntervalBuilder::new(oracle.context, interval, broken, right.clone(), roots, &mut |i| seed(i, false)).unwrap();
        assert!(job.advance(usize::MAX).is_err()); assert_eq!(job.stage(), CompactRootStage::Failed); assert_eq!(job.root(), None);
        assert_eq!(job.advance(1), Err(ArchiveError::Failed)); assert_eq!(job.finish().err(), Some(ArchiveError::Failed));
    }
}
