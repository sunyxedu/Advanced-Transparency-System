use super::*;
use crate::{PerfectAnswer, PerfectAuditError, PerfectSlotRoot, ScheduledPerfectAudit, SmallCatalogEntry, WideCounterRootBuilder,
    verify_scheduled_perfect_history, verify_scheduled_perfect_summary, verify_scheduled_perfect_latest,
    verify_scheduled_perfect_suffix_absence, verify_scheduled_perfect_source, verify_scheduled_perfect_extension};
use crate::perfect_oracle::{Oracle, digest, events, key};
use std::collections::{BTreeMap, BTreeSet};

fn fixture(limit: u8, bits: u16, pattern: usize, length: usize) -> (ScheduledPerfectContext, Oracle) {
    let context = ScheduledPerfectContext::new([25; 32], limit, bits).unwrap();
    let mut bytes = b"ats-perfect/scheduled-profile/v1\0".to_vec(); bytes.extend([25; 32]); bytes.extend(bits.to_be_bytes());
    let reference = Oracle::for_log(digest(&bytes), limit, events(pattern, length)); assert_eq!(reference.context, context.perfect());
    (context, reference)
}
fn seed(interval: Interval, attempt: usize) -> Option<Hash> {
    let mut bytes = b"perfect-protocol-fixture/".to_vec();
    for n in [interval.start, interval.height as usize, attempt] { bytes.extend((n as u64).to_be_bytes()); } Some(digest(&bytes))
}
fn ready(interval: Interval, count: usize) -> bool {
    let m = 1u128 << interval.height; interval.start as u128 + m + if interval.height == 0 { 0 } else { m } <= count as u128
}
fn reduce(input: impl IntoIterator<Item = Interval>, count: usize) -> Vec<Interval> {
    let mut stack = Vec::<Interval>::new();
    for interval in input {
        stack.push(interval);
        while stack.len() >= 2 {
            let n = stack.len(); let a = stack[n - 2]; let b = stack[n - 1];
            let m = 1u128 << a.height;
            if a.height != b.height || a.start as u128 % (2 * m) != 0 || a.start as u128 + m != b.start as u128 { break; }
            let parent = Interval { start: a.start, height: a.height + 1 };
            if !ready(parent, count) { break; } stack.truncate(n - 2); stack.push(parent);
        }
    } stack
}
fn literal_checkpoint(reference: &Oracle, count: usize, cover: &[Interval]) -> Checkpoint {
    let binding = reference.context.chronology().binding(); let mut bytes = b"ats-counter/peak-empty/v1\0".to_vec(); bytes.extend(binding);
    let mut folded = digest(&bytes);
    for &interval in cover {
        let mut bytes = b"ats-counter/peak-fold/v1\0".to_vec(); bytes.extend(binding);
        bytes.extend((interval.start as u64).to_be_bytes()); bytes.extend((interval.height as u64).to_be_bytes());
        bytes.extend(folded); bytes.extend(reference.root(interval)); folded = digest(&bytes);
    }
    let mut bytes = b"ats-counter/checkpoint/v2\0".to_vec(); bytes.extend(binding); bytes.extend((count as u64).to_be_bytes()); bytes.extend(folded);
    Checkpoint { count, root: digest(&bytes) }
}
fn release(reference: &Oracle, count: usize) -> Option<PerfectSeedRelease> {
    let mut found = None;
    for height in 2..usize::BITS {
        let m = 1u128 << height; let Some(end) = (count as u128).checked_sub(3 * m / 4) else { continue; };
        if end < m || end % m != 0 || end + m > usize::MAX as u128 { continue; }
        let interval = Interval { start: (end - m) as usize, height };
        assert!(found.is_none()); found = Some(PerfectSeedRelease { interval, seed: reference.node(interval).header.map(|h| h.slots.seed) });
    } found
}
fn append(archive: &mut ScheduledPerfectArchive, audit: &mut ScheduledPerfectAudit, reference: &Oracle,
    cover: &mut Vec<Interval>, transcripts: &mut Vec<Option<PerfectSeedRelease>>) -> Checkpoint
{
    let count = archive.len() + 1; let old_work = archive.perfect_work(); let before_hashes = archive.index_hashes(); let before_audit = audit.index_hashes();
    let before: BTreeMap<_, _> = archive.levels.iter().filter_map(|l| l.active.as_ref()).map(|j| ((j.interval().start, j.interval().height), j.work())).collect();
    let context = archive.context;
    let work = archive.append(reference.events[count - 1], |interval, attempt| {
        let m = 1u128 << interval.height; let end = interval.start as u128 + m;
        assert!(end + m / 2 < count as u128 && count as u128 <= end + 3 * m / 4);
        assert!(attempt < archive_cap(context, interval)); seed(interval, attempt)
    }).unwrap();
    assert_eq!(work.disclosure, release(reference, count)); assert_eq!(archive.seed_transcript(count).unwrap(), work.disclosure);
    transcripts.push(work.disclosure);
    for (old, &disclosure) in transcripts.iter().enumerate().skip(if count <= 65 { 0 } else { count - 4 }) {
        assert_eq!(archive.seed_transcript(old).unwrap(), disclosure);
    }
    let heights = count.ilog2() as usize + 1; let w = work.scheduler;
    assert_eq!(w.count, count); assert_eq!(w.height_visits, heights); assert!(w.job_steps as u128 <= w.job_step_limit);
    assert_eq!(w.job_step_limit, archive.context.producer_step_limit(count));
    assert_eq!(archive.index_hashes() - before_hashes, 1 + w.job_hashes + w.publication_hashes);
    assert_eq!(work.source_run_allocations, 1); assert!(work.publication_root_reads <= 3 * heights);
    assert!(w.storage_descriptors_at_growth <= 24 * (heights + 1)); assert!(w.level_items_at_growth <= heights);
    let all = archive.perfect_work(); let scheduler = archive.work();
    assert!(all.interval_prepare_steps - old_work.interval_prepare_steps <= context.prepare_step_limit(count));
    assert!(all.interval_finalize_steps - old_work.interval_finalize_steps <= 1024 * heights);
    assert_eq!(all.interval_prepare_steps + all.interval_finalize_steps, scheduler.job_steps);
    assert_eq!(all.interval_allocations, scheduler.job_allocations);
    assert_eq!(all.index_hashes(), scheduler.job_hashes + count + all.publication_hashes);
    assert_eq!(all.source_hashes, count); assert_eq!(all.single_nodes + all.pair_nodes + all.small_nodes + all.large_nodes, scheduler.jobs_completed);
    assert!(scheduler.peak_queue_len <= 4 && scheduler.peak_live_jobs <= heights);
    assert_eq!(archive.live_jobs, archive.levels.iter().filter(|l| l.active.is_some()).count());
    let mut preparation_pending = false;
    for job in archive.levels.iter().filter_map(|l| l.active.as_ref()) {
        let interval = job.interval(); let m = 1usize << interval.height; let end = interval.end().unwrap();
        assert!(end + m > count); let p = job.work();
        if count <= end + 3 * m / 4 {
            assert_eq!(p.interval_finalize_steps, 0); assert_eq!(p.orientation_assignments, 0);
            let old = before.get(&(interval.start, interval.height)).map_or(0, |w| w.interval_prepare_steps);
            if preparation_pending { assert_eq!(p.interval_prepare_steps, old); }
            if !job.prepared() {
                preparation_pending = true;
                assert_eq!(all.interval_prepare_steps - old_work.interval_prepare_steps, context.prepare_step_limit(count));
            }
        }
        else if let Some(old) = before.get(&(interval.start, interval.height)) { assert_eq!(p.interval_prepare_steps, old.interval_prepare_steps); }
    }
    *cover = reduce(cover.iter().copied().chain([Interval { start: count - 1, height: 0 }]), count);
    assert_eq!(*cover, archive.context.cover(count)); let cp = literal_checkpoint(reference, count, cover);
    assert_eq!(archive.checkpoint(count).unwrap(), cp);
    for &interval in cover.iter() { assert_eq!(archive.core.root(interval, &mut PerfectQueryWork::default()).unwrap(), reference.root(interval)); }
    let aw = audit.append(reference.events[count - 1], work.disclosure, cp).unwrap(); let w = aw.scheduler;
    assert_eq!(audit.checkpoint().unwrap(), cp); assert_eq!(audit.len(), count); assert!(!audit.is_failed());
    assert_eq!(w.height_visits, heights); assert!(w.job_steps as u128 <= w.job_step_limit); assert_eq!(w.job_step_limit, archive.context.audit_step_limit(count));
    assert_eq!(audit.index_hashes() - before_audit, 1 + w.job_hashes + w.publication_hashes);
    assert!(aw.publication_root_reads <= 3 * heights && w.level_items_at_growth <= heights);
    let a = audit.audit_work(); let sw = audit.work(); assert!(sw.peak_queue_len <= 4 && sw.peak_live_jobs <= heights);
    assert_eq!(a.interval_prepare_steps + a.interval_finalize_steps, sw.job_steps); assert_eq!(a.interval_allocations, sw.job_allocations);
    assert_eq!(a.index_hashes(), sw.job_hashes + a.source_hashes + a.publication_hashes);
    assert_eq!(a.source_run_allocations, count);
    assert_eq!(a.single_nodes + a.pair_nodes + a.small_nodes + a.large_nodes, sw.jobs_completed);
    assert_eq!(audit.publication_work(), archive.publication_work());
    assert!(archive.publication_work().fold_hashes <= 12 * count); assert!(archive.publication_work().hashes() <= 13 * count + 2);
    cp
}
fn archive_cap(context: ScheduledPerfectContext, interval: Interval) -> usize {
    usize::from(context.failure_bits()) + 2 * (interval.end().unwrap().ilog2() as usize + 1) + 2
}
fn memory(archive: &ScheduledPerfectArchive, audit: &ScheduledPerfectAudit, reference: &Oracle) {
    let n = archive.len(); let heights = (usize::BITS - n.leading_zeros()) as usize;
    let d = reference.events[..n].iter().map(|e| e.key).collect::<BTreeSet<_>>().len();
    let sum: usize = (0..heights).map(|h| d.min(1 << h)).sum();
    let p = archive.memory(); assert_eq!(p.pending_jobs, archive.live_jobs);
    assert_eq!(p.levels, archive.levels.capacity() * std::mem::size_of::<Level>());
    assert_eq!(p.queued_runs, archive.levels.iter().map(|l| l.ready.heap_bytes()).sum());
    assert_eq!(p.active_jobs, archive.levels.iter().filter_map(|l| l.active.as_ref()).map(PerfectIntervalJob::heap_bytes).sum());
    assert_eq!(p.archive.frontier_entries, 0); assert_eq!(p.archive.published_events, n); assert_eq!(p.archive.retained_events, n);
    let a = audit.memory(); assert_eq!(a.heights, heights); assert!(a.recent_roots <= 4 * heights && a.pending_disclosures <= 1);
    assert!(a.pending_jobs <= heights && a.queued_runs <= 4 * heights);
    assert!(a.live_entries <= 8 * sum && a.entry_capacity <= 14 * sum);
    // Graphs/rows scale with distinct counts, and simultaneous counter stacks
    // require their own sum-of-heights allowance. This is not an RSS bound.
    assert!(a.queued_entries + a.active_jobs <= 16 * sum * std::mem::size_of::<SmallCatalogEntry>()
        + 2 * (heights + 1) * (heights + 1) * std::mem::size_of::<WideCounterRootBuilder>());
}

#[test]
fn scheduled_perfect_original_queries_releases_and_audit_match_source_oracles() {
    let (mut checkpoints, mut queries, mut suffixes, mut sources, mut extensions, mut pending) = (0, 0, 0, 0, 0, 0);
    for (limit, bits) in [(2, 1), (3, 32), (4, 128)] { for pattern in 0..9 {
        let (context, reference) = fixture(limit, bits, pattern, 65); let mut archive = ScheduledPerfectArchive::new(context);
        let mut audit = ScheduledPerfectAudit::new(context); let mut cover = Vec::new(); let mut transcripts = vec![None];
        assert!(archive.is_empty() && audit.is_empty()); assert_eq!(archive.index_hashes(), 2); assert_eq!(audit.index_hashes(), 2);
        let mut checkpoints_at = vec![literal_checkpoint(&reference, 0, &[])];
        assert_eq!(archive.checkpoint(0).unwrap(), checkpoints_at[0]); assert_eq!(audit.checkpoint().unwrap(), checkpoints_at[0]); checkpoints += 1;
        let mut saved = Vec::new();
        for count in 1..=65 {
            checkpoints_at.push(append(&mut archive, &mut audit, &reference, &mut cover, &mut transcripts));
            checkpoints += 1; pending += archive.live_jobs + audit.memory().pending_jobs; memory(&archive, &audit, &reference);
            if [1, 7, 8, 17, 33, 56, 57, 65].contains(&count) {
                saved.push((count, archive.prove_history(count, &key(0)).unwrap().0, archive.prove_summary(count, &key(1)).unwrap().0));
            }
        }
        for count in 0..=65 {
            let cp = archive.checkpoint(count).unwrap(); assert_eq!(cp, checkpoints_at[count]); assert_eq!(archive.seed_transcript(count).unwrap(), transcripts[count]);
            for q in [0, 1, 3, 6, 100, 999] {
                let k = key(q); let expected = reference.history(0, count, k); let (proof, work) = archive.prove_history(count, &k).unwrap();
                assert_eq!(verify_scheduled_perfect_history(context, cp, &k, &proof), Some(expected.clone())); assert_eq!(work.output, expected.len());
                assert!(work.maximum_position_search <= count && work.maximum_batch_search <= count);
                let (summary, work) = archive.prove_summary(count, &k).unwrap();
                assert_eq!(verify_scheduled_perfect_summary(context, cp, &k, &summary), Some(PerfectAnswer { count: expected.len(), latest: expected.last().copied() }));
                assert_eq!(verify_scheduled_perfect_latest(context, cp, &k, &summary), Some(expected.last().copied())); assert_eq!(work.output, 0);
                assert!(work.maximum_position_search <= count && work.maximum_batch_search <= count);
                for start in [0, count / 2, count, count + 1] {
                    let absent = start <= count && expected.last().is_none_or(|last| last.position < start);
                    assert_eq!(verify_scheduled_perfect_suffix_absence(context, cp, &k, start, &summary), absent);
                    assert_eq!(archive.prove_suffix_absence(count, &k, start).is_ok(), absent); suffixes += 1;
                } queries += 1;
            }
            if [1, 7, 8, 17, 33, 65].contains(&count) { for position in 0..count {
                let proof = archive.prove_source(count, position).unwrap().0;
                assert_eq!(verify_scheduled_perfect_source(context, cp, position, &proof), Some(reference.events[position])); sources += 1;
            } }
            for new in BTreeSet::from([count, (count + 65) / 2, 65]) {
                let proof = archive.prove_extension(count, new).unwrap().0;
                assert!(verify_scheduled_perfect_extension(context, cp, checkpoints_at[new], &proof)); extensions += 1;
            }
        }
        for (count, history, summary) in saved {
            assert_eq!(archive.prove_history(count, &key(0)).unwrap().0, history);
            assert_eq!(archive.prove_summary(count, &key(1)).unwrap().0, summary);
        }
    } }
    assert_eq!((checkpoints, queries, suffixes, sources, extensions), (1782, 10692, 42768, 3537, 5265)); assert!(pending > 0);
}

#[test]
fn scheduled_perfect_windows_unique_disclosures_and_native_limits_match_integer_geometry() {
    let mut intervals = 0; let mut observations = 0;
    for bits in [1, 128, u16::MAX] {
        let context = ScheduledPerfectContext::new([25; 32], 4, bits).unwrap();
        let (mut starts, mut seeds, mut audits) = (BTreeMap::<usize, Vec<Interval>>::new(), BTreeMap::<usize, Vec<Interval>>::new(), BTreeMap::<usize, Vec<Interval>>::new());
        for height in 1..=12 {
            let m = 1usize << height;
            for end in (m..=4097).step_by(m) {
                let i = Interval { start: end - m, height }; let w = context.window(i).unwrap();
                let p = end + m / 2 + 1; let a = if m == 2 { end + 2 } else { end + 3 * m / 4 + 1 };
                assert_eq!((w.producer_start, w.finalize_start, w.deadline), (p, a, end + m));
                assert_eq!(w.trial_limit, usize::from(bits) + 2 * (end.ilog2() as usize + 1) + 2);
                starts.entry(p).or_default().push(i); audits.entry(a).or_default().push(i);
                if m > 2 {
                    let at = end + 3 * m / 4; assert_eq!(w.disclosure, Some(at)); seeds.entry(at).or_default().push(i);
                    assert_eq!(w.solo_prepare_quota as u128 * (m / 4) as u128, (32 * w.trial_limit as u128 + 4) * m as u128);
                    assert_eq!(w.finalize_quota * (m / 4), 256 * m); assert_eq!(w.audit_quota * (m / 4), 80 * m);
                } else { assert_eq!(w.disclosure, None); assert_eq!((w.solo_prepare_quota, w.finalize_quota, w.audit_quota), (4, 2, 6)); }
                intervals += 1;
            }
        }
        let mut cover = Vec::new();
        for count in 0..=4097usize {
            let expected = seeds.get(&count).cloned().unwrap_or_default(); assert!(expected.len() <= 1);
            assert_eq!(context.disclosure(count), expected.first().copied());
            let actual: Vec<_> = (1..=12).filter_map(|h| context.producer_release(count, h)).collect();
            assert_eq!(actual, starts.get(&count).cloned().unwrap_or_default()); assert!(actual.len() <= 1);
            let actual: Vec<_> = (1..=12).filter_map(|h| context.audit_release(count, h)).collect();
            assert_eq!(actual, audits.get(&count).cloned().unwrap_or_default()); assert!(actual.len() <= 2);
            if count > 0 { cover = reduce(cover.into_iter().chain([Interval { start: count - 1, height: 0 }]), count); }
            if count <= 513 { assert_eq!(cover, reduce((0..count).map(|start| Interval { start, height: 0 }), count)); }
            assert_eq!(cover, context.cover(count)); let mut widths = [0usize; usize::BITS as usize];
            for i in &cover { widths[i.height as usize] += 1; } assert!(widths.into_iter().all(|n| n <= 3));
            observations += 1;
        }
        for height in 1..usize::BITS {
            let m = 1u128 << height;
            for end in [m, (usize::MAX as u128 / m) * m] {
                let i = Interval { start: (end - m) as usize, height }; let w = context.window(i);
                assert_eq!(w.is_some(), end + m <= usize::MAX as u128);
                if let Some(w) = w {
                    assert_eq!(w.deadline as u128, end + m); assert_eq!(context.producer_release(w.producer_start, height), Some(i));
                    assert_eq!(context.audit_release(w.finalize_start, height), Some(i));
                    if let Some(at) = w.disclosure { assert_eq!(context.disclosure(at), Some(i)); }
                }
            }
        }
        for i in [Interval { start: 0, height: 0 }, Interval { start: 1, height: 1 }, Interval { start: 0, height: usize::BITS }] {
            assert_eq!(context.window(i), None);
        }
        assert_eq!(context.prepare_step_limit(0), 0); assert_eq!(context.producer_step_limit(0), 0);
        for count in [1, 2, 3, 4096, usize::MAX] {
            let h = (usize::BITS - count.leading_zeros()) as usize;
            assert_eq!(context.prepare_step_limit(count), 128 * usize::from(bits) + 528 * h + 260);
            assert_eq!(context.producer_step_limit(count), (128 * usize::from(bits) + 1552 * h + 260) as u128);
        }
        assert!(context.audit_step_limit(usize::MAX) < u128::MAX);
    }
    assert_eq!((intervals, observations), (12285, 12294));
    assert!(ScheduledPerfectContext::new([25; 32], 4, 0).is_none());
    for limit in [0, 1, 5, 255] { assert!(ScheduledPerfectContext::new([25; 32], limit, 1).is_none()); }
}

#[test]
fn scheduled_perfect_large_overlapping_jobs_preserve_historical_queries_and_capacity_bounds() {
    let (mut checkpoints, mut boundaries, mut queries, mut replaying, mut waiting, mut preempted) = (0, 0, 0, 0, 0, 0);
    for pattern in [0, 1, 2, 4, 7, 8] {
        let (context, reference) = fixture(4, 1, pattern, 4099); let mut archive = ScheduledPerfectArchive::new(context);
        let mut audit = ScheduledPerfectAudit::new(context); let mut cover = Vec::new(); let mut transcripts = vec![None]; let mut saved = Vec::new();
        for count in 1..=4099 {
            let cp = append(&mut archive, &mut audit, &reference, &mut cover, &mut transcripts); checkpoints += 1;
            replaying += audit.memory().pending_jobs; waiting += audit.memory().pending_disclosures;
            preempted += archive.levels.iter().filter_map(|l| l.active.as_ref()).filter(|job| {
                count <= context.window(job.interval()).unwrap().disclosure.unwrap_or(0) && !job.prepared()
            }).count();
            if [1, 63, 64, 65, 127, 128, 1023, 1024, 2047, 2048, 4095, 4096, 4099].contains(&count) {
                memory(&archive, &audit, &reference); boundaries += 1;
                for q in [0, 1, 6, 100, 99999] {
                    let k = key(q); let expected = reference.history(0, count, k); let history = archive.prove_history(count, &k).unwrap().0;
                    let summary = archive.prove_summary(count, &k).unwrap().0;
                    assert_eq!(verify_scheduled_perfect_history(context, cp, &k, &history), Some(expected.clone()));
                    assert_eq!(verify_scheduled_perfect_latest(context, cp, &k, &summary), Some(expected.last().copied()));
                    saved.push((count, k, history, summary)); queries += 1;
                }
            }
        }
        for (count, k, history, summary) in saved {
            assert_eq!(archive.prove_history(count, &k).unwrap().0, history); assert_eq!(archive.prove_summary(count, &k).unwrap().0, summary);
            let cp = archive.checkpoint(count).unwrap(); assert_eq!(verify_scheduled_perfect_history(context, cp, &k, &history), Some(reference.history(0, count, k)));
            let p = archive.prove_extension(count, 4099).unwrap().0;
            assert!(verify_scheduled_perfect_extension(context, cp, archive.checkpoint(4099).unwrap(), &p));
        }
        for (count, &disclosure) in transcripts.iter().enumerate() { assert_eq!(archive.seed_transcript(count).unwrap(), disclosure); }
    }
    assert_eq!((checkpoints, boundaries, queries), (24594, 78, 390)); assert!(replaying > 0 && waiting > 0 && preempted > 0);
}

#[test]
fn scheduled_perfect_reduced_search_service_rejects_at_deadline_and_keeps_old_evidence() {
    let (context, reference) = fixture(4, 1, 0, 32);
    for (first, last, allowance, target) in [
        (4, 4, 0, Interval { start: 0, height: 1 }), (4, 4, 3, Interval { start: 0, height: 1 }),
        (7, 7, 0, Interval { start: 0, height: 2 }), (7, 7, 5, Interval { start: 0, height: 2 }),
        (13, 14, 5, Interval { start: 0, height: 3 }), (13, 14, 16, Interval { start: 0, height: 3 }),
    ] {
        let mut archive = ScheduledPerfectArchive::new(context); let mut saved = Vec::new();
        for count in 1..=last {
            let old = archive.perfect_work(); let limit = if count >= first { allowance } else { usize::MAX };
            let result = archive.append_budgeted(reference.events[count - 1], seed, limit);
            let actual = archive.perfect_work();
            assert!(actual.interval_prepare_steps - old.interval_prepare_steps <= limit.min(context.prepare_step_limit(count)));
            if count == last {
                assert_eq!(result, Err(PerfectArchiveError::PreparationDeadline(target)));
                assert!(archive.is_failed()); assert_eq!(archive.len(), count - 1);
                assert_eq!(archive.memory().archive.retained_events, count);
                let job = archive.levels[target.height as usize].active.as_ref().unwrap();
                assert!(!job.prepared()); assert!(job.work().seed_requests < archive_cap(context, target));
                if allowance == 16 { assert_eq!(job.work().seed_requests, 1); assert!(job.work().slot_graph_steps > 0); }
            } else {
                result.unwrap(); saved.push((count, archive.checkpoint(count).unwrap(), archive.seed_transcript(count).unwrap(),
                    archive.prove_history(count, &key(0)).unwrap().0, archive.prove_summary(count, &key(0)).unwrap().0));
            }
        }
        let work = archive.perfect_work(); let scheduler = archive.work();
        assert_eq!(work.interval_prepare_steps + work.interval_finalize_steps, scheduler.job_steps);
        assert_eq!(work.index_hashes(), scheduler.job_hashes + work.source_hashes + work.publication_hashes);
        assert_eq!(work.interval_allocations, scheduler.job_allocations);
        for (count, cp, transcript, history, summary) in saved {
            assert_eq!(archive.checkpoint(count).unwrap(), cp); assert_eq!(archive.seed_transcript(count).unwrap(), transcript);
            assert_eq!(archive.prove_history(count, &key(0)).unwrap().0, history);
            assert_eq!(archive.prove_summary(count, &key(0)).unwrap().0, summary);
            assert_eq!(verify_scheduled_perfect_history(context, cp, &key(0), &history), Some(reference.history(0, count, key(0))));
        }
        assert!(archive.checkpoint(last).is_err()); assert!(archive.seed_transcript(last).is_err());
        assert!(archive.prove_history(last, &key(0)).is_err()); assert!(archive.prove_summary(last, &key(0)).is_err());
        assert!(archive.prove_source(last, last - 1).is_err()); assert!(archive.prove_extension(last - 1, last).is_err());
        let before = (archive.perfect_work(), archive.work(), archive.memory());
        assert_eq!(archive.append(reference.events[last], |_, _| panic!("failed archive called sampler")), Err(PerfectArchiveError::Failed));
        assert_eq!((archive.perfect_work(), archive.work(), archive.memory()), before);
    }
}

#[test]
fn scheduled_perfect_failed_search_preserves_old_queries_disclosures_and_partial_work() {
    let (context, reference) = fixture(4, 1, 0, 65); let target = Interval { start: 0, height: 4 };
    let input: Vec<_> = reference.node(target).entries.iter().map(|e| (e.key, e.group.count)).collect();
    let bad = (0..1024).map(|i| key(9000 + i)).find(|&s| PerfectSlotRoot::attempt(&input, s).unwrap().0.is_none()).unwrap();
    for mode in 0..3 {
        let mut archive = ScheduledPerfectArchive::new(context); let mut calls = 0; let mut saved = Vec::new();
        let mut stopped = None;
        for count in 1..=65 {
            let before_steps = archive.work().job_steps;
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| archive.append(reference.events[count - 1], |i, a| {
                if i != target { return seed(i, a); } calls += 1;
                match mode { 0 => None, 1 => Some(bad), _ => panic!("scheduled sampler interruption") }
            })));
            if matches!(result, Ok(Ok(_))) {
                saved.push((count, archive.checkpoint(count).unwrap(), archive.seed_transcript(count).unwrap(), archive.prove_summary(count, &key(0)).unwrap().0));
            } else {
                if mode == 2 { assert!(result.is_err()); }
                else { assert_eq!(result.unwrap(), Err(if mode == 0 { PerfectArchiveError::SeedUnavailable } else { PerfectArchiveError::TrialLimit })); }
                assert!(archive.work().job_steps - before_steps <= context.producer_step_limit(count) as usize); stopped = Some(count); break;
            }
        }
        let stopped = stopped.unwrap(); assert!(archive.is_failed()); assert_eq!(archive.len(), stopped - 1);
        assert_eq!(archive.memory().archive.retained_events, stopped); assert!(archive.checkpoint(stopped).is_err());
        assert!(archive.prove_history(stopped, &key(0)).is_err()); assert!(archive.prove_summary(stopped, &key(0)).is_err());
        assert!(archive.prove_source(stopped, stopped - 1).is_err()); assert!(archive.prove_source(stopped - 1, stopped - 1).is_err());
        assert!(archive.prove_extension(stopped - 1, stopped).is_err()); assert!(archive.seed_transcript(stopped).is_err());
        assert_eq!(calls, if mode == 1 { archive_cap(context, target) } else { 1 });
        let w = archive.perfect_work(); assert_eq!(w.interval_prepare_steps + w.interval_finalize_steps, archive.work().job_steps);
        assert_eq!(w.interval_allocations, archive.work().job_allocations);
        assert_eq!(w.index_hashes(), archive.work().job_hashes + w.source_hashes + w.publication_hashes);
        assert_eq!(archive.levels[target.height as usize].active.as_ref().unwrap().work().seed_requests, calls);
        let prior = (archive.work(), archive.perfect_work(), archive.memory());
        assert_eq!(archive.append(reference.events[stopped - 1], |_, _| panic!()), Err(PerfectArchiveError::Failed));
        assert_eq!((archive.work(), archive.perfect_work(), archive.memory()), prior);
        for (count, cp, disclosure, summary) in saved {
            assert_eq!(archive.checkpoint(count).unwrap(), cp); assert_eq!(archive.seed_transcript(count).unwrap(), disclosure);
            assert_eq!(archive.prove_summary(count, &key(0)).unwrap().0, summary);
            assert_eq!(verify_scheduled_perfect_latest(context, cp, &key(0), &summary), Some(reference.history(0, count, key(0)).last().copied()));
        }
    }
}

#[test]
fn scheduled_perfect_audit_rejects_disclosure_source_profile_and_false_endpoint_changes() {
    let (context, reference) = fixture(4, 1, 0, 65); let mut producer = ScheduledPerfectArchive::new(context);
    let mut cps = vec![producer.checkpoint(0).unwrap()]; let mut releases = vec![None];
    for &event in &reference.events { releases.push(producer.append(event, seed).unwrap().disclosure); cps.push(producer.checkpoint(producer.len()).unwrap()); }
    let interval = Interval { start: 0, height: 3 }; let input: Vec<_> = reference.node(interval).entries.iter().map(|e| (e.key, e.group.count)).collect();
    let bad = (0..1024).map(|i| key(10000 + i)).find(|&s| PerfectSlotRoot::attempt(&input, s).unwrap().0.is_none()).unwrap();
    let alternate = (0..1024).map(|i| key(20000 + i)).find(|&s| PerfectSlotRoot::attempt(&input, s).unwrap().0.is_some()).unwrap();
    assert_ne!(alternate, reference.node(interval).header.unwrap().slots.seed);
    for mode in 0..12 {
        let (at, stop, error) = match mode {
            0 => (1, 1, PerfectAuditError::DisclosureMismatch), 1..=3 => (7, 7, PerfectAuditError::DisclosureMismatch),
            4 => (14, 15, PerfectAuditError::MissingSeed), 5 => (14, 15, PerfectAuditError::CyclicSeed),
            6 => (14, 16, PerfectAuditError::CheckpointMismatch), 7 => (7, 8, PerfectAuditError::ExtraSeed),
            8 | 9 => (13, 13, PerfectAuditError::CheckpointMismatch), 10 => (5, 5, PerfectAuditError::CheckpointMismatch),
            _ => (6, 6, PerfectAuditError::CheckpointMismatch),
        };
        let mut audit = ScheduledPerfectAudit::new(context); let mut rejected = None;
        for count in 1..=65 {
            let mut event = reference.events[count - 1]; let mut cp = cps[count]; let mut disclosure = releases[count];
            if count == at { match mode {
                0 => disclosure = releases[7], 1 => disclosure = None,
                2 => disclosure.as_mut().unwrap().interval.start += 4, 3 => disclosure = releases[14],
                4 => disclosure.as_mut().unwrap().seed = None, 5 => disclosure.as_mut().unwrap().seed = Some(bad),
                6 => disclosure.as_mut().unwrap().seed = Some(alternate), 7 => disclosure.as_mut().unwrap().seed = Some([0; 32]),
                8 => event.key = key(100000), 9 => event.record[0] ^= 1, 10 => cp.count += 1, _ => cp.root[0] ^= 1,
            } }
            if let Err(actual) = audit.append(event, disclosure, cp) { assert_eq!(actual, error); rejected = Some(count); break; }
        }
        assert_eq!(rejected, Some(stop)); assert_eq!(audit.len(), stop - 1); assert!(audit.is_failed());
        assert_eq!(audit.checkpoint(), Err(PerfectAuditError::Failed)); let a = audit.audit_work(); let w = audit.work();
        assert_eq!(a.interval_prepare_steps + a.interval_finalize_steps, w.job_steps); assert_eq!(a.interval_allocations, w.job_allocations);
        assert_eq!(a.index_hashes(), w.job_hashes + a.source_hashes + a.publication_hashes);
        let failed = (audit.work(), audit.audit_work(), audit.memory());
        assert_eq!(audit.append(reference.events[stop - 1], releases[stop], cps[stop]), Err(PerfectAuditError::Failed));
        assert_eq!((audit.work(), audit.audit_work(), audit.memory()), failed);
    }
    for wrong in [ScheduledPerfectContext::new([26; 32], 4, 1).unwrap(), ScheduledPerfectContext::new([25; 32], 3, 1).unwrap(),
        ScheduledPerfectContext::new([25; 32], 4, 2).unwrap()] {
        let mut audit = ScheduledPerfectAudit::new(wrong);
        assert_eq!(audit.append(reference.events[0], None, cps[1]), Err(PerfectAuditError::CheckpointMismatch));
    }
    // Audit checks the actual semantic root, not the fixture's first success.
    let mut producer = ScheduledPerfectArchive::new(context); let mut audit = ScheduledPerfectAudit::new(context); let mut changed = false;
    for (i, &event) in reference.events.iter().enumerate() {
        let release = producer.append(event, |node, trial| if node == interval { Some(alternate) } else { seed(node, trial) }).unwrap().disclosure;
        let cp = producer.checkpoint(i + 1).unwrap(); audit.append(event, release, cp).unwrap(); changed |= cp != cps[i + 1];
        if [16, 33, 65].contains(&(i + 1)) {
            let proof = producer.prove_history(i + 1, &key(0)).unwrap().0;
            assert_eq!(verify_scheduled_perfect_history(context, audit.checkpoint().unwrap(), &key(0), &proof), Some(reference.history(0, i + 1, key(0))));
        }
    }
    assert!(changed);
}

#[test]
fn scheduled_perfect_detached_proofs_bind_original_count_profile_paths_and_cover() {
    let (context, reference) = fixture(4, 1, 4, 65); let mut archive = ScheduledPerfectArchive::new(context);
    for &event in &reference.events { archive.append(event, seed).unwrap(); }
    let cp = archive.checkpoint(32).unwrap(); let new = archive.checkpoint(65).unwrap(); let k = key(0);
    let h = archive.prove_history(32, &k).unwrap().0; let s = archive.prove_summary(32, &k).unwrap().0;
    let source = archive.prove_source(32, 0).unwrap().0; let extension = archive.prove_extension(32, 65).unwrap().0;
    for wrong in [ScheduledPerfectContext::new([26; 32], 4, 1).unwrap(), ScheduledPerfectContext::new([25; 32], 3, 1).unwrap(),
        ScheduledPerfectContext::new([25; 32], 4, 2).unwrap()] {
        assert!(verify_scheduled_perfect_history(wrong, cp, &k, &h).is_none()); assert!(verify_scheduled_perfect_summary(wrong, cp, &k, &s).is_none());
        assert!(verify_scheduled_perfect_source(wrong, cp, 0, &source).is_none()); assert!(!verify_scheduled_perfect_extension(wrong, cp, new, &extension));
    }
    assert!(crate::verify_perfect_history(context.perfect(), cp, &k, &h).is_none());
    assert!(crate::verify_perfect_source(context.perfect(), cp, 0, &source).is_none());
    assert!(!crate::verify_perfect_extension(context.perfect(), cp, new, &extension));
    let mut wrong_cp = cp; wrong_cp.count += 1;
    assert!(verify_scheduled_perfect_history(context, wrong_cp, &k, &h).is_none());
    assert!(verify_scheduled_perfect_source(context, wrong_cp, 0, &source).is_none());
    assert!(!verify_scheduled_perfect_extension(context, wrong_cp, new, &extension));
    let mut extra = h.clone(); extra.roots.push(h.roots[0].clone()); assert!(verify_scheduled_perfect_history(context, cp, &k, &extra).is_none());
    let mut empty = s.clone(); empty.roots.clear(); assert!(verify_scheduled_perfect_summary(context, cp, &k, &empty).is_none());
    let mut changed_source = source.clone(); changed_source.event.record[0] ^= 1;
    assert!(verify_scheduled_perfect_source(context, cp, 0, &changed_source).is_none());
    let mut changed_path = source.clone(); changed_path.inclusion.path[0].sibling[0] ^= 1;
    assert!(verify_scheduled_perfect_source(context, cp, 0, &changed_path).is_none());
    assert!(verify_scheduled_perfect_source(context, cp, 32, &source).is_none());
    let mut short = extension.clone(); short.merge_labels.pop(); assert!(!verify_scheduled_perfect_extension(context, cp, new, &short));
    let mut changed = extension.clone(); changed.old_roots[0][0] ^= 1; assert!(!verify_scheduled_perfect_extension(context, cp, new, &changed));
    assert!(!verify_scheduled_perfect_extension(context, new, cp, &extension));
}
