use sha2::{Digest, Sha256};
use super::*;
use crate::{PositionedEvent, QueryProof, SemanticReplay, SummaryAnswer, scheduled_checkpoint,
    verify_scheduled_extension, verify_scheduled_history, verify_scheduled_interval,
    verify_scheduled_latest, verify_scheduled_source, verify_scheduled_suffix_absence, verify_scheduled_summary};

fn key(label: usize) -> Hash { Sha256::digest(label.to_be_bytes()).into() }
fn event(position: usize, label: usize) -> Event { Event { key: key(label), record: Sha256::digest(position.to_be_bytes()).into() } }
fn seed(interval: Interval, collide: bool) -> BucketSeed {
    if collide { return BucketSeed { coefficients: [0; 4], offset: 0 }; }
    let mut bytes = [0u8; 80];
    for part in 0..5 {
        let hash = Sha256::digest(format!("scheduled/{}/{}/{part}", interval.start, interval.height).as_bytes());
        bytes[part * 16..(part + 1) * 16].copy_from_slice(&hash[..16]);
    }
    BucketSeed::decode(bytes)
}

#[test]
fn scheduled_checkpoints_queries_and_work_match_full_replay_through_pending_jobs() {
    for base in [0, 1, 2, 4] {
        for pattern in 0..4 {
            let context = ScheduledContext::new([201; 32], base).unwrap();
            let mut archive = ScheduledArchive::new(context);
            let mut eager = EagerArchive::new(context.binding());
            let mut replay = SemanticReplay::new(context.binding());
            let mut events = Vec::new();
            let mut saved = Vec::new();
            let mut seeds_at = Vec::new();
            let mut pending_observed = false;
            assert_eq!(archive.index_hashes(), 3);
            for count in 0..=257usize {
                if count != 0 {
                    let i = count - 1;
                    let source = event(i, match pattern { 0 => i, 1 => 0, _ => i % 11 });
                    let work = archive.append(source, |interval| seed(interval, pattern == 3)).unwrap();
                    eager.append(source, |interval| seed(interval, pattern == 3)).unwrap();
                    replay.advance(source, &eager.seed_transcript(count).unwrap(), eager.checkpoint(count).unwrap()).unwrap();
                    events.push(source);
                    assert_eq!(work.height_visits, count.ilog2() as usize + 1);
                    assert!(work.job_steps as u128 <= work.job_step_limit);
                    assert!(work.job_hashes <= work.job_steps);
                    assert!(work.publication_hashes <= 3 * (count.ilog2() as usize + 1) + 1);
                    assert!(work.storage_descriptors_at_growth <= 6 * (usize::BITS - (count + 1).leading_zeros()) as usize);
                    assert!(work.level_items_at_growth <= count.ilog2() as usize);
                    let build = archive.build_work();
                    assert_eq!(build.steps, archive.work().job_steps);
                    assert_eq!(build.index_hashes(), archive.work().job_hashes);
                    assert_eq!(build.allocations, archive.work().job_allocations);
                    assert!(archive.index_hashes() <= 156 * count + 3);
                    let memory = archive.memory();
                    assert!(memory.heap_bytes() <= 32768 * count + 8 * std::mem::size_of::<Level>());
                    assert!(memory.archive.branch_groups <= count - archive.distinct());
                    assert_eq!(memory.archive.position_entries, count);
                    assert!(memory.pending_jobs <= count.ilog2() as usize);
                    pending_observed |= memory.pending_jobs != 0;
                    for level in &archive.levels {
                        if let Some(job) = &level.active { assert!(context.ready_at(job.interval()).unwrap() > count); }
                    }
                    assert!(archive.work().peak_queue_len <= 4);
                }
                let transcript = archive.seed_transcript(count).unwrap();
                let expected_seeds: Vec<_> = (1..=if count == 0 { 0 } else { count.ilog2() })
                    .filter_map(|height| context.released(count, height)).map(|interval| seed(interval, pattern == 3)).collect();
                assert_eq!(transcript, expected_seeds);
                seeds_at.push(transcript);
                let intervals = context.cover(count);
                let roots: Vec<_> = intervals.iter().map(|&interval| eager.root(interval).unwrap()).collect();
                let cp = archive.checkpoint(count).unwrap();
                assert_eq!(Some(cp), scheduled_checkpoint(context, count, &roots));
                for &interval in &intervals { assert_eq!(archive.core.root(interval).unwrap(), eager.root(interval).unwrap()); }
                if count > 9 && ![15, 16, 17, 31, 32, 33, 63, 64, 65, 127, 128, 129, 255, 256, 257].contains(&count) { continue; }
                for label in [0, 1, 7, 999] {
                    let q = key(label);
                    let expected: Vec<_> = events.iter().enumerate().filter_map(|(position, source)|
                        (source.key == q).then_some(crate::Occurrence { position, record: source.record })).collect();
                    let (proof, query_work) = archive.prove_history(count, &q).unwrap();
                    assert_eq!(verify_scheduled_history(context, cp, &q, &proof), Some(expected.clone()));
                    assert_eq!(query_work.visited, intervals.len() + 2 * query_work.splits);
                    assert!(query_work.searched_position_entries <= count);
                    assert!(query_work.directory_bits <= 256);
                    let (latest, latest_work) = archive.prove_latest(count, &q).unwrap();
                    let actual_latest = expected.last().map(|last| PositionedEvent { position: last.position, event: events[last.position] });
                    assert_eq!(verify_scheduled_latest(context, cp, &q, &latest), Some(actual_latest));
                    assert_eq!(verify_scheduled_summary(context, cp, &q, &latest.summary), Some(SummaryAnswer {
                        count: expected.len(), last: expected.last().map(|item| item.position) }));
                    assert_eq!(latest_work.summary.output, 0);
                    for start in [0, count / 2, count] {
                        let absent = expected.last().is_none_or(|last| last.position < start);
                        assert_eq!(verify_scheduled_suffix_absence(context, cp, &q, start, &latest), absent);
                        assert_eq!(archive.prove_suffix_absence(count, &q, start).is_ok(), absent);
                    }
                    saved.push((cp, q, proof, latest));
                }
            }
            if base <= 2 && pattern == 0 { assert!(pending_observed); }
            assert_eq!(archive.work().jobs_started, seeds_at.iter().map(Vec::len).sum());
            for (count, seeds) in seeds_at.into_iter().enumerate() { assert_eq!(archive.seed_transcript(count).unwrap(), seeds); }
            for (cp, q, proof, latest) in saved {
                assert_eq!(archive.checkpoint(cp.count).unwrap(), cp);
                assert_eq!(archive.prove_history(cp.count, &q).unwrap().0, proof);
                assert_eq!(archive.prove_latest(cp.count, &q).unwrap().0, latest);
            }
        }
    }
}

#[test]
fn scheduled_historical_extensions_and_source_paths_bind_original_ready_covers() {
    for base in [0, 2] {
        let context = ScheduledContext::new([207; 32], base).unwrap();
        let mut archive = ScheduledArchive::new(context);
        let events: Vec<_> = (0..65).map(|i| event(i, i % 7)).collect();
        for &source in &events { archive.append(source, |interval| seed(interval, false)).unwrap(); }
        for new in 0..=65 {
            let new_cp = archive.checkpoint(new).unwrap();
            let bits = (usize::BITS - new.leading_zeros()) as usize;
            for old in 0..=new {
                let old_cp = archive.checkpoint(old).unwrap();
                let proof = archive.prove_extension(old, new).unwrap();
                assert!(verify_scheduled_extension(context, old_cp, new_cp, &proof));
                assert!(proof.old_roots.len() <= 3 * bits && proof.suffix_roots.len() <= 4 * bits && proof.merge_headers.len() <= 7 * bits);
                let mut extra = proof.clone(); extra.merge_headers.push([0; 32]);
                assert!(!verify_scheduled_extension(context, old_cp, new_cp, &extra));
                if old != new { assert!(!verify_scheduled_extension(context, new_cp, old_cp, &proof)); }
            }
            for position in 0..new {
                let proof = archive.prove_source(new, position).unwrap();
                assert_eq!(verify_scheduled_source(context, new_cp, position, &proof), Some(events[position]));
                assert!(proof.inclusion.roots.len() <= 3 * bits && proof.inclusion.path.len() <= bits);
                let mut bad = proof.clone(); bad.event.record[0] ^= 1;
                assert!(verify_scheduled_source(context, new_cp, position, &bad).is_none());
            }
            for interval in context.cover(new) {
                let proof = archive.prove_interval(new, interval).unwrap();
                assert!(verify_scheduled_interval(context, new_cp, interval, archive.core.root(interval).unwrap(), &proof));
            }
        }
        assert!(archive.prove_source(65, 65).is_err());
        assert!(archive.prove_history(66, &key(0)).is_err());
        assert!(archive.prove_extension(65, 64).is_err());
    }
}

#[test]
fn scheduled_proofs_reject_profile_count_shape_latest_and_context_splicing() {
    let context = ScheduledContext::new([219; 32], 0).unwrap();
    let mut archive = ScheduledArchive::new(context);
    for i in 0..65 { archive.append(event(i, i % 3), |interval| seed(interval, false)).unwrap(); }
    let cp = archive.checkpoint(63).unwrap();
    let proof = archive.prove_history(63, &key(0)).unwrap().0;
    let latest = archive.prove_latest(63, &key(0)).unwrap().0;
    let extension = archive.prove_extension(31, 63).unwrap();
    for wrong in [ScheduledContext::new([219; 32], 1).unwrap(), ScheduledContext::new([220; 32], 0).unwrap()] {
        assert!(verify_scheduled_history(wrong, cp, &key(0), &proof).is_none());
        assert!(verify_scheduled_latest(wrong, cp, &key(0), &latest).is_none());
        assert!(!verify_scheduled_extension(wrong, archive.checkpoint(31).unwrap(), cp, &extension));
    }
    assert!(verify_scheduled_history(context, Checkpoint { count: 64, ..cp }, &key(0), &proof).is_none());
    let mut truncated = proof.clone(); truncated.roots.pop();
    assert!(verify_scheduled_history(context, cp, &key(0), &truncated).is_none());
    let mut extra = proof.clone(); extra.roots.push(QueryProof::Leaf(event(0, 0)));
    assert!(verify_scheduled_history(context, cp, &key(0), &extra).is_none());
    let mut stale = latest.clone();
    stale.latest = Some(crate::LatestRecordProof { position: 0, inclusion: archive.prove_source(63, 0).unwrap() });
    assert!(verify_scheduled_latest(context, cp, &key(0), &stale).is_none());
    assert!(!verify_scheduled_suffix_absence(context, cp, &key(0), 64, &latest));
    let mut bad = extension.clone(); bad.old_roots[0][0] ^= 1;
    assert!(!verify_scheduled_extension(context, archive.checkpoint(31).unwrap(), cp, &bad));
    let mut bad = extension.clone(); bad.suffix_roots[0][0] ^= 1;
    assert!(!verify_scheduled_extension(context, archive.checkpoint(31).unwrap(), cp, &bad));
    let mut bad = extension.clone(); bad.merge_headers[0][0] ^= 1;
    assert!(!verify_scheduled_extension(context, archive.checkpoint(31).unwrap(), cp, &bad));
}

#[test]
fn interrupted_scheduled_seed_sampling_prevents_partial_checkpoint_publication() {
    let context = ScheduledContext::new([233; 32], 0).unwrap();
    let mut archive = ScheduledArchive::new(context);
    for i in 0..3 { archive.append(event(i, i), |interval| seed(interval, false)).unwrap(); }
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        archive.append(event(3, 3), |_| panic!("injected seed interruption at first release"))
    }));
    assert!(result.is_err());
    assert_eq!(archive.checkpoint(3), Err(ArchiveError::Failed));
    assert_eq!(archive.prove_history(3, &key(0)), Err(ArchiveError::Failed));
    assert_eq!(archive.seed_transcript(3), Err(ArchiveError::Failed));
    assert_eq!(archive.append(event(4, 4), |interval| seed(interval, false)), Err(ArchiveError::Failed));
}
