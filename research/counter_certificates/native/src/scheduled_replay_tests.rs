use super::*;
use crate::{ExtensionProof, HistoryProof, QueryProof, ScheduledArchive, scheduled_checkpoint,
    verify_scheduled_extension, verify_scheduled_history};
use sha2::{Digest, Sha256};

fn event(position: usize, label: usize) -> Event {
    Event { key: Sha256::digest(label.to_be_bytes()).into(), record: Sha256::digest(position.to_be_bytes()).into() }
}
fn seed(interval: Interval) -> BucketSeed {
    let mut bytes = [0; 80];
    for i in 0..5 {
        let hash = Sha256::digest(format!("release/{}/{}/{i}", interval.start, interval.height).as_bytes());
        bytes[i * 16..(i + 1) * 16].copy_from_slice(&hash[..16]);
    }
    BucketSeed::decode(bytes)
}

#[test]
fn streaming_delayed_replay_uses_only_actual_seed_releases_and_recent_root_slots() {
    for base in [0, 1, 2, 4] {
        for pattern in 0..3 {
            let context = ScheduledContext::new([241; 32], base).unwrap();
            let mut archive = ScheduledArchive::new(context);
            let mut replay = ScheduledSemanticReplay::new(context);
            let mut seed_count = 0;
            assert_eq!(archive.checkpoint(0).unwrap(), replay.checkpoint().unwrap());
            for i in 0..1025usize {
                let source = event(i, match pattern { 0 => i, 1 => 0, _ => i % 11 });
                archive.append(source, seed).unwrap();
                let count = i + 1;
                let transcript = archive.seed_transcript(count).unwrap();
                seed_count += transcript.len();
                let cp = archive.checkpoint(count).unwrap();
                assert_eq!(replay.advance(source, &transcript, cp), Ok(cp));
                assert_eq!(replay.checkpoint(), Ok(cp));
                assert_eq!(replay.work().intervals, seed_count);
                assert_eq!(seed_count, archive.work().jobs_started);
                assert!(replay.index_hashes() <= 156 * count + 3);
                let memory = replay.memory();
                let bits = count.ilog2() as usize + 1;
                assert!(memory.live_groups <= 8 * count);
                assert!(memory.group_capacity <= 32 * count);
                assert!(memory.recent_roots <= 4 * bits);
                assert!(memory.heap_bytes <= 4096 * count + 16 * std::mem::size_of::<Level>());
                for interval in context.cover(count) { assert!(recent_root(&replay.levels, interval).is_some()); }
                if count > 8 {
                    assert!(recent_root(&replay.levels, Interval { start: 0, height: 0 }).is_none());
                }
            }
        }
    }
}

#[test]
fn delayed_replay_rejects_changed_source_seed_order_count_and_published_root() {
    for case in 0..8 {
        let context = ScheduledContext::new([242; 32], 2).unwrap();
        let mut archive = ScheduledArchive::new(context);
        let mut replay = ScheduledSemanticReplay::new(context);
        for i in 0..63 {
            let source = event(i, i % 7);
            archive.append(source, seed).unwrap();
            replay.advance(source, &archive.seed_transcript(i + 1).unwrap(), archive.checkpoint(i + 1).unwrap()).unwrap();
        }
        let mut source = event(63, 0);
        archive.append(source, seed).unwrap();
        let mut transcript = archive.seed_transcript(64).unwrap();
        let mut cp = archive.checkpoint(64).unwrap();
        assert!(transcript.len() >= 2);
        let expected = match case {
            0 => { source.record[0] ^= 1; ReplayError::IndexRootMismatch }
            1 => { source.key[0] ^= 1; ReplayError::IndexRootMismatch }
            2 => { transcript[0].offset ^= 1; ReplayError::IndexRootMismatch }
            3 => { transcript.swap(0, 1); ReplayError::IndexRootMismatch }
            4 => { transcript.pop(); ReplayError::SeedTranscriptMismatch }
            5 => { transcript.push(transcript[0]); ReplayError::SeedTranscriptMismatch }
            6 => { cp.count += 1; ReplayError::CountMismatch }
            7 => { cp.root[0] ^= 1; ReplayError::IndexRootMismatch }
            _ => unreachable!(),
        };
        assert_eq!(replay.advance(source, &transcript, cp), Err(expected));
        assert_eq!(replay.checkpoint(), Err(ReplayError::Failed));
        assert_eq!(replay.advance(source, &transcript, cp), Err(ReplayError::Failed));
    }
    let context = ScheduledContext::new([243; 32], 0).unwrap();
    let mut archive = ScheduledArchive::new(context);
    archive.append(event(0, 0), seed).unwrap();
    for other in [ScheduledContext::new([244; 32], 0).unwrap(), ScheduledContext::new([243; 32], 1).unwrap()] {
        let mut replay = ScheduledSemanticReplay::new(other);
        assert_eq!(replay.advance(event(0, 0), &[], archive.checkpoint(1).unwrap()), Err(ReplayError::IndexRootMismatch));
    }
}

#[test]
fn a_deferred_seed_becomes_root_bound_when_its_interval_becomes_ready() {
    let context = ScheduledContext::new([245; 32], 0).unwrap();
    let mut archive = ScheduledArchive::new(context);
    let mut replay = ScheduledSemanticReplay::new(context);
    let target = Interval { start: 0, height: 2 };
    assert_eq!(context.released(7, 2), Some(target));
    assert_eq!(context.ready_at(target), Some(8));
    for i in 0..8 {
        let source = event(i, i % 3);
        archive.append(source, seed).unwrap();
        let mut transcript = archive.seed_transcript(i + 1).unwrap();
        if i == 6 {
            assert_eq!(transcript.len(), 1);
            transcript[0].offset ^= 1;
        }
        let cp = archive.checkpoint(i + 1).unwrap();
        let result = replay.advance(source, &transcript, cp);
        if i == 7 { assert_eq!(result, Err(ReplayError::IndexRootMismatch)); }
        else { assert_eq!(result, Ok(cp)); }
    }
}

#[test]
fn independently_replayed_sources_reject_a_self_consistent_false_zero_scheduled_index() {
    let context = ScheduledContext::new([246; 32], 0).unwrap();
    let bound = context.binding();
    let zero_seed = BucketSeed { coefficients: [0; 4], offset: 0 };
    let sources = [event(0, 0), event(1, 0), event(2, 1), event(3, 1)];
    let mut archive = ScheduledArchive::new(context);
    let mut replay = ScheduledSemanticReplay::new(context);
    for i in 0..3 {
        archive.append(sources[i], |_| zero_seed).unwrap();
        replay.advance(sources[i], &archive.seed_transcript(i + 1).unwrap(), archive.checkpoint(i + 1).unwrap()).unwrap();
    }
    archive.append(sources[3], |_| zero_seed).unwrap();
    let interval = Interval { start: 0, height: 1 };
    let mut counts = vec![0; 16]; counts[1] = 2;
    let counters = CounterTree::build(&counts, 2).unwrap();
    let header = Header { distinct: 1, seed: zero_seed, counters: counters.root(), births: 0,
        batch: crate::protocol::empty_batch(&bound, interval) };
    assert!(header.valid(interval));
    let leaves: Vec<_> = sources.iter().enumerate().map(|(position, source)|
        singleton_group(&bound, &source.key, Occurrence { position, record: source.record }).unwrap().hash).collect();
    let children = [leaves[0], leaves[1]];
    let false_root = branch_root(&bound, interval, header.hash(&bound, interval), children);
    let false_cp = scheduled_checkpoint(context, 4, &[false_root, leaves[2], leaves[3]]).unwrap();
    let query = HistoryProof { roots: vec![
        QueryProof::Zero { header, children, counter: counters.open_counter(0).unwrap().1 },
        QueryProof::Leaf(sources[2]), QueryProof::Leaf(sources[3])] };
    assert_eq!(verify_scheduled_history(context, false_cp, &sources[0].key, &query), Some(vec![]));
    let extension = ExtensionProof { old_roots: leaves[..3].to_vec(), suffix_roots: vec![leaves[3]],
        merge_headers: vec![header.hash(&bound, interval)] };
    assert!(verify_scheduled_extension(context, archive.checkpoint(3).unwrap(), false_cp, &extension));
    assert_eq!(replay.advance(sources[3], &archive.seed_transcript(4).unwrap(), false_cp), Err(ReplayError::IndexRootMismatch));
}
