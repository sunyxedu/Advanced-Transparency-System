use super::*;
use crate::{PerfectArchive, PerfectSlotRoot, WideCounterRootBuilder, verify_perfect_history, verify_perfect_latest};
use crate::perfect_oracle::{self as oracle, Oracle, events, key, ranges};
use std::collections::BTreeSet;

fn seed(interval: Interval, attempt: usize) -> Option<Hash> {
    let mut bytes = b"perfect-protocol-fixture/".to_vec();
    for n in [interval.start, interval.height as usize, attempt] { bytes.extend((n as u64).to_be_bytes()); }
    Some(oracle::digest(&bytes))
}
fn transcript(reference: &Oracle, count: usize) -> Vec<Hash> {
    if count == 0 { return Vec::new(); }
    (1..=count.trailing_zeros()).filter_map(|height| {
        let i = Interval { start: count - (1 << height), height };
        reference.node(i).header.map(|header| header.slots.seed)
    }).collect()
}
fn prefix(reference: &Oracle, count: usize) -> StreamingPerfectAudit {
    let mut audit = StreamingPerfectAudit::new(reference.context);
    for i in 0..count { audit.append(reference.events[i], &transcript(reference, i + 1), reference.checkpoint(i + 1)).unwrap(); }
    audit
}
fn costs(audit: &StreamingPerfectAudit, producer: &PerfectArchive) {
    let a = audit.work(); let p = producer.work();
    macro_rules! same { ($($field:ident),*) => { $(assert_eq!(a.$field, p.$field, stringify!($field));)* }; }
    same!(source_hashes, merged_keys, group_joins, single_nodes, pair_nodes, small_nodes, large_nodes,
        large_birth_entries, batch_hashes, header_hashes, chronology_hashes, publication_hashes);
    assert_eq!(a.graph_key_hashes, p.inverse_forward_calls);
    assert_eq!(a.seed_reads, p.large_nodes);
    let extra_keys = p.graph_key_hashes - a.graph_key_hashes;
    assert_eq!(p.index_hashes() - a.index_hashes(), extra_keys + p.inverse_forward_calls);
    assert_eq!(p.slot_hashes - a.slot_hashes, extra_keys);
    assert_eq!(p.slot_hashed_bytes - a.slot_hashed_bytes, extra_keys as u128 * (b"ats-perfect-slots/key/v1\0".len() + 64) as u128);
    assert_eq!(p.slot_sha256_compressions - a.slot_sha256_compressions, 2 * extra_keys as u128);
    assert_eq!(a.birth_scan_entries, a.graph_key_hashes);
    assert_eq!(a.slot_graph_steps, 2 * a.graph_key_hashes + 2 * a.graph_vertices + a.queue_pops + 4 * a.seed_reads);
    assert_eq!(p.slot_graph_steps, 2 * p.graph_key_hashes + 2 * p.graph_vertices + p.queue_pops + 4 * p.trial_attempts);
    assert_eq!(a.slot_encoding_steps, a.orientation_assignments + a.graph_vertices + a.counter_steps + 4 * a.large_nodes);
    assert_eq!(a.slot_allocations, 9 * a.large_nodes); assert!(a.slot_encoding_steps <= p.slot_encoding_steps);
    assert_eq!(a.merge_allocations, audit.len() - audit.len().count_ones() as usize);
    assert_eq!(a.source_run_allocations, audit.len());
    assert_eq!(a.interval_prepare_steps, a.merged_keys + a.graph_key_hashes + 2 * a.merge_allocations + a.large_nodes);
    let nonempty_batches = 2 * a.large_birth_entries - a.batch_hashes;
    assert_eq!(a.interval_finalize_steps, a.single_nodes + 2 * a.pair_nodes + 3 * a.small_nodes
        + a.slot_graph_steps + a.slot_encoding_steps + a.birth_scan_entries
        + 4 * a.large_birth_entries - 3 * nonempty_batches + 7 * a.large_nodes);
    assert_eq!(a.interval_allocations, a.merge_allocations + 10 * a.large_nodes + 2 * nonempty_batches);
}
fn frontier(audit: &StreamingPerfectAudit, reference: &Oracle) {
    let n = audit.len(); let mut expected_entries = 0;
    let cover = ranges(0, n); let d = reference.events[..n].iter().map(|e| e.key).collect::<BTreeSet<_>>().len();
    for interval in &cover {
        let run = audit.frontier[interval.height as usize].as_ref().unwrap();
        assert_eq!(run.interval, *interval); assert_eq!(run.root, reference.root(*interval));
        assert_eq!(run.entries, reference.node(*interval).entries); expected_entries += run.entries.len();
        assert!(run.entries.capacity() <= 2 * run.entries.len());
    }
    let m = audit.memory(); let bound: usize = cover.iter().map(|i| d.min(1 << i.height)).sum();
    assert_eq!(m.live_entries, expected_entries); assert_eq!(m.live_runs, cover.len());
    assert!(m.live_entries <= bound && m.entry_capacity <= 2 * bound);
    assert_eq!(m.heap_bytes(), audit.frontier.capacity() * size_of::<Option<Run>>()
        + audit.frontier.iter().flatten().map(|r| r.entries.capacity() * size_of::<SmallCatalogEntry>()).sum::<usize>());
    let height = (usize::BITS - n.leading_zeros()) as usize;
    assert!(audit.work().peak_interval_heap_bytes <= 8 * d * size_of::<SmallCatalogEntry>() + 2 * (height + 1) * size_of::<WideCounterRootBuilder>());
}

#[test]
fn perfect_audit_reconstructs_all_original_checkpoints_live_groups_and_exact_work() {
    let (mut checkpoints, mut live_runs, mut accepted_queries, mut retries) = (0, 0, 0, 0);
    let mut kinds = BTreeSet::new();
    for limit in 2..=4 { for pattern in 0..9 {
        let reference = Oracle::new(limit, events(pattern, 65));
        let mut audit = StreamingPerfectAudit::new(reference.context); let mut producer = PerfectArchive::new(reference.context, 128).unwrap();
        let (mut counter_steps, mut markers, mut graph_steps, mut encoding_steps, mut mass) = (0, 0, 0, 0, 0);
        assert_eq!(audit.checkpoint().unwrap(), reference.checkpoint(0)); checkpoints += 1; frontier(&audit, &reference);
        for (position, &event) in reference.events.iter().enumerate() {
            let count = position + 1; let cp = reference.checkpoint(count); let seeds = transcript(&reference, count);
            producer.append(event, seed).unwrap(); assert_eq!(producer.accepted_seed_transcript(count).unwrap(), seeds);
            audit.append(event, &seeds, cp).unwrap(); assert_eq!(audit.checkpoint().unwrap(), cp);
            assert_eq!(audit.len(), count); assert!(!audit.is_failed()); assert_eq!(audit.context(), reference.context);
            for height in 1..=count.trailing_zeros() {
                let node = reference.node(Interval { start: count - (1 << height), height });
                kinds.insert(if node.entries.len() == 1 { "single" } else if height == 1 { "pair" } else if node.header.is_none() { "small" } else { "large" });
                if let Some(header) = node.header {
                    let r = header.slots.vertices().unwrap(); let w = header.slots.orientation.bit_len.div_ceil(256) + header.slots.counters.bit_len.div_ceil(256);
                    counter_steps += 2 * r + 4 * w; markers += 2 * r + 2;
                    // In a forest each initially nonisolated vertex is queued
                    // exactly once. Literal endpoint bytes give Q independently
                    // of either implementation's peeling queue.
                    let mut endpoints = BTreeSet::new();
                    for entry in &node.entries {
                        let mut bytes = b"ats-perfect-slots/key/v1\0".to_vec(); bytes.extend(header.slots.seed); bytes.extend(entry.key);
                        let digest = oracle::digest(&bytes);
                        for i in 0..2 {
                            let value = u64::from_be_bytes(digest[8 * i..8 * i + 8].try_into().unwrap()) as usize;
                            endpoints.insert(i * (r / 2) + value % (r / 2));
                        }
                    }
                    graph_steps += 2 * node.entries.len() + 2 * r + endpoints.len() + 4;
                    encoding_steps += node.entries.len() + 3 * r + 4 * w + 4; mass += 1usize << height;
                }
            }
            assert_eq!(audit.work().counter_steps, counter_steps); assert_eq!(audit.work().counter_markers, markers);
            assert_eq!(audit.work().slot_graph_steps, graph_steps); assert_eq!(audit.work().slot_encoding_steps, encoding_steps);
            assert!(graph_steps <= 30 * mass && encoding_steps <= 40 * mass);
            costs(&audit, &producer); frontier(&audit, &reference); live_runs += audit.memory().live_runs; checkpoints += 1;
            if [1, 8, 16, 33, 65].contains(&count) { for q in [0, 1, 1000] {
                let k = key(q); let expected = reference.history(0, count, k); let h = producer.prove_history(count, &k).unwrap().0;
                let s = producer.prove_summary(count, &k).unwrap().0;
                assert_eq!(verify_perfect_history(reference.context, audit.checkpoint().unwrap(), &k, &h), Some(expected.clone()));
                assert_eq!(verify_perfect_latest(reference.context, audit.checkpoint().unwrap(), &k, &s), Some(expected.last().copied())); accepted_queries += 1;
            } }
        }
        retries += producer.work().cyclic_trials;
    } }
    assert_eq!((checkpoints, live_runs, accepted_queries), (1782, 5265, 405)); assert!(retries > 0);
    assert_eq!(kinds, BTreeSet::from(["single", "pair", "small", "large"]));
}

#[test]
fn perfect_audit_large_streams_match_source_only_roots_without_retaining_history() {
    let mut checkpoints = 0; let mut checked_frontiers = 0;
    for pattern in [0, 1, 2, 4, 7, 8] {
        let reference = Oracle::new(4, events(pattern, 4099));
        let mut producer = PerfectArchive::new(reference.context, 128).unwrap(); let mut audit = StreamingPerfectAudit::new(reference.context);
        for (position, &event) in reference.events.iter().enumerate() {
            let count = position + 1; producer.append(event, seed).unwrap();
            let seeds = producer.accepted_seed_transcript(count).unwrap(); assert_eq!(seeds, transcript(&reference, count));
            audit.append(event, &seeds, producer.checkpoint(count).unwrap()).unwrap();
            assert_eq!(audit.checkpoint().unwrap(), reference.checkpoint(count)); costs(&audit, &producer); checkpoints += 1;
            if [1, 63, 64, 65, 127, 128, 1023, 1024, 4095, 4096, 4099].contains(&count) { frontier(&audit, &reference); checked_frontiers += 1; }
        }
        assert_eq!(audit.memory().live_runs, 3); // 4096 + 2 + 1, without old node/root arrays.
        if pattern == 1 { assert_eq!(audit.memory().live_entries, 3); assert_eq!(audit.work().graph_key_hashes, 0); }
    }
    assert_eq!((checkpoints, checked_frontiers), (24594, 66));
}

#[test]
fn perfect_audit_rejects_source_seed_profile_endpoint_and_transcript_corruption() {
    let reference = Oracle::new(4, events(0, 17)); let good = transcript(&reference, 16); assert_eq!(good.len(), 2);
    let top = Interval { start: 0, height: 4 };
    let counts: Vec<_> = reference.node(top).entries.iter().map(|e| (e.key, e.group.count)).collect();
    let bad = (0..1024).find_map(|i| { let seed = key(10000 + i);
        PerfectSlotRoot::attempt(&counts, seed).unwrap().0.is_none().then_some(seed) }).unwrap();
    let alternate = (0..1024).find_map(|i| { let seed = key(20000 + i);
        PerfectSlotRoot::attempt(&counts, seed).unwrap().0.is_some().then_some(seed) }).unwrap();
    for mode in 0..12 {
        let mut audit = prefix(&reference, 15); let mut event = reference.events[15];
        let mut seeds = good.clone(); let mut cp = reference.checkpoint(16);
        let expected_error = match mode {
            0 => { seeds.clear(); Some(PerfectAuditError::MissingSeed) }
            1 => { seeds.pop(); Some(PerfectAuditError::MissingSeed) }
            2 => { seeds.push([0; 32]); Some(PerfectAuditError::ExtraSeed) }
            3 => { seeds.reverse(); None }
            4 => { seeds[1] = bad; Some(PerfectAuditError::CyclicSeed) }
            5 => { seeds[1] = alternate; Some(PerfectAuditError::CheckpointMismatch) }
            6 => { cp.count = 15; Some(PerfectAuditError::CheckpointMismatch) }
            7 => { cp.count = 17; Some(PerfectAuditError::CheckpointMismatch) }
            8 => { cp.root[0] ^= 1; Some(PerfectAuditError::CheckpointMismatch) }
            9 => { event.key = key(999); None }
            10 => { event.record[0] ^= 1; Some(PerfectAuditError::CheckpointMismatch) }
            _ => { seeds.extend([[0; 32]; 4]); Some(PerfectAuditError::ExtraSeed) }
        };
        let result = audit.append(event, &seeds, cp); assert!(result.is_err());
        if let Some(error) = expected_error { assert_eq!(result, Err(error)); }
        assert!(audit.is_failed()); assert_eq!(audit.len(), 15); assert_eq!(audit.checkpoint(), Err(PerfectAuditError::Failed));
        assert_eq!(audit.append(reference.events[15], &good, reference.checkpoint(16)), Err(PerfectAuditError::Failed));
    }
    for context in [PerfectContext::new([26; 32], 4).unwrap(), PerfectContext::new([25; 32], 2).unwrap()] {
        let mut audit = StreamingPerfectAudit::new(context);
        assert_eq!(audit.append(reference.events[0], &[], reference.checkpoint(1)), Err(PerfectAuditError::CheckpointMismatch));
    }
    // An unchanged source can legitimately use a different successful seed if
    // the producer commits its corresponding root. Audit checks semantics, not
    // whether this is the fixture's first search success or a uniform sample.
    let mut producer = PerfectArchive::new(reference.context, 128).unwrap();
    for &event in &reference.events { producer.append(event, |i, a| if i == top { Some(alternate) } else { seed(i, a) }).unwrap(); }
    assert_ne!(producer.checkpoint(16).unwrap(), reference.checkpoint(16));
    let mut audit = StreamingPerfectAudit::new(reference.context);
    for (i, &event) in reference.events.iter().enumerate() {
        audit.append(event, &producer.accepted_seed_transcript(i + 1).unwrap(), producer.checkpoint(i + 1).unwrap()).unwrap();
    }
    assert_eq!(audit.checkpoint().unwrap(), producer.checkpoint(17).unwrap());
}

#[test]
fn perfect_audit_empty_nonlarge_extra_seed_and_native_overflow_fail_closed() {
    let reference = Oracle::new(4, events(1, 2)); let mut audit = StreamingPerfectAudit::new(reference.context);
    assert!(audit.is_empty()); assert_eq!(audit.len(), 0); assert_eq!(audit.memory().heap_bytes(), 0);
    assert_eq!(audit.work().index_hashes(), 2);
    assert_eq!(audit.append(reference.events[0], &[[0; 32]], reference.checkpoint(1)), Err(PerfectAuditError::ExtraSeed));
    assert_eq!(audit.work().source_hashes, 0); assert!(audit.is_failed());
    let mut audit = prefix(&reference, 1);
    assert_eq!(audit.append(reference.events[1], &[[0; 32]], reference.checkpoint(2)), Err(PerfectAuditError::ExtraSeed));
    assert_eq!(audit.len(), 1); assert_eq!(audit.checkpoint(), Err(PerfectAuditError::Failed));
    let mut audit = StreamingPerfectAudit::new(reference.context); audit.count = usize::MAX;
    assert_eq!(audit.append(reference.events[0], &[], reference.checkpoint(1)), Err(PerfectAuditError::SizeOverflow));
    assert_eq!(audit.checkpoint(), Err(PerfectAuditError::Failed));
    assert_eq!(audit.append(reference.events[0], &[], reference.checkpoint(1)), Err(PerfectAuditError::Failed));
    assert_eq!(reserved::<SmallCatalogEntry>(usize::MAX), Err(PerfectAuditError::SizeOverflow));
}
