use super::*;
use crate::set_chain_oracle as oracle;
use std::collections::{BTreeMap, BTreeSet};
use std::panic::{AssertUnwindSafe, catch_unwind};

fn key(i: usize) -> Hash { oracle::hash(&[b"set-archive-key", &(i as u64).to_be_bytes()]) }
fn event(i: usize, label: usize) -> Event {
    Event { key: key(label), record: oracle::hash(&[b"set-archive-record", &(i as u64).to_be_bytes()]) }
}
fn ranges(count: usize) -> Vec<Interval> {
    fn visit(i: Interval, count: usize, out: &mut Vec<Interval>) {
        if i.start >= count { return; }
        let end = i.end().unwrap(); let mass = end - i.start;
        if end <= count && (i.height == 0 || end + mass <= count) { out.push(i); }
        else if let Some((a, b)) = i.children() { visit(a, count, out); visit(b, count, out); }
    }
    let mut out = Vec::new();
    if count != 0 { visit(Interval { start: 0, height: count.next_power_of_two().trailing_zeros() }, count, &mut out); }
    out
}
fn checkpoint(binding: Hash, count: usize, roots: &BTreeMap<(usize, u32), Hash>) -> Checkpoint {
    let mut fold = oracle::hash(&[b"ats-counter/peak-empty/v1\0", &binding]);
    for i in ranges(count) {
        fold = oracle::hash(&[b"ats-counter/peak-fold/v1\0", &binding,
            &(i.start as u64).to_be_bytes(), &(i.height as u64).to_be_bytes(), &fold, &roots[&(i.start, i.height)]]);
    }
    Checkpoint { count, root: oracle::hash(&[b"ats-counter/checkpoint/v2\0", &binding, &(count as u64).to_be_bytes(), &fold]) }
}
#[derive(Default)]
struct Costs { distinct_rows: usize, trials: usize, prepare_bound: usize, table_hashes: usize, root_hashes: usize,
    publication_leaves: usize, publication_roots: usize, old_cover: Vec<Interval> }
impl Costs {
    fn close(&mut self, node: &oracle::Node) {
        let table = node.set.as_ref().unwrap(); let r = table.root(); let d = r.distinct;
        let trials = (0..128).position(|t| oracle::seed(node.interval, t) == r.seed).unwrap() + 1;
        let blocks = table.memory().padded_block_bits / 256;
        self.distinct_rows += d; self.trials += trials; self.prepare_bound += (32 * trials + 7) * d;
        self.table_hashes += trials * d + d + 2 * blocks + 1; self.root_hashes += d + 2 * blocks + 1;
    }
    fn publish(&mut self, count: usize) {
        let cover = ranges(count); let prefix = self.old_cover.iter().zip(&cover).take_while(|(a, b)| a == b).count();
        self.publication_roots += cover.len() - prefix;
        self.publication_leaves += cover[prefix..].iter().filter(|i| i.height == 0).count(); self.old_cover = cover;
    }
    fn check(&self, archive: &SetChainArchive, audit: &SetChainAudit, count: usize, distinct: usize) {
        let w = archive.work(); let a = audit.work(); let jobs = count - count.count_ones() as usize;
        assert_eq!(w.events, count); assert_eq!(a.build.events, count);
        assert_eq!(w.intervals.jobs, jobs); assert_eq!(w.intervals.completed, jobs);
        assert_eq!(a.build.intervals.jobs, jobs); assert_eq!(a.build.intervals.completed, jobs);
        assert_eq!(w.intervals.distinct_rows, self.distinct_rows); assert_eq!(a.build.intervals.distinct_rows, self.distinct_rows);
        assert_eq!(w.intervals.trials, self.trials); assert_eq!(w.intervals.seed_requests, self.trials);
        assert_eq!(a.build.intervals.trials, jobs); assert_eq!(a.build.intervals.seed_requests, jobs);
        assert!(w.intervals.prepare_steps <= self.prepare_bound);
        assert!(w.intervals.finalize_steps <= 230 * self.distinct_rows);
        assert!(a.build.intervals.prepare_steps <= 39 * self.distinct_rows);
        assert!(a.build.intervals.finalize_steps <= 10 * self.distinct_rows);
        assert_eq!(w.intervals.hashes, self.table_hashes); assert_eq!(a.build.intervals.hashes, self.root_hashes);
        assert_eq!(w.empty_head_hashes, distinct); assert_eq!(a.build.empty_head_hashes, distinct);
        assert_eq!(w.chain_hashes, count); assert_eq!(a.build.chain_hashes, count);
        assert_eq!(w.leaf_hashes, count + self.publication_leaves); assert_eq!(a.build.leaf_hashes, count);
        assert_eq!(w.source_reads, count - distinct + self.publication_leaves); assert_eq!(a.build.source_reads, 0);
        assert_eq!(a.head_reads, count - distinct); assert_eq!(a.head_updates, count);
        assert_eq!(w.publication_root_reads, self.publication_roots);
        assert_eq!(a.build.publication_root_reads, self.publication_roots);
        assert_eq!(w.publication.fold_hashes, self.publication_roots);
        assert_eq!(w.publication.hashes(), self.publication_roots + count + 2);
        assert_eq!(a.build.publication.hashes(), self.publication_roots + count + 2);
        assert_eq!(w.node_storage.items, jobs); assert_eq!(w.source_storage.items, count);
        assert_eq!(w.directory_traversal.appends, count); assert_eq!(a.build.directory_traversal.appends, distinct);
        assert_eq!(a.head_storage.items, distinct); assert_eq!(a.build.posting_tail_allocations, 0);
        assert_eq!(a.root_writes, count + jobs); assert_eq!(a.transcript_entries, jobs);
        assert!(w.head_branches <= 256 * count); assert!(w.directory_traversal.search_branches <= 256 * count);
        assert!(w.directory_traversal.insertion_inspections <= 256 * distinct);
        assert!(w.directory_traversal.differing_bytes <= 32 * distinct.saturating_sub(1));
        assert_eq!(w.transcript_capacity, jobs);
        let m = archive.memory(); let am = audit.memory();
        assert_eq!(m.source_events, count); assert_eq!(m.postings, count); assert_eq!(m.nodes, jobs); assert_eq!(m.distinct, distinct);
        assert_eq!(m.live_runs, count.count_ones() as usize); assert_eq!(am.live_runs, m.live_runs);
        assert_eq!(m.live_rows, am.live_rows); assert_eq!(m.live_row_capacity, am.live_row_capacity);
        assert!(m.live_rows <= distinct * (count.ilog2() as usize + 1));
        assert!(m.live_row_capacity <= 2 * m.live_rows);
        assert_eq!(am.heads, distinct); assert_eq!(am.publication.records, 0); assert_eq!(am.publication.tails, 0);
        assert_eq!(am.root_heights, count.ilog2() as usize + 1); assert!(am.cached_roots <= 4 * am.root_heights);
        assert_eq!(m.publication.tails, count); assert!(m.publication.records < 6 * count);
        assert!(m.heap_bytes() > m.source_heap_bytes); assert!(am.heap_bytes() > am.head_heap_bytes);
        assert_eq!(w.hashes(), distinct + count + count + self.publication_leaves + self.table_hashes + self.publication_roots + count + 2);
        assert_eq!(w.hashed_bytes(), (distinct * (b"ats-set-chain/empty/v1\0".len() + 64)
            + count * (b"ats-set-chain/step/v1\0".len() + 144)
            + (count + self.publication_leaves) * (b"ats-set-chain/leaf/v1\0".len() + 144)) as u128
            + w.intervals.hashed_bytes + w.publication.hashed_bytes());
        assert!(w.sha256_compressions() >= w.hashes() as u128);
    }
}
fn check_query(archive: &SetChainArchive, count: usize, label: usize, source: &[Event], leaves: &[SetChainLeaf]) -> SetGapProof {
    let key = key(label); let cp = archive.checkpoint(count).unwrap(); let context = archive.context();
    let expected: Vec<_> = source[..count].iter().enumerate().filter(|(_, e)| e.key == key)
        .map(|(position, e)| Occurrence { position, record: e.record }).collect();
    let (proof, values, w) = archive.history(count, &key).unwrap();
    let (latest, latest_work) = archive.latest(count, &key).unwrap();
    assert_eq!(latest, proof); assert_eq!(values, expected);
    assert!(verify_set_chain_gap_history(context, cp, &key, &proof, &values));
    assert_eq!(verify_set_chain_gap_latest(context, cp, &key, &latest), Some(expected.last().map(|v| leaves[v.position])));
    assert_eq!(w.source_reads, latest_work.source_reads + expected.len());
    assert_eq!(w.hashes(), latest_work.hashes()); assert_eq!(w.output_records, expected.len());
    assert!(w.directory_branches <= 256);
    assert!(w.posting_comparisons <= (count + 1).ilog2() as usize + 1);
    let gap = expected.last().map_or(count, |v| count - v.position - 1); let height = (gap + 2).next_power_of_two().ilog2() as usize;
    assert!(w.prefix_record_reads <= 6 * height + 1);
    assert!(latest_work.source_reads + latest_work.node_reads <= 128 * height * height);
    assert!(latest_work.hashes() <= 128 * height * height);
    assert!(latest_work.endpoint_hashes >= latest_work.opening_blocks / 2);
    assert_eq!(latest_work.opening_blocks % 2, 0);
    for start in [0, count / 2, count, count + 1] {
        let absent = start <= count && expected.last().is_none_or(|v| v.position < start);
        assert_eq!(verify_set_chain_gap_suffix_absence(context, cp, &key, start, &proof), absent);
        let generated = archive.suffix_absence(count, &key, start);
        if absent { assert_eq!(generated.unwrap().0, proof); } else { assert!(generated.is_err()); }
    }
    proof
}

#[test]
fn compact_history_queries_survive_retired_runs_and_large_future_posting_tails() {
    let log = [0x27; 32]; let context = SetChainContext::new(log); let mut checks = [0usize; 4];
    for pattern in 0..8 {
        let len = 1025usize;
        let source: Vec<_> = (0..len).map(|i| {
            let label = match pattern { 0 => i, 1 => 0, 2 => i % 7, 3 => if i % 32 == 0 { i + 1 } else { 0 },
                4 => i / 33, 5 => i * 19 % 257, 6 => if i < 65 { i % 2 } else { i + 3 }, _ => i % 257 };
            let mut e = event(i, label);
            if pattern == 7 { e.key = [0; 32]; if label > 0 { e.key[(label - 1) / 8] = 1 << (7 - (label - 1) % 8); } }
            e
        }).collect();
        let leaves = oracle::leaves(log, &source); let mut archive = SetChainArchive::new(context, 128).unwrap();
        let mut audit = SetChainAudit::new(context); let mut roots = BTreeMap::new();
        let mut distinct = BTreeSet::new(); let mut costs = Costs::default(); let mut saved = Vec::new(); let mut sources = Vec::new();
        let mut original_transcripts = Vec::new();
        for (position, &e) in source.iter().enumerate() {
            let count = position + 1; let transcript = archive.append(e, |i, t| Some(oracle::seed(i, t))).unwrap();
            assert_eq!(audit.append(e, &transcript).unwrap(), transcript.checkpoint);
            original_transcripts.push(transcript.clone());
            for height in 0..=count.trailing_zeros() {
                let interval = Interval { start: count - (1usize << height), height };
                let node = oracle::Node::build(oracle::binding(log), &leaves, interval);
                roots.insert((interval.start, height), node.root);
                if height > 0 { assert_eq!(archive.nodes.get(interval).unwrap().root, node.root); costs.close(&node); checks[0] += 1; }
            }
            assert_eq!(transcript.checkpoint, checkpoint(oracle::binding(log), count, &roots));
            distinct.insert(e.key); costs.publish(count); costs.check(&archive, &audit, count, distinct.len());
            if [1, 2, 3, 7, 17, 65, 129, 257, 513, len].contains(&count) {
                for key in [source[0].key, e.key, key(1), key(7), key(len - 1), key(len + 1)] {
                    let expected: Vec<_> = source[..count].iter().enumerate().filter(|(_, e)| e.key == key)
                        .map(|(position, e)| Occurrence { position, record: e.record }).collect();
                    let (proof, values, _) = archive.history(count, &key).unwrap(); assert_eq!(values, expected);
                    assert!(verify_set_chain_gap_history(context, transcript.checkpoint, &key, &proof, &values));
                    assert_eq!(archive.latest(count, &key).unwrap().0, proof);
                    saved.push((count, key, proof, values)); checks[1] += 1;
                }
                for p in [0, count / 2, count - 1] {
                    let proof = archive.source(count, p).unwrap().0;
                    assert_eq!(verify_set_chain_original_source(context, transcript.checkpoint, p, &proof), Some(leaves[p]));
                    sources.push((count, p, proof)); checks[2] += 1;
                }
            }
        }
        // The 1024-event run replaced all its child runs. Every old query must
        // use immutable packed/EF/inverse helpers, not those retired catalogs.
        assert_eq!(archive.frontier.len(), 2);
        assert_eq!(archive.frontier[0].0.interval(), Interval { start: 0, height: 10 });
        let mut late_audit = SetChainAudit::new(context);
        for (i, &e) in source.iter().enumerate() {
            let (t, w) = archive.transcript(i + 1).unwrap(); assert_eq!(t, original_transcripts[i]);
            assert_eq!(w.node_reads, (i + 1).trailing_zeros() as usize);
            assert_eq!(w.source_reads, 0); assert_eq!(w.hashes(), 0);
            assert_eq!(late_audit.append(e, &t).unwrap(), t.checkpoint);
        }
        assert_eq!(late_audit.work(), audit.work()); assert_eq!(late_audit.memory(), audit.memory());
        assert_eq!(archive.transcript(0).unwrap().0, SetChainAppend { checkpoint: archive.checkpoint(0).unwrap(), seeds: Vec::new() });
        for (count, key, proof, values) in saved {
            assert_eq!(archive.latest(count, &key).unwrap().0, proof);
            let (again, output, w) = archive.history(count, &key).unwrap(); assert_eq!(again, proof); assert_eq!(output, values);
            assert!(w.posting_comparisons <= (count + 1).ilog2() as usize + 1);
        }
        for (count, p, proof) in sources { assert_eq!(archive.source(count, p).unwrap().0, proof); }
        for old in [0, 1, 3, 17, 65, 257, 513, len] { for new in [old, (old + len) / 2, len] {
            let (proof, w) = archive.extension(old, new).unwrap();
            assert!(verify_set_chain_original_extension(context, archive.checkpoint(old).unwrap(), archive.checkpoint(new).unwrap(), &proof));
            assert!(w.parent_checks <= proof.old_roots.len() + proof.suffix_roots.len() + proof.merge_sets.len()); checks[3] += 1;
        } }
        if pattern == 7 {
            assert_eq!(archive.directory.get(&[0; 32]).1, 256);
            assert!(archive.work().head_branches > 256);
        }
    }
    println!("set-chain-eager-large: closed_nodes={}, retained_history_pairs={}, retained_source={}, extension={}", checks[0], checks[1], checks[2], checks[3]);
}

fn cyclic_seed(interval: Interval, mut keys: Vec<Hash>) -> Hash {
    keys.sort_unstable(); keys.dedup();
    for t in 0..4096 {
        let seed = oracle::seed(interval, t); let mut job = PackedSetJob::new(keys.clone(), seed, PackedSetMode::Root).unwrap();
        job.advance_graph(usize::MAX).unwrap(); if job.is_cyclic() { return seed; }
    }
    panic!("cyclic finite fixture not found")
}
#[test]
fn failed_future_append_preserves_old_proofs_and_charges_partial_sampler_work() {
    let log = [0x47; 32]; let context = SetChainContext::new(log); let source: Vec<_> = (0..8).map(|i| event(i, i % 4)).collect();
    let leaves = oracle::leaves(log, &source); let mut checks = [0usize; 3];
    for failure in 0..3 {
        let mut archive = SetChainArchive::new(context, if failure == 1 { 1 } else { 128 }).unwrap();
        // Select a known successful seed even when the producer's cap is one.
        let selected = |i: Interval, _| Some(oracle::Node::build(oracle::binding(log), &leaves, i).set.unwrap().root().seed);
        for &e in &source[..7] { archive.append(e, selected).unwrap(); }
        let old = archive.current().unwrap(); let before = archive.work();
        let saved: Vec<_> = (0..=7).flat_map(|t| (0..5).map(move |k| (t, k)))
            .map(|(t, k)| (t, k, archive.latest(t, &key(k)).unwrap().0)).collect();
        let saved_source: Vec<_> = (1..=7).flat_map(|t| (0..t).map(move |p| (t, p)))
            .map(|(t, p)| (t, p, archive.source(t, p).unwrap().0)).collect();
        let saved_extensions: Vec<_> = (0..=7).flat_map(|t| (0..=t).map(move |m| (m, t)))
            .map(|(m, t)| (m, t, archive.extension(m, t).unwrap().0)).collect();
        let target = Interval { start: 4, height: 2 }; let cycle = cyclic_seed(target, (0..4).map(key).collect());
        let outcome = catch_unwind(AssertUnwindSafe(|| archive.append(source[7], |i, t| {
            if i == target { match failure { 0 => None, 1 => Some(cycle), _ => panic!("fixture sampler unwind") } }
            else { selected(i, t) }
        })));
        match failure {
            0 => assert_eq!(outcome.unwrap(), Err(SetChainArchiveError::Interval(SetIntervalError::UnavailableSeed))),
            1 => assert_eq!(outcome.unwrap(), Err(SetChainArchiveError::Interval(SetIntervalError::TrialLimit))),
            _ => assert!(outcome.is_err()),
        }
        assert_eq!(archive.current(), Err(SetChainArchiveError::Failed)); assert_eq!(archive.checkpoint(7).unwrap(), old);
        assert!(archive.checkpoint(8).is_err()); assert_eq!(archive.append(source[7], selected), Err(SetChainArchiveError::Failed));
        let after = archive.work(); assert_eq!(after.events, before.events); assert_eq!(after.chain_hashes, before.chain_hashes + 1);
        assert_eq!(after.intervals.jobs, before.intervals.jobs + 2);
        assert_eq!(after.intervals.completed, before.intervals.completed + 1);
        assert_eq!(after.intervals.seed_requests, before.intervals.seed_requests + 2);
        assert_eq!(after.intervals.trials, before.intervals.trials + 1 + usize::from(failure == 1));
        assert!(after.intervals.prepare_steps > before.intervals.prepare_steps);
        assert_eq!(after.publication, before.publication);
        for (t, k, proof) in saved {
            assert_eq!(archive.latest(t, &key(k)).unwrap().0, proof);
            let (history, values, _) = archive.history(t, &key(k)).unwrap(); assert_eq!(history, proof);
            assert!(verify_set_chain_gap_history(context, archive.checkpoint(t).unwrap(), &key(k), &history, &values)); checks[0] += 1;
        }
        for (t, p, proof) in saved_source { assert_eq!(archive.source(t, p).unwrap().0, proof); checks[1] += 1; }
        for (m, t, proof) in saved_extensions { assert_eq!(archive.extension(m, t).unwrap().0, proof); checks[2] += 1; }
    }
    assert!(SetChainArchive::new(context, 0).is_err());
    println!("set-chain-eager-failures: 3 sampler failures, history={}, source={}, extension={} original proofs retained", checks[0], checks[1], checks[2]);
}

#[test]
fn own_source_audit_rejects_malformed_or_changed_transcripts_and_poisoned_current_use() {
    let context = SetChainContext::new([0x36; 32]); let source: Vec<_> = (0..9).map(|i| event(i, i % 4)).collect();
    let mut archive = SetChainArchive::new(context, 128).unwrap();
    let transcripts: Vec<_> = source.iter().map(|&e| archive.append(e, |i, t| Some(oracle::seed(i, t))).unwrap()).collect();
    let mut checks = 0;
    for mutation in 0..8 {
        let mut audit = SetChainAudit::new(context);
        for i in 0..7 { audit.append(source[i], &transcripts[i]).unwrap(); }
        let mut t = transcripts[7].clone(); let mut e = source[7];
        match mutation {
            0 => { t.seeds.pop(); }, 1 => t.seeds.push(t.seeds[0]), 2 => t.seeds.swap(0, 1),
            3 => t.seeds[0].interval.start += 2, 4 => t.checkpoint.count += 1, 5 => t.checkpoint.root[0] ^= 1,
            6 => e.record[0] ^= 1,
            _ => { let i = t.seeds[0].interval; let keys = source[i.start..i.end().unwrap()].iter().map(|e| e.key).collect();
                t.seeds[0].seed = cyclic_seed(i, keys); }
        }
        assert!(audit.append(e, &t).is_err()); assert_eq!(audit.current(), Err(SetChainArchiveError::Failed));
        assert_eq!(audit.append(source[8], &transcripts[8]), Err(SetChainArchiveError::Failed)); checks += 1;
    }
    // A different legitimate seed can be invisible until its delayed interval
    // first participates in the checkpoint. Own-state audit must reject then.
    let mut alternate = transcripts.clone(); let interval = alternate[1].seeds[0].interval;
    for t in 128..1024 {
        let seed = oracle::seed(interval, t); let mut keys = vec![key(0), key(1)]; keys.sort_unstable();
        let mut job = PackedSetJob::new(keys, seed, PackedSetMode::Root).unwrap(); job.advance_graph(usize::MAX).unwrap();
        if job.is_cyclic() { continue; }
        alternate[1].seeds[0].seed = seed; break;
    }
    let mut audit = SetChainAudit::new(context); let mut rejected = None;
    for i in 0..source.len() { if audit.append(source[i], &alternate[i]).is_err() { rejected = Some(i + 1); break; } }
    assert_eq!(rejected, Some(4)); checks += 1;
    assert!(archive.source(3, 3).is_err()); assert!(archive.latest(10, &key(0)).is_err()); assert!(archive.extension(8, 7).is_err());
    println!("set-chain-eager-audit: {checks} altered transcript/source rejections including delayed seed binding");
}

#[test]
fn real_archive_and_own_source_audit_match_literal_original_roots_and_old_queries() {
    let log = [0x63; 32]; let context = SetChainContext::new(log); let mut cases = [0usize; 5];
    for len in 0..=6usize { for bits in 0..1usize << len {
        let source: Vec<_> = (0..len).map(|i| event(i, (bits >> i) & 1)).collect(); let leaves = oracle::leaves(log, &source);
        let mut archive = SetChainArchive::new(context, 128).unwrap(); let mut audit = SetChainAudit::new(context);
        let mut roots = BTreeMap::new(); let mut distinct = BTreeSet::new(); let mut costs = Costs::default(); let mut saved = Vec::new();
        assert_eq!(archive.current().unwrap(), checkpoint(oracle::binding(log), 0, &roots));
        for (i, &e) in source.iter().enumerate() {
            let count = i + 1; let transcript = archive.append(e, |i, t| Some(oracle::seed(i, t))).unwrap();
            assert_eq!(audit.append(e, &transcript).unwrap(), transcript.checkpoint);
            for height in 0..=count.trailing_zeros() {
                let interval = Interval { start: count - (1usize << height), height };
                let node = oracle::Node::build(oracle::binding(log), &leaves, interval);
                if height > 0 {
                    assert_eq!(archive.nodes.get(interval).unwrap().root, node.root); costs.close(&node);
                    assert_eq!(transcript.seeds[height as usize - 1], SetChainSeed { interval, seed: node.set.as_ref().unwrap().root().seed });
                    cases[1] += 1;
                }
                roots.insert((interval.start, interval.height), node.root);
            }
            assert_eq!(transcript.checkpoint, checkpoint(oracle::binding(log), count, &roots)); cases[0] += 1;
            costs.publish(count); distinct.insert(e.key); costs.check(&archive, &audit, count, distinct.len());
            for label in 0..3 { saved.push((count, label, check_query(&archive, count, label, &source, &leaves))); cases[2] += 1; }
            for p in 0..count {
                let (proof, _) = archive.source(count, p).unwrap();
                assert_eq!(verify_set_chain_original_source(context, transcript.checkpoint, p, &proof), Some(leaves[p])); cases[3] += 1;
            }
            for old in 0..=count {
                let proof = archive.extension(old, count).unwrap().0;
                assert!(verify_set_chain_original_extension(context, archive.checkpoint(old).unwrap(), transcript.checkpoint, &proof)); cases[4] += 1;
            }
        }
        for (count, label, original) in saved {
            assert_eq!(archive.latest(count, &key(label)).unwrap().0, original);
            assert_eq!(check_query(&archive, count, label, &source, &leaves), original);
        }
        for label in 0..3 { check_query(&archive, 0, label, &source, &leaves); }
    } }
    println!("set-chain-eager-small: checkpoints={}, closed_nodes={}, query_pairs={}, source={}, extension={}",
        cases[0], cases[1], cases[2], cases[3], cases[4]);
}
