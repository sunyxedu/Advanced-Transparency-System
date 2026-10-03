use super::*;
use crate::set_chain_oracle as oracle;
use std::collections::{BTreeMap, BTreeSet};
use std::panic::{AssertUnwindSafe, catch_unwind};

fn key(i: usize) -> Hash { oracle::hash(&[b"scheduled-set-key", &(i as u64).to_be_bytes()]) }
fn event(i: usize, label: usize) -> Event { Event { key: key(label), record: oracle::hash(&[b"scheduled-set-value", &(i as u64).to_be_bytes()]) } }
fn seed(i: Interval, t: usize) -> Option<Hash> { Some(oracle::seed(i, t)) }
fn expected_disclosures(count: usize) -> Vec<Interval> {
    let mut out = Vec::new();
    for height in 1..usize::BITS {
        let mass = 1usize << height; if mass > count { break; }
        let delay = if height == 1 { 1 } else { 3 * mass / 4 };
        if let Some(end) = count.checked_sub(delay) {
            if end >= mass && end % mass == 0 { out.push(Interval { start: end - mass, height }); }
        }
    }
    out
}
fn expected_starts(count: usize) -> Vec<Interval> {
    let mut out = Vec::new();
    for height in 1..usize::BITS {
        let mass = 1usize << height; if mass > count { break; }
        let delay = if height == 1 { 1 } else { mass / 2 + 1 };
        if let Some(end) = count.checked_sub(delay) {
            if end >= mass && end % mass == 0 { out.push(Interval { start: end - mass, height }); }
        }
    }
    out
}
fn check_controller(c: &Controller, ledger: SetChainIntervalWork, count: usize, distinct: usize) {
    let m = c.memory(); assert_eq!(ledger.jobs, c.work.jobs_started); assert_eq!(ledger.completed, c.work.jobs_completed);
    assert_eq!(m.pending_jobs + c.work.jobs_completed, c.work.jobs_started);
    assert_eq!(c.work.queue_pops, 2 * c.work.jobs_started);
    assert_eq!(c.work.queue_pushes, count + c.work.jobs_completed);
    assert_eq!(m.queued_runs, c.work.queue_pushes - c.work.queue_pops);
    assert!(c.work.peak_queue_len <= 4); assert!(m.pending_jobs <= m.height_rows);
    assert!(m.height_rows <= count.ilog2() as usize + 1); assert!(m.row_capacity < 2 * m.height_rows + 1);
    assert!(c.work.level_items_at_growth < 2 * m.height_rows);
    let rows_bound: usize = (0..m.height_rows).map(|h| distinct.min(1usize << h)).sum();
    assert!(m.queued_rows <= 4 * rows_bound); assert!(m.queued_row_capacity <= 8 * rows_bound);
    assert!(m.job_heap_bytes <= 10000 * rows_bound);
    assert_eq!(m.pending_jobs, c.levels.iter().filter(|l| l.job.is_some()).count());
    assert!(c.work.prepare_visits <= ledger.prepare_steps);
    // A root-only audit's visits may execute either phase in this window.
    assert!(c.work.finalize_visits <= ledger.prepare_steps + ledger.finalize_steps);
    for (height, level) in c.levels.iter().enumerate() {
        let preparing = c.preparing & (1usize << height) != 0; let finalizing = c.finalizing & (1usize << height) != 0;
        if level.job.is_none() { assert!(!preparing && !finalizing); }
        if let Some(job) = &level.job { assert_eq!(job.interval().height as usize, height); assert!(!job.complete()); }
    }
}
fn query_pair(p: &ScheduledSetChainArchive, eager: &SetChainArchive, count: usize, key: Hash, source: &[Event]) -> SetGapProof {
    let cp = p.checkpoint(count).unwrap(); let (proof, values, work) = p.history(count, &key).unwrap();
    let expected: Vec<_> = source[..count].iter().enumerate().filter(|(_, e)| e.key == key)
        .map(|(position, e)| Occurrence { position, record: e.record }).collect();
    assert_eq!(values, expected); assert_eq!(p.latest(count, &key).unwrap().0, proof);
    assert_eq!(eager.history(count, &key).unwrap(), (proof.clone(), values.clone(), work));
    assert!(verify_set_chain_gap_history(p.context(), cp, &key, &proof, &values));
    for start in [0, count / 2, count, count + 1] {
        let absent = start <= count && values.last().is_none_or(|v| v.position < start);
        assert_eq!(verify_set_chain_gap_suffix_absence(p.context(), cp, &key, start, &proof), absent);
        if absent { assert_eq!(p.suffix_absence(count, &key, start).unwrap().0, proof); }
        else { assert!(p.suffix_absence(count, &key, start).is_err()); }
    }
    proof
}

#[test]
fn scheduled_source_roots_and_all_old_queries_match_independent_intervals_and_eager_grammar() {
    let log = [0x81; 32]; let context = SetChainContext::new(log); let schedule = SetChainSchedule::new(context, 1).unwrap();
    let mut cases = [0usize; 9];
    for pattern in 0..8 {
        let len = 1025usize; let source: Vec<_> = (0..len).map(|i| event(i, match pattern {
            0 => i, 1 => 0, 2 => i % 7, 3 => if i % 32 == 0 { i + 1 } else { 0 }, 4 => i / 33,
            5 => i * 19 % 257, 6 => if i < 65 { i % 2 } else { i + 3 }, _ => i % 257,
        })).collect();
        let leaves = oracle::leaves(log, &source); let mut p = ScheduledSetChainArchive::new(schedule);
        let mut a = ScheduledSetChainAudit::new(schedule); let mut eager = SetChainArchive::new(context, 256).unwrap();
        let mut distinct = BTreeSet::new(); let mut saved = Vec::new(); let mut saved_source = Vec::new();
        let mut roots = BTreeMap::new(); let mut disclosed = 0; let mut started = 0; let mut transcripts = Vec::new();
        for (i, &event) in source.iter().enumerate() {
            let n = i + 1; distinct.insert(event.key);
            let before = p.work(); let control_before = p.control_work(); let audit_before = a.work();
            let reference = eager.append(event, seed).unwrap(); let transcript = p.append(event, seed).unwrap();
            assert_eq!(transcript.checkpoint, reference.checkpoint); cases[0] += 1;
            assert_eq!(a.append(event, &transcript).unwrap(), transcript.checkpoint);
            let intervals = expected_disclosures(n); assert_eq!(transcript.disclosures.iter().map(|s| s.interval).collect::<Vec<_>>(), intervals);
            if intervals.len() == 2 { cases[6] += 1; } disclosed += intervals.len(); started += expected_starts(n).len();
            for disclosure in &transcript.disclosures {
                let node = oracle::Node::build(oracle::binding(log), &leaves, disclosure.interval);
                assert_eq!(node.set.as_ref().unwrap().root().seed, disclosure.seed);
                roots.insert((disclosure.interval.start, disclosure.interval.height), node.root); cases[1] += 1;
            }
            let w = p.work(); let cw = p.control_work(); let aw = a.work();
            let prep = w.intervals.prepare_steps - before.intervals.prepare_steps;
            let finalization = w.intervals.finalize_steps - before.intervals.finalize_steps;
            assert!(prep <= schedule.prepare_step_limit(n)); assert!((prep + finalization) as u128 <= schedule.producer_step_limit(n));
            assert!((aw.build.intervals.prepare_steps + aw.build.intervals.finalize_steps
                - audit_before.build.intervals.prepare_steps - audit_before.build.intervals.finalize_steps) as u128 <= schedule.audit_step_limit(n));
            if p.control.preparing != 0 { assert_eq!(prep, schedule.prepare_step_limit(n)); cases[7] += 1; }
            let fvisits = cw.finalize_visits - control_before.finalize_visits;
            let complete = cw.jobs_completed - control_before.jobs_completed;
            assert!(finalization >= 920 * fvisits.saturating_sub(complete));
            cases[8] += fvisits.saturating_sub(complete);
            assert_eq!((cw.appends, cw.release_checks, cw.phase_checks, cw.disclosure_checks), (n, n, n, n));
            assert_eq!(cw.jobs_started, started); assert_eq!(cw.disclosed, disclosed);
            assert_eq!(w.transcript_capacity, disclosed); assert_eq!(w.events, n);
            assert_eq!(aw.transcript_entries, disclosed); assert_eq!(w.publication, eager.work().publication);
            assert_eq!(w.source_storage, eager.work().source_storage); assert_eq!(w.directory_traversal, eager.work().directory_traversal);
            assert_eq!(w.leaf_hashes, eager.work().leaf_hashes); assert_eq!(w.source_reads, eager.work().source_reads);
            assert_eq!(w.intervals.completed, p.core.nodes.iter().count());
            assert_eq!(aw.build.intervals.trials, aw.build.intervals.jobs - a.control.levels.iter()
                .filter_map(|l| l.job.as_ref()).filter(|j| j.work().trials == 0).count());
            check_controller(&p.control, w.intervals, n, distinct.len()); check_controller(&a.control, aw.build.intervals, n, distinct.len());
            let m = p.memory(); let am = a.memory(); assert_eq!(m.archive.live_runs, 0); assert_eq!(am.audit.live_runs, 0);
            assert_eq!(am.audit.publication.records, 0); assert_eq!(am.audit.publication.tails, 0); assert_eq!(am.audit.heads, distinct.len());
            assert!(am.audit.cached_roots <= 4 * am.audit.root_heights);
            for root in SetReadyRange::new(0, n, n).unwrap().filter(|i| i.height > 0) {
                assert_eq!(p.core.nodes.get(root).unwrap().root, roots[&(root.start, root.height)]);
            }
            assert_eq!(p.transcript(n).unwrap().0, transcript); transcripts.push(transcript);
            if [1, 2, 3, 7, 17, 65, 129, 257, 513, len].contains(&n) {
                for key in [source[0].key, event.key, key(1), key(7), key(len + 1)] {
                    saved.push((n, key, query_pair(&p, &eager, n, key, &source))); cases[2] += 1;
                }
                for pos in [0, n / 2, n - 1] {
                    let proof = p.source(n, pos).unwrap(); assert_eq!(proof, eager.source(n, pos).unwrap());
                    assert_eq!(verify_set_chain_original_source(context, p.checkpoint(n).unwrap(), pos, &proof.0), Some(leaves[pos]));
                    saved_source.push((n, pos, proof.0)); cases[3] += 1;
                }
            }
        }
        for (n, key, proof) in saved { assert_eq!(p.latest(n, &key).unwrap().0, proof); query_pair(&p, &eager, n, key, &source); }
        for (n, pos, proof) in saved_source { assert_eq!(p.source(n, pos).unwrap().0, proof); }
        for old in [0, 1, 3, 17, 65, 257, 513, len] { for new in [old, (old + len) / 2, len] {
            let proof = p.extension(old, new).unwrap(); assert_eq!(proof, eager.extension(old, new).unwrap());
            assert!(verify_set_chain_original_extension(context, p.checkpoint(old).unwrap(), p.checkpoint(new).unwrap(), &proof.0)); cases[4] += 1;
        } }
        let mut late = ScheduledSetChainAudit::new(schedule);
        for (i, &event) in source.iter().enumerate() {
            let t = p.transcript(i + 1).unwrap(); assert_eq!(t.0, transcripts[i]);
            assert!(t.1.node_reads <= 2 && t.1.disclosure_reads <= 2); assert_eq!(t.1.hashes(), 0);
            late.append(event, &t.0).unwrap(); cases[5] += 1;
        }
        assert_eq!(late.work(), a.work()); assert_eq!(late.control_work(), a.control_work()); assert_eq!(late.memory(), a.memory());
        if pattern == 1 {
            // Every one-key job completes each producer phase in one visit.
            // Waiting for disclosure/deadline therefore incurs zero polling.
            let c = p.control_work(); assert_eq!(c.prepare_visits, c.jobs_started); assert_eq!(c.finalize_visits, c.jobs_completed);
            assert!(c.prepare_visits + c.finalize_visits < 2 * len);
        }
    }
    assert!(cases[7] > 0 && cases[8] > 0);
    println!("set-chain-scheduled: checkpoints={}, oracle_nodes={}, retained_history={}, retained_source={}, extensions={}, late_replay={}, double_disclosures={}, preparation_preemptions={}, unfinished_final_visits={}",
        cases[0], cases[1], cases[2], cases[3], cases[4], cases[5], cases[6], cases[7], cases[8]);
}

fn cyclic(interval: Interval, source: &[Event]) -> Hash {
    let mut keys: Vec<_> = source[interval.start..interval.end().unwrap()].iter().map(|e| e.key).collect();
    keys.sort_unstable(); keys.dedup();
    for t in 0..4096 {
        let seed = oracle::seed(interval, t); let mut job = PackedSetJob::new(keys.clone(), seed, PackedSetMode::Root).unwrap();
        job.advance_graph(usize::MAX).unwrap(); if job.is_cyclic() { return seed; }
    }
    panic!("finite cyclic fixture unavailable")
}
#[test]
fn scheduled_failures_keep_partial_work_and_all_original_proofs_and_disclosures() {
    let context = SetChainContext::new([0x82; 32]); let schedule = SetChainSchedule::new(context, 1).unwrap();
    let source: Vec<_> = (0..9).map(|i| event(i, i % 4)).collect(); let target = Interval { start: 4, height: 1 };
    let bad_seed = cyclic(target, &source); let mut cases = [0usize; 4];
    for failure in 0..7 {
        let last = if failure >= 5 { 7 } else { 6 }; let mut p = ScheduledSetChainArchive::new(schedule);
        for &event in &source[..last] { p.append(event, seed).unwrap(); }
        let histories: Vec<_> = (0..=last).flat_map(|t| (0..5).map(move |k| (t, k)))
            .map(|(t, k)| (t, k, p.history(t, &key(k)).unwrap())).collect();
        let sources: Vec<_> = (1..=last).flat_map(|t| (0..t).map(move |pos| (t, pos)))
            .map(|(t, pos)| (t, pos, p.source(t, pos).unwrap())).collect();
        let extensions: Vec<_> = (0..=last).flat_map(|t| (0..=t).map(move |m| (m, t)))
            .map(|(m, t)| (m, t, p.extension(m, t).unwrap())).collect();
        let transcripts: Vec<_> = (0..=last).map(|t| p.transcript(t).unwrap().0).collect();
        let before = p.work(); let old = p.current().unwrap();
        let preparation = match failure { 3 => 0, 4 => 30, _ => usize::MAX };
        let finalization = match failure { 5 => 0, 6 => 3, _ => usize::MAX };
        let result = catch_unwind(AssertUnwindSafe(|| p.append_budgeted(source[last], |i, t| {
            if i == target { match failure { 0 => None, 1 => Some(bad_seed), 2 => panic!("scheduled fixture sampler unwind"), _ => seed(i, t) } }
            else { seed(i, t) }
        }, preparation, finalization)));
        match failure {
            0 => assert_eq!(result.unwrap(), Err(SetChainArchiveError::Interval(SetIntervalError::UnavailableSeed))),
            1 => assert_eq!(result.unwrap(), Err(SetChainArchiveError::Interval(SetIntervalError::TrialLimit))),
            2 => assert!(result.is_err()),
            3 | 4 => assert_eq!(result.unwrap(), Err(SetChainArchiveError::PreparationDeadline(target))),
            _ => assert_eq!(result.unwrap(), Err(SetChainArchiveError::FinalizationDeadline(target))),
        }
        let after = p.work(); assert_eq!(p.current(), Err(SetChainArchiveError::Failed)); assert_eq!(p.checkpoint(last).unwrap(), old);
        assert!(p.checkpoint(last + 1).is_err()); assert_eq!(p.append(source[last], seed), Err(SetChainArchiveError::Failed));
        assert_eq!(after.events, before.events); assert_eq!(after.chain_hashes, before.chain_hashes + 1);
        assert_eq!(after.publication, before.publication);
        if failure == 0 || failure == 2 { assert_eq!(after.intervals.seed_requests, before.intervals.seed_requests + 1); }
        if failure == 1 { assert_eq!(after.intervals.trials - before.intervals.trials, schedule.window(target).unwrap().trial_limit); }
        if failure == 3 || failure == 4 { assert_eq!(after.intervals.prepare_steps - before.intervals.prepare_steps, preparation); }
        if failure >= 5 { assert_eq!(after.intervals.finalize_steps - before.intervals.finalize_steps, finalization); }
        if failure == 4 { assert!(after.intervals.hashes > before.intervals.hashes); }
        for (t, k, proof) in histories {
            let (again, values, work) = p.history(t, &key(k)).unwrap(); assert_eq!(again, proof.0); assert_eq!(values, proof.1);
            assert!(work.posting_comparisons <= (t + 1).ilog2() as usize + 1); cases[0] += 1;
        }
        for (t, pos, proof) in sources { assert_eq!(p.source(t, pos).unwrap(), proof); cases[1] += 1; }
        for (m, t, proof) in extensions { assert_eq!(p.extension(m, t).unwrap(), proof); cases[2] += 1; }
        for (t, transcript) in transcripts.into_iter().enumerate() { assert_eq!(p.transcript(t).unwrap().0, transcript); cases[3] += 1; }
        if failure >= 5 { assert!(p.transcript(7).unwrap().1.disclosure_reads > 0); }
    }
    println!("set-chain-scheduled-failures: 7 producer faults, retained_history={}, source={}, extension={}, disclosures={}", cases[0], cases[1], cases[2], cases[3]);
}

#[test]
fn scheduled_audit_rejects_bad_source_disclosures_and_missed_deadlines_before_current_use() {
    let context = SetChainContext::new([0x83; 32]); let schedule = SetChainSchedule::new(context, 1).unwrap();
    let source: Vec<_> = (0..10).map(|i| event(i, i % 4)).collect(); let mut p = ScheduledSetChainArchive::new(schedule);
    let transcripts: Vec<_> = source.iter().map(|&e| p.append(e, seed).unwrap()).collect(); let mut cases = 0;
    for mutation in 0..9 {
        let mut a = ScheduledSetChainAudit::new(schedule);
        for i in 0..6 { a.append(source[i], &transcripts[i]).unwrap(); }
        let mut transcript = transcripts[6].clone(); assert_eq!(transcript.disclosures.len(), 2); let mut e = source[6];
        match mutation {
            0 => { transcript.disclosures.pop(); }, 1 => transcript.disclosures.push(transcript.disclosures[0]),
            2 => transcript.disclosures.swap(0, 1), 3 => transcript.disclosures[0].interval.start += 2,
            4 => transcript.checkpoint.count += 1, 5 => transcript.checkpoint.root[0] ^= 1, 6 => e.record[0] ^= 1,
            7 => { let i = transcript.disclosures[0].interval; transcript.disclosures[0].seed = cyclic(i, &source); },
            _ => {
                let interval = transcript.disclosures[0].interval;
                let mut keys: Vec<_> = source[interval.start..interval.end().unwrap()].iter().map(|e| e.key).collect();
                keys.sort_unstable(); keys.dedup(); let mut changed = false;
                for t in 128..1024 {
                    let seed = oracle::seed(interval, t); let mut j = PackedSetJob::new(keys.clone(), seed, PackedSetMode::Root).unwrap();
                    j.advance_graph(usize::MAX).unwrap();
                    if !j.is_cyclic() { transcript.disclosures[0].seed = seed; changed = true; break; }
                }
                assert!(changed);
            }
        }
        let accepted = a.append(e, &transcript);
        if mutation < 7 { assert!(accepted.is_err()); }
        else {
            assert_eq!(accepted.unwrap(), transcripts[6].checkpoint);
            // A disclosed seed is used in the following finalization window.
            assert!(a.append(source[7], &transcripts[7]).is_err());
        }
        assert_eq!(a.current(), Err(SetChainArchiveError::Failed));
        assert_eq!(a.append(source[8], &transcripts[8]), Err(SetChainArchiveError::Failed)); cases += 1;
    }
    for budget in [0, 30] {
        let mut a = ScheduledSetChainAudit::new(schedule);
        for i in 0..7 { a.append(source[i], &transcripts[i]).unwrap(); }
        let before = a.work();
        assert_eq!(a.append_budgeted(source[7], &transcripts[7], budget),
            Err(SetChainArchiveError::FinalizationDeadline(Interval { start: 4, height: 1 })));
        let after = a.work(); assert_eq!(after.build.events, before.build.events);
        assert_eq!(after.build.intervals.prepare_steps + after.build.intervals.finalize_steps
            - before.build.intervals.prepare_steps - before.build.intervals.finalize_steps, budget);
        assert_eq!(a.current(), Err(SetChainArchiveError::Failed)); cases += 1;
    }
    println!("set-chain-scheduled-audit: {cases} malformed/source/seed/deadline faults, including delayed seed binding");
}

#[test]
fn scheduled_incremental_hash_ledger_equals_completed_formulas_plus_live_job_work() {
    let context = SetChainContext::new([0x84; 32]); let schedule = SetChainSchedule::new(context, 1).unwrap();
    let mut p = ScheduledSetChainArchive::new(schedule); let mut known = BTreeSet::new();
    let mut complete_hashes = 0; let mut complete_bytes = 0u128; let mut complete_compressions = 0u128; let mut checks = 0;
    for i in 0..1025 {
        p.append(event(i, i % 113), seed).unwrap();
        for node in p.core.nodes.iter() {
            let interval = node.table.interval();
            if !known.insert((interval.start, interval.height)) { continue; }
            let set = node.table.set().root(); let blocks = node.table.set().memory().padded_block_bits / 256;
            let trials = (0..256).position(|t| oracle::seed(interval, t) == set.seed).unwrap() + 1;
            let terms = [((trials + 1) * set.distinct, b"ats-packed-set/key/v1\0".len() + 64),
                (blocks, b"ats-packed-set/block/v1\0".len() + 48), (blocks - 1, b"ats-packed-set/node/v1\0".len() + 64),
                (1, b"ats-packed-set/root/v1\0".len() + 104), (1, b"ats-set-chain/branch/v1\0".len() + 144)];
            for (calls, bytes) in terms {
                complete_hashes += calls; complete_bytes += (calls * bytes) as u128;
                complete_compressions += calls as u128 * (bytes as u128 + 9).div_ceil(64);
            }
        }
        let mut hashes = complete_hashes; let mut bytes = complete_bytes; let mut compressions = complete_compressions;
        for job in p.control.levels.iter().filter_map(|l| l.job.as_ref()) {
            let work = job.work(); hashes += work.hashes(); bytes += work.hashed_bytes(); compressions += work.sha256_compressions();
        }
        let work = p.work().intervals;
        assert_eq!(work.hashes, hashes); assert_eq!(work.hashed_bytes, bytes); assert_eq!(work.sha256_compressions, compressions); checks += 1;
    }
    println!("set-chain-scheduled-ledger: {checks} partial/completed interval hash-byte/compression checks");
}

#[test]
fn availability_budgets_preserve_original_roots_and_disclosure_meaning() {
    let context = SetChainContext::new([0x85; 32]); let mut reference = None; let mut checks = 0;
    for bits in [1u16, 128, u16::MAX] {
        let schedule = SetChainSchedule::new(context, bits).unwrap(); let mut p = ScheduledSetChainArchive::new(schedule);
        let mut a = ScheduledSetChainAudit::new(schedule); let mut transcript = Vec::new();
        for i in 0..513 {
            let e = event(i, i % 193); let t = p.append(e, seed).unwrap(); a.append(e, &t).unwrap(); transcript.push(t); checks += 1;
        }
        if let Some(ref prior) = reference { assert_eq!(&transcript, prior); }
        else { reference = Some(transcript); }
        assert_eq!(p.current().unwrap(), a.current().unwrap());
    }
    println!("set-chain-scheduled-parameters: {checks} original checkpoints across s=1,128,65535");
}
