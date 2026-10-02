use super::*;
use crate::perfect_oracle::{self as oracle, Oracle, events};
use std::collections::{BTreeMap, BTreeSet};

fn seed(interval: Interval, attempt: usize) -> Hash {
    let mut bytes = b"perfect-protocol-fixture/".to_vec();
    for n in [interval.start, interval.height as usize, attempt] { bytes.extend((n as u64).to_be_bytes()); } oracle::digest(&bytes)
}
fn source(input: &[Event]) -> (Segments<Event>, Directory, BTreeMap<Hash, usize>) {
    let mut events = Segments::default(); let mut directory = Directory::default(); let mut ids = BTreeMap::new();
    for (position, &event) in input.iter().enumerate() {
        events.push(event).unwrap(); ids.insert(event.key, directory.append(event.key, position).unwrap());
    } (events, directory, ids)
}
fn rows(reference: &Oracle, interval: Interval, ids: &BTreeMap<Hash, usize>) -> Vec<RunEntry> {
    reference.node(interval).entries.iter().map(|e| RunEntry { group: e.group, posting: ids[&e.key] }).collect()
}
#[derive(Default)]
struct Model {
    seeds: Vec<Hash>, graph_steps: usize, slot_steps: usize, slot_allocations: usize,
    slot_hashes: usize, slot_bytes: u128, slot_compressions: u128,
    select_steps: usize, select_allocations: usize, inverse_steps: usize, inverse_allocations: usize,
}
fn model(reference: &Oracle, interval: Interval) -> Model {
    let node = reference.node(interval); let Some(header) = node.header else { return Model::default(); };
    let d = node.entries.len(); let m = 1usize << interval.height; let r = header.slots.vertices().unwrap();
    let input: Vec<_> = node.entries.iter().map(|e| (e.key, e.group.count)).collect(); let mut model = Model::default();
    let table = loop {
        assert!(model.seeds.len() < 128); let s = seed(interval, model.seeds.len()); model.seeds.push(s);
        let (table, work) = PerfectSlotTable::attempt(&input, s).unwrap();
        model.graph_steps += 2 * d + 2 * r + work.queue_pops + 4;
        model.slot_hashes += work.hashes(); model.slot_bytes += work.hashed_bytes(); model.slot_compressions += work.sha256_compressions();
        if let Some(table) = table {
            let root = table.root(); assert_eq!(root, header.slots);
            let blocks = root.orientation.bit_len.div_ceil(256) + root.counters.bit_len.div_ceil(256);
            let packed = root.orientation.bit_len.div_ceil(64) + root.counters.bit_len.div_ceil(64);
            model.slot_steps = d + 4 * r + r.div_ceil(64) + work.pivots.steps + packed + 4 * blocks + 10;
            model.slot_allocations += 13 + work.pivots.allocations + usize::from(root.orientation.bit_len > 256) + usize::from(root.counters.bit_len > 256);
            break table;
        } else { model.slot_allocations += 5; }
    };
    // Expected representatives use independently sorted literal source positions.
    let mut positions: Vec<_> = node.entries.iter().map(|e| e.group.first - interval.start).collect(); positions.sort_unstable();
    let (index, work) = SelectIndex::new_owned(m, positions).unwrap(); model.select_steps = work.steps; model.select_allocations = work.allocations;
    let (inverse, work) = ImplicitInverseIndex::new(d, interval.height as usize,
        |i| table.ordinal(&reference.events[interval.start + index.select(i).unwrap()].key)).unwrap();
    let pointers = inverse.memory().pointer_bits.div_ceil(64);
    model.inverse_steps = 4 * d + 2 * d.div_ceil(64) + work.shortcuts + pointers + 4;
    model.inverse_allocations = 5 + usize::from(pointers > 0); model
}
fn state(job: &PerfectIntervalJob) -> (PerfectIntervalStage, PerfectWork, usize, Option<Hash>, Option<Hash>) {
    (job.stage(), job.work(), job.heap_bytes(), job.root(), job.accepted_seed())
}
fn observed_heap(job: &PerfectIntervalJob) -> usize {
    let mut bytes = job.heap_bytes();
    if let Some(slot) = &job.slot { bytes = bytes.max(job.heap_bytes() - slot.heap_bytes() + slot.work().peak_heap_bytes); }
    if let Some(inverse) = &job.inverse_job { bytes = bytes.max(job.heap_bytes() - inverse.heap_bytes() + inverse.work().peak_heap_bytes); }
    bytes
}
fn check(reference: &Oracle, interval: Interval, events: &Segments<Event>, directory: &Directory, ids: &BTreeMap<Hash, usize>,
    model: &Model, budget: usize, stages: &mut BTreeSet<String>) -> usize
{
    let node = reference.node(interval); let d = node.entries.len(); let g = node.born.len(); let m = 1usize << interval.height;
    let (a, b) = interval.children().unwrap(); let roots = [reference.root(a), reference.root(b)];
    let mut job = PerfectIntervalJob::new(reference.context, interval, rows(reference, a, ids), rows(reference, b, ids), roots, 128).unwrap();
    let mut peak = job.heap_bytes(); let initial = state(&job);
    assert_eq!(job.advance_finalize(events, directory, 1), Err(PerfectArchiveError::WrongPhase)); assert_eq!(state(&job), initial);
    let mut calls = 0;
    while !job.prepared() {
        stages.insert(format!("{:?}", job.stage())); let before = state(&job); assert_eq!(job.root(), None);
        assert_eq!(job.advance_prepare(directory, 0, &mut |_, _| panic!()), Ok(0)); assert_eq!(state(&job), before);
        let used = job.advance_prepare(directory, budget, &mut |i, attempt| {
            assert_eq!(i, interval); assert_eq!(attempt, calls); calls += 1; Some(model.seeds[attempt])
        }).unwrap();
        assert!(used > 0 && used <= budget); assert_eq!(job.work().interval_prepare_steps - before.1.interval_prepare_steps, used);
        assert!(job.work().index_hashes() - before.1.index_hashes() <= used); assert_eq!(job.work().interval_finalize_steps, 0);
        assert_eq!(job.work().orientation_assignments, 0); assert_eq!(job.work().inverse_forward_calls, 0);
        assert_eq!(job.work().representative_words, 0); peak = peak.max(observed_heap(&job));
    }
    assert_eq!(calls, model.seeds.len()); assert_eq!(job.accepted_seed(), model.seeds.last().copied());
    let prepared = state(&job);
    assert_eq!(job.advance_prepare(directory, usize::MAX, &mut |_, _| panic!()), Ok(0)); assert_eq!(state(&job), prepared);
    while !job.complete() {
        stages.insert(format!("{:?}", job.stage())); let before = state(&job); assert_eq!(job.root(), None);
        assert_eq!(job.advance_finalize(events, directory, 0), Ok(0)); assert_eq!(state(&job), before);
        let used = job.advance_finalize(events, directory, budget).unwrap(); assert!(used > 0 && used <= budget);
        assert_eq!(job.work().interval_finalize_steps - before.1.interval_finalize_steps, used);
        assert!(job.work().index_hashes() - before.1.index_hashes() <= used); peak = peak.max(observed_heap(&job));
        assert_eq!(job.advance_prepare(directory, 1, &mut |_, _| panic!()), Err(PerfectArchiveError::WrongPhase));
        assert_eq!(job.work().interval_prepare_steps, prepared.1.interval_prepare_steps);
    }
    stages.insert("Complete".into()); assert_eq!(job.root(), Some(node.root)); let w = job.work();
    let completed = state(&job); assert_eq!(job.advance_finalize(events, directory, usize::MAX), Ok(0)); assert_eq!(state(&job), completed);
    if budget == 1 { assert_eq!(w.peak_interval_heap_bytes, peak); }
    assert_eq!((w.merged_keys, w.group_joins), (d, g));
    assert_eq!((w.trial_attempts, w.seed_requests), (calls, calls)); assert_eq!(w.cyclic_trials, calls.saturating_sub(1));
    assert!(w.interval_prepare_steps as u128 <= (32 * calls as u128 + 4) * m as u128);
    assert!(w.interval_finalize_steps <= FINALIZE_FACTOR * m);
    assert_eq!((w.slot_graph_steps, w.slot_encoding_steps, w.slot_allocations), (model.graph_steps, model.slot_steps, model.slot_allocations));
    assert_eq!((w.slot_hashes, w.slot_hashed_bytes, w.slot_sha256_compressions), (model.slot_hashes, model.slot_bytes, model.slot_compressions));
    if calls == 0 { assert_eq!(w.interval_prepare_steps, d + 2); }
    else { assert_eq!(w.interval_prepare_steps, 2 * d + 3 + calls + model.graph_steps); }
    let heap = job.heap_bytes(); let product = job.finish().unwrap();
    assert_eq!(product.entries.iter().map(|e| (directory.at(e.posting).unwrap().0, e.group)).collect::<Vec<_>>(),
        node.entries.iter().map(|e| (e.key, e.group)).collect::<Vec<_>>());
    let mut retained = product.entries.capacity() * size_of::<RunEntry>();
    match product.node {
        PerfectNodeProduct::Terminal { kind, root } => {
            assert_eq!(root, node.root); assert_eq!(w.interval_allocations, 1);
            assert_eq!(w.interval_finalize_steps, if kind == SINGLE { 1 } else { 2 });
            assert_eq!(w.index_hashes(), g + usize::from(kind == PAIR));
        }
        PerfectNodeProduct::Small { root, header, entries } => {
            assert_eq!(root, node.root); assert_eq!(node.label, Some(SharedLabel::Indexed(header)));
            assert_eq!(w.interval_finalize_steps, d + 4); assert_eq!(w.interval_allocations, 3); assert_eq!(w.index_hashes(), g + 2);
            assert_eq!(w.source_event_reads, node.entries.iter().map(|e| 1 + usize::from(e.group.first != e.group.last)).sum());
            for (stored, expected) in entries.iter().zip(&node.entries) { assert_eq!((ids[&expected.key], expected.group.hash), (stored.posting, stored.hash)); }
            retained += entries.capacity() * size_of::<SmallEntry>();
        }
        PerfectNodeProduct::Large(built) => {
            let header = node.header.unwrap(); assert_eq!(built.root, node.root); assert_eq!(built.table.root(), header.slots);
            assert_eq!(node.label, Some(SharedLabel::Indexed(built.header)));
            let representative_steps = 2 * m.div_ceil(64) + 2 * d + model.select_steps + 4;
            let batch_steps = if g == 0 { 0 } else { 4 * g - 3 };
            assert_eq!(w.interval_finalize_steps, model.slot_steps + representative_steps + model.inverse_steps + d + batch_steps + 10);
            assert!(representative_steps <= 40 * m); assert_eq!(w.representative_select_steps, model.select_steps);
            assert_eq!((w.representative_words, w.representative_word_reads, w.representative_marks), (m.div_ceil(64), m.div_ceil(64), d));
            assert_eq!((w.inverse_steps, w.inverse_allocations, w.inverse_forward_calls), (model.inverse_steps, model.inverse_allocations, d));
            assert_eq!(w.interval_allocations, 4 + model.slot_allocations + model.select_allocations + model.inverse_allocations
                + 2 * usize::from(g > 0) + usize::from(g > 1));
            assert_eq!(built.batch.entries, node.born.iter().map(|e| e.group).collect::<Vec<_>>());
            assert_eq!(built.batch.root(reference.context, interval, events, &mut PerfectQueryWork::default()).unwrap(), header.batch);
            assert_eq!(w.index_hashes(), g + model.slot_hashes + d + (2 * g).saturating_sub(1) + 3);
            assert_eq!(w.source_event_reads, d + 2 * g);
            let mut first: Vec<_> = node.entries.iter().map(|e| e.group.first - interval.start).collect(); first.sort_unstable();
            for (i, &p) in first.iter().enumerate() { assert_eq!(built.representatives.select(i), Some(p)); }
            retained += built.table.memory().heap_bytes + built.representatives.allocated_heap_bytes() + built.inverse.memory().heap_bytes + built.batch.heap_bytes();
        }
    }
    assert_eq!(heap, retained); calls
}

#[test]
fn perfect_interval_jobs_match_source_roots_and_exact_complete_phase_budgets() {
    let mut stages = BTreeSet::new(); let (mut jobs, mut retries) = (0, 0); let mut forms = BTreeSet::new(); let mut births = BTreeSet::new();
    for limit in 2..=4 { for pattern in 0..9 {
        let reference = Oracle::new(limit, events(pattern, 65)); let (events, directory, ids) = source(&reference.events);
        for (&(start, height), node) in &reference.nodes {
            if height == 0 { continue; } let interval = Interval { start, height }; let model = model(&reference, interval);
            forms.insert(if node.entries.len() == 1 { SINGLE } else if height == 1 { PAIR } else if node.header.is_some() { LARGE } else { SMALL });
            if node.header.is_some() { births.insert(node.born.len().min(2)); }
            for budget in [1, 7, usize::MAX] {
                retries += check(&reference, interval, &events, &directory, &ids, &model, budget, &mut stages).saturating_sub(1); jobs += 1;
            }
        }
    } }
    assert_eq!(jobs, 5103); assert!(retries > 0); assert_eq!(forms, BTreeSet::from([SINGLE, PAIR, SMALL, LARGE]));
    assert_eq!(births, BTreeSet::from([0, 1, 2]));
    let expected: BTreeSet<_> = ["ReserveMerge", "Merge", "SelectForm", "ReserveCounts", "FillCounts", "StartTrial", "Graph", "Prepared",
        "SlotEncoding", "ReserveSmall", "FillSmall", "ReserveMarks", "ZeroMarks", "MarkFirst", "ReservePositions", "LoadWord", "EmitPosition",
        "StartSelect", "Select", "FinishSelect", "StartInverse", "Inverse", "FinishInverse", "ReserveBirths", "FillBirths", "ReserveBatchHashes",
        "ReserveBatchStack", "BatchWalk", "FinishBatch", "SlotHeader", "Header", "Chronicle", "Complete"].into_iter().map(String::from).collect();
    assert_eq!(stages, expected);
}

#[test]
fn perfect_interval_jobs_cover_large_packed_helpers_and_survive_future_source_appends() {
    let mut jobs = 0; let mut stages = BTreeSet::new();
    for pattern in [0, 2, 4, 7, 8] {
        let reference = Oracle::new(4, events(pattern, 4099)); let (events, directory, ids) = source(&reference.events);
        for height in [6, 7, 10, 12] { for start in [0, 1usize << height] {
            let interval = Interval { start, height }; if interval.end().unwrap() > 4099 { continue; } let model = model(&reference, interval);
            for budget in [1, 7, usize::MAX] { check(&reference, interval, &events, &directory, &ids, &model, budget, &mut stages); jobs += 1; }
        } }
    }
    assert_eq!(jobs, 105);
    for pattern in 0..9 {
        let reference = Oracle::new(4, events(pattern, 65)); let interval = Interval { start: 0, height: 5 }; let (a, b) = interval.children().unwrap();
        let (mut events, mut directory, ids) = source(&reference.events[..32]); let mut position = 32;
        let mut job = PerfectIntervalJob::new(reference.context, interval, rows(&reference, a, &ids), rows(&reference, b, &ids),
            [reference.root(a), reference.root(b)], 128).unwrap();
        while !job.complete() {
            if job.stage.preparing() { job.advance_prepare(&directory, 1, &mut |i, t| Some(seed(i, t))).unwrap(); }
            else { job.advance_finalize(&events, &directory, 1).unwrap(); }
            if position < reference.events.len() {
                let event = reference.events[position]; events.push(event).unwrap(); directory.append(event.key, position).unwrap(); position += 1;
            }
        }
        assert_eq!(job.root(), Some(reference.root(interval))); assert_eq!(job.accepted_seed(), reference.node(interval).header.map(|h| h.slots.seed));
        assert!(job.finish().is_ok());
    }
}

#[test]
fn perfect_interval_jobs_reject_bad_children_failed_seeds_and_incomplete_use() {
    let reference = Oracle::new(4, events(0, 32)); let interval = Interval { start: 0, height: 5 }; let (a, b) = interval.children().unwrap();
    let (events, directory, ids) = source(&reference.events); let left = rows(&reference, a, &ids); let right = rows(&reference, b, &ids);
    let roots = [reference.root(a), reference.root(b)];
    for fault in 0..7 {
        let mut bad = left.clone();
        match fault { 0 => bad.reverse(), 1 => bad[1] = bad[0], 2 => { bad.pop(); }, 3 => bad[0].group.count = 0,
            4 => bad[0].group.count = 17, 5 => { bad[0].group.first = 16; bad[0].group.last = 16; }, _ => bad[0].posting = usize::MAX }
        let mut job = PerfectIntervalJob::new(reference.context, interval, bad, right.clone(), roots, 128).unwrap();
        assert!(job.advance_prepare(&directory, usize::MAX, &mut |_, _| panic!("invalid children before seed")).is_err());
        assert_eq!(job.stage(), PerfectIntervalStage::Failed); let failed = state(&job);
        assert_eq!(job.advance_finalize(&events, &directory, 1), Err(PerfectArchiveError::Failed));
        assert_eq!(job.advance_prepare(&directory, 1, &mut |_, _| panic!()), Err(PerfectArchiveError::Failed)); assert_eq!(state(&job), failed);
        assert_eq!(job.root(), None); assert!(matches!(job.finish(), Err(PerfectArchiveError::Failed)));
    }
    assert!(matches!(PerfectIntervalJob::new(reference.context, interval, left.clone(), right.clone(), roots, 0), Err(PerfectArchiveError::ZeroTrialLimit)));
    assert!(matches!(PerfectIntervalJob::new(reference.context, Interval { start: 1, height: 5 }, left.clone(), right.clone(), roots, 1), Err(PerfectArchiveError::InvalidInterval)));
    assert!(matches!(PerfectIntervalJob::new(reference.context, interval, Vec::new(), right.clone(), roots, 1), Err(PerfectArchiveError::Invariant)));
    assert!(matches!(PerfectIntervalJob::new(reference.context, interval, left.clone(), right.clone(), roots, 1).unwrap().finish(), Err(PerfectArchiveError::Incomplete)));
    let input: Vec<_> = reference.node(interval).entries.iter().map(|e| (e.key, e.group.count)).collect();
    let bad = (0..1024).map(|t| seed(interval, t)).find(|&s| PerfectSlotTable::attempt(&input, s).unwrap().0.is_none()).unwrap();
    for unavailable in [false, true] {
        let mut job = PerfectIntervalJob::new(reference.context, interval, left.clone(), right.clone(), roots, 2).unwrap();
        let result = job.advance_prepare(&directory, usize::MAX, &mut |_, _| if unavailable { None } else { Some(bad) });
        assert_eq!(result, Err(if unavailable { PerfectArchiveError::SeedUnavailable } else { PerfectArchiveError::TrialLimit }));
        assert_eq!(job.work().seed_requests, if unavailable { 1 } else { 2 }); assert_eq!(job.work().cyclic_trials, if unavailable { 0 } else { 2 });
        assert_eq!(job.work().graph_key_hashes, if unavailable { 0 } else { 2 * input.len() }); assert_eq!(job.root(), None);
        assert_eq!(job.accepted_seed(), None); assert_eq!(job.work().interval_finalize_steps, 0);
    }
    let mut job = PerfectIntervalJob::new(reference.context, interval, left, right, roots, 128).unwrap();
    let interrupted = std::panic::catch_unwind(std::panic::AssertUnwindSafe(||
        job.advance_prepare(&directory, usize::MAX, &mut |_, _| panic!("fixture seed interruption"))));
    assert!(interrupted.is_err()); assert_eq!(job.stage(), PerfectIntervalStage::Failed); let failed = state(&job);
    assert_eq!(job.advance_prepare(&directory, 1, &mut |_, _| panic!()), Err(PerfectArchiveError::Failed)); assert_eq!(state(&job), failed);
    assert_eq!(job.root(), None); assert!(matches!(job.finish(), Err(PerfectArchiveError::Failed)));
}
