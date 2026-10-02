use super::*;
use crate::perfect_oracle::{Oracle, events, key};
use std::collections::BTreeSet;

fn job(reference: &Oracle, interval: Interval) -> PerfectReplayJob {
    let (a, b) = interval.children().unwrap();
    PerfectReplayJob::new(reference.context, interval, reference.node(a).entries.clone(), reference.node(b).entries.clone(),
        [reference.root(a), reference.root(b)]).unwrap()
}
fn model(reference: &Oracle, interval: Interval) -> PerfectAuditWork {
    let node = reference.node(interval); let d = node.entries.len(); let g = node.born.len();
    let (a, b) = interval.children().unwrap();
    // Both merge inputs remain nonempty through exactly the output prefix
    // ending at the smaller maximum key. This does not run the merge loop.
    let cut = reference.node(a).entries.last().unwrap().key.min(reference.node(b).entries.last().unwrap().key);
    let comparisons = node.entries.iter().filter(|e| e.key <= cut).count();
    let mut w = PerfectAuditWork { merged_keys: d, merge_comparisons: comparisons, group_joins: g,
        merge_allocations: 1, interval_allocations: 1, interval_prepare_steps: d + 2, ..Default::default() };
    if d == 1 { w.single_nodes = 1; w.interval_finalize_steps = 1; }
    else if interval.height == 1 { w.pair_nodes = 1; w.chronology_hashes = 1; w.interval_finalize_steps = 2; }
    else if node.header.is_none() { w.small_nodes = 1; w.header_hashes = 1; w.chronology_hashes = 1; w.interval_finalize_steps = 3; }
    else {
        let header = node.header.unwrap(); let input: Vec<_> = node.entries.iter().map(|e| (e.key, e.group.count)).collect();
        // The original synchronous root-only primitive is retained as a
        // separate execution path; source-oracle bytes use literal counters.
        let (root, old) = PerfectSlotRoot::attempt(&input, header.slots.seed).unwrap(); assert_eq!(root, Some(header.slots));
        let r = header.slots.vertices().unwrap(); let blocks = header.slots.orientation.bit_len.div_ceil(256) + header.slots.counters.bit_len.div_ceil(256);
        w.large_nodes = 1; w.seed_reads = 1; w.graph_vertices = r; w.graph_key_hashes = d;
        w.queue_pops = old.assignment.queue_pops; w.peeled_edges = d; w.orientation_assignments = d;
        w.slot_hashes = old.hashes(); w.slot_hashed_bytes = old.hashed_bytes(); w.slot_sha256_compressions = old.sha256_compressions();
        w.slot_graph_steps = 2 * d + 2 * r + old.assignment.queue_pops + 4;
        w.slot_encoding_steps = d + 3 * r + 4 * blocks + 4; w.slot_allocations = 9;
        w.counter_steps = old.orientation.steps + old.counters.steps;
        w.counter_markers = old.orientation.encoding.marker_writes + old.counters.encoding.marker_writes;
        w.large_birth_entries = g; w.birth_scan_entries = d; w.batch_hashes = (2 * g).saturating_sub(1);
        w.peak_batch_depth = if g == 0 { 0 } else { (usize::BITS - (g - 1).leading_zeros()) as usize + 1 };
        w.header_hashes = 2; w.chronology_hashes = 1; w.interval_prepare_steps = 2 * d + 3;
        w.interval_finalize_steps = w.slot_graph_steps + w.slot_encoding_steps + d + if g == 0 { 0 } else { 4 * g - 3 } + 7;
        w.interval_allocations = 11 + 2 * usize::from(g > 0);
    }
    w
}
fn state(job: &PerfectReplayJob) -> (PerfectReplayStage, PerfectAuditWork, usize, Option<Hash>) {
    (job.stage(), job.work(), job.heap_bytes(), job.root())
}
fn observed_heap(job: &PerfectReplayJob) -> usize {
    let mut bytes = job.heap_bytes();
    if let Some(slot) = &job.slot { bytes = bytes.max(job.heap_bytes() - slot.heap_bytes() + slot.work().peak_heap_bytes); } bytes
}
fn check(reference: &Oracle, interval: Interval, expected: PerfectAuditWork, budget: usize, stages: &mut BTreeSet<String>, excess: bool) {
    let node = reference.node(interval); let mut job = job(reference, interval);
    if excess { job.left.reserve_exact(19); job.right.reserve_exact(23); job.sample_heap(); }
    let initial = state(&job); let mut peak = job.heap_bytes();
    assert_eq!(job.needs_seed(), Err(PerfectAuditError::WrongPhase));
    assert_eq!(job.bind_seed(None), Err(PerfectAuditError::WrongPhase));
    assert_eq!(job.advance_finalize(1), Err(PerfectAuditError::WrongPhase)); assert_eq!(state(&job), initial);
    while !job.prepared() {
        stages.insert(format!("{:?}", job.stage())); let before = state(&job);
        assert_eq!(job.root(), None); assert_eq!(job.advance_prepare(0), Ok(0)); assert_eq!(state(&job), before);
        let used = job.advance_prepare(budget).unwrap(); assert!(used > 0 && used <= budget);
        assert_eq!(job.work().interval_prepare_steps - before.1.interval_prepare_steps, used);
        assert!(job.work().index_hashes() - before.1.index_hashes() <= used);
        assert_eq!(job.work().interval_finalize_steps, 0); assert_eq!(job.work().seed_reads, 0);
        assert_eq!(job.work().slot_graph_steps, 0); assert_eq!(job.work().slot_encoding_steps, 0); peak = peak.max(observed_heap(&job));
    }
    stages.insert("Prepared".into()); let prepared = state(&job); assert_eq!(job.root(), None);
    assert_eq!(job.advance_prepare(usize::MAX), Ok(0)); assert_eq!(state(&job), prepared);
    assert_eq!(job.advance_finalize(1), Err(PerfectAuditError::WrongPhase)); assert_eq!(state(&job), prepared);
    assert_eq!(job.needs_seed(), Ok(node.header.is_some())); job.bind_seed(node.header.map(|h| h.slots.seed)).unwrap();
    assert_eq!(job.work().interval_finalize_steps, 1); assert_eq!(job.work().slot_graph_steps, 0);
    peak = peak.max(observed_heap(&job)); let bound = state(&job);
    assert_eq!(job.bind_seed(None), Err(PerfectAuditError::WrongPhase));
    assert_eq!(job.advance_prepare(1), Err(PerfectAuditError::WrongPhase)); assert_eq!(state(&job), bound);
    while !job.complete() {
        stages.insert(format!("{:?}", job.stage())); let before = state(&job);
        assert_eq!(job.root(), None); assert_eq!(job.advance_finalize(0), Ok(0)); assert_eq!(state(&job), before);
        let used = job.advance_finalize(budget).unwrap(); assert!(used > 0 && used <= budget);
        assert_eq!(job.work().interval_finalize_steps - before.1.interval_finalize_steps, used);
        assert!(job.work().index_hashes() - before.1.index_hashes() <= used); peak = peak.max(observed_heap(&job));
    }
    stages.insert("Complete".into()); assert_eq!(job.root(), Some(node.root)); let completed = state(&job);
    assert_eq!(job.advance_finalize(usize::MAX), Ok(0)); assert_eq!(state(&job), completed);
    let mut actual = job.work(); if budget == 1 { assert_eq!(actual.peak_interval_heap_bytes, peak); }
    assert!(actual.interval_prepare_steps + actual.interval_finalize_steps <= AUDIT_FACTOR * (1 << interval.height));
    actual.peak_interval_heap_bytes = 0; assert_eq!(actual, expected);
    // Completion retains only the merged inline source summaries. No slot,
    // birth-index, packed helper or proof-tree buffer survives the finishing move.
    assert_eq!(job.heap_bytes(), job.entries.capacity() * size_of::<SmallCatalogEntry>());
    let capacity = job.heap_bytes(); let product = job.finish().unwrap();
    assert_eq!(product.root, node.root); assert_eq!(product.entries, node.entries);
    assert_eq!(capacity, product.entries.capacity() * size_of::<SmallCatalogEntry>());
}

#[test]
fn perfect_interval_replay_matches_source_roots_complete_step_budgets_and_pauses() {
    let (mut jobs, mut forms, mut births, mut stages) = (0, BTreeSet::new(), BTreeSet::new(), BTreeSet::new());
    for limit in 2..=4 { for pattern in 0..9 {
        let reference = Oracle::new(limit, events(pattern, 65));
        for (&(start, height), node) in &reference.nodes {
            if height == 0 { continue; } let interval = Interval { start, height }; let expected = model(&reference, interval);
            forms.insert(if node.entries.len() == 1 { "single" } else if height == 1 { "pair" } else if node.header.is_some() { "large" } else { "small" });
            if node.header.is_some() { births.insert(node.born.len().min(2)); }
            for budget in [1, 7, usize::MAX] { check(&reference, interval, expected, budget, &mut stages, false); jobs += 1; }
        }
    } }
    assert_eq!(jobs, 5103); assert_eq!(forms, BTreeSet::from(["single", "pair", "small", "large"]));
    assert_eq!(births, BTreeSet::from([0, 1, 2]));
    let expected = ["ReserveMerge", "Merge", "SelectForm", "ReserveCounts", "FillCounts", "Prepared", "Graph", "SlotEncoding",
        "ReserveBirths", "FillBirths", "ReserveStack", "BatchWalk", "FinishBatch", "SlotHeader", "Header", "Chronicle", "Complete"];
    assert_eq!(stages, expected.into_iter().map(String::from).collect());
}

#[test]
fn perfect_interval_replay_covers_large_roots_and_charges_excess_owned_capacity() {
    let (mut jobs, mut extra, mut stages) = (0, 0, BTreeSet::new());
    for pattern in [0, 2, 4, 7, 8] {
        let reference = Oracle::new(4, events(pattern, 4099));
        for height in [6, 7, 10, 12] { for start in [0, 1usize << height] {
            let interval = Interval { start, height }; if interval.end().unwrap() > 4099 { continue; } let expected = model(&reference, interval);
            for budget in [1, 7, usize::MAX] { check(&reference, interval, expected, budget, &mut stages, false); jobs += 1; }
        } }
    }
    for pattern in 0..9 {
        let reference = Oracle::new(4, events(pattern, 65)); let interval = Interval { start: 0, height: 5 };
        check(&reference, interval, model(&reference, interval), 1, &mut stages, true); extra += 1;
    }
    assert_eq!((jobs, extra), (105, 9));
}

fn failed(mut job: PerfectReplayJob) {
    assert_eq!(job.stage(), PerfectReplayStage::Failed); assert_eq!(job.root(), None); let before = state(&job);
    assert_eq!(job.advance_prepare(1), Err(PerfectAuditError::Failed)); assert_eq!(job.advance_finalize(1), Err(PerfectAuditError::Failed));
    assert_eq!(job.needs_seed(), Err(PerfectAuditError::Failed)); assert_eq!(job.bind_seed(None), Err(PerfectAuditError::Failed));
    assert_eq!(state(&job), before); assert!(matches!(job.finish(), Err(PerfectAuditError::Failed)));
}
#[test]
fn perfect_interval_replay_rejects_bad_children_missing_extra_and_cyclic_seeds() {
    let reference = Oracle::new(4, events(0, 32)); let interval = Interval { start: 0, height: 5 }; let (a, b) = interval.children().unwrap();
    let left = reference.node(a).entries.clone(); let right = reference.node(b).entries.clone(); let roots = [reference.root(a), reference.root(b)];
    for side in [false, true] { for fault in 0..6 {
        let mut bad = if side { right.clone() } else { left.clone() };
        match fault { 0 => bad.reverse(), 1 => bad[1] = bad[0], 2 => { bad.pop(); }, 3 => bad[0].group.count = 0,
            4 => bad[0].group.count = 17, _ => { bad[0].group.first = if side { 0 } else { 16 }; bad[0].group.last = bad[0].group.first; } }
        let (x, y) = if side { (left.clone(), bad) } else { (bad, right.clone()) };
        let mut broken = PerfectReplayJob::new(reference.context, interval, x, y, roots).unwrap();
        assert!(broken.advance_prepare(usize::MAX).is_err()); assert_eq!(broken.work().seed_reads, 0); failed(broken);
    } }
    for invalid in [Interval { start: 1, height: 5 }, Interval { start: 0, height: usize::BITS }, Interval { start: 0, height: 0 }] {
        assert!(matches!(PerfectReplayJob::new(reference.context, invalid, left.clone(), right.clone(), roots), Err(PerfectAuditError::Invariant)));
    }
    assert!(matches!(PerfectReplayJob::new(reference.context, interval, Vec::new(), right, roots), Err(PerfectAuditError::Invariant)));
    assert!(matches!(job(&reference, interval).finish(), Err(PerfectAuditError::Incomplete)));
    let mut missing = job(&reference, interval); missing.advance_prepare(usize::MAX).unwrap();
    assert_eq!(missing.bind_seed(None), Err(PerfectAuditError::MissingSeed)); assert_eq!(missing.work().interval_finalize_steps, 1); failed(missing);
    let mut prepared = job(&reference, interval); prepared.advance_prepare(usize::MAX).unwrap();
    assert!(matches!(prepared.finish(), Err(PerfectAuditError::Incomplete)));
    for pattern in [0, 1, 2] {
        let reference = Oracle::new(4, events(pattern, 8)); let mut extra = job(&reference, Interval { start: 0, height: if pattern == 0 { 1 } else { 3 } });
        extra.advance_prepare(usize::MAX).unwrap(); assert_eq!(extra.needs_seed(), Ok(false));
        assert_eq!(extra.bind_seed(Some([0; 32])), Err(PerfectAuditError::ExtraSeed)); failed(extra);
    }
    let input: Vec<_> = reference.node(interval).entries.iter().map(|e| (e.key, e.group.count)).collect();
    let (bad, old) = (0..1024).find_map(|i| {
        let seed = key(10000 + i); let (root, work) = PerfectSlotRoot::attempt(&input, seed).unwrap(); root.is_none().then_some((seed, work))
    }).unwrap();
    for budget in [1, 7, usize::MAX] {
        let mut cyclic = job(&reference, interval); cyclic.advance_prepare(usize::MAX).unwrap(); cyclic.bind_seed(Some(bad)).unwrap();
        loop { if let Err(error) = cyclic.advance_finalize(budget) { assert_eq!(error, PerfectAuditError::CyclicSeed); break; } }
        let w = cyclic.work(); assert_eq!(w.seed_reads, 1); assert_eq!(w.slot_encoding_steps, 0);
        assert_eq!(w.slot_graph_steps, 2 * input.len() + 2 * old.assignment.graph_vertices + old.assignment.queue_pops + 4);
        assert_eq!(w.interval_finalize_steps, w.slot_graph_steps + 1); assert_eq!(w.slot_hashes, old.hashes());
        assert_eq!(w.slot_hashed_bytes, old.hashed_bytes()); assert_eq!(w.slot_sha256_compressions, old.sha256_compressions());
        assert_eq!(w.slot_allocations, 5); assert_eq!(w.interval_allocations, 7); failed(cyclic);
    }
}

#[test]
fn perfect_interval_replay_eager_failure_keeps_partial_interval_work() {
    let reference = Oracle::new(4, events(0, 17)); let top = Interval { start: 0, height: 4 };
    let lower = reference.node(Interval { start: 8, height: 3 }).header.unwrap().slots.seed;
    let input: Vec<_> = reference.node(top).entries.iter().map(|e| (e.key, e.group.count)).collect();
    let (bad, old) = (0..1024).find_map(|i| {
        let seed = key(30000 + i); let (root, work) = PerfectSlotRoot::attempt(&input, seed).unwrap(); root.is_none().then_some((seed, work))
    }).unwrap();
    for cyclic in [false, true] {
        let mut audit = StreamingPerfectAudit::new(reference.context);
        for i in 0usize..15 {
            let count = i + 1; let seeds: Vec<_> = (1..=count.trailing_zeros()).filter_map(|height|
                reference.node(Interval { start: count - (1 << height), height }).header.map(|h| h.slots.seed)).collect();
            audit.append(reference.events[i], &seeds, reference.checkpoint(count)).unwrap();
        }
        let before = audit.work(); let seeds = if cyclic { vec![lower, bad] } else { vec![lower] };
        assert_eq!(audit.append(reference.events[15], &seeds, reference.checkpoint(16)),
            Err(if cyclic { PerfectAuditError::CyclicSeed } else { PerfectAuditError::MissingSeed }));
        let mut expected = PerfectAuditWork::default();
        for height in 1..4 { expected += model(&reference, Interval { start: 16 - (1 << height), height }); }
        let p = model(&reference, top).interval_prepare_steps; let w = audit.work();
        let failed_graph = if cyclic { 2 * input.len() + 2 * old.assignment.graph_vertices + old.assignment.queue_pops + 4 } else { 0 };
        assert_eq!(w.interval_prepare_steps - before.interval_prepare_steps, expected.interval_prepare_steps + p);
        assert_eq!(w.interval_finalize_steps - before.interval_finalize_steps, expected.interval_finalize_steps + 1 + failed_graph);
        assert_eq!(w.interval_allocations - before.interval_allocations, expected.interval_allocations + 2 + if cyclic { 5 } else { 0 });
        assert_eq!(w.slot_hashes - before.slot_hashes, expected.slot_hashes + if cyclic { old.hashes() } else { 0 });
        assert!(audit.is_failed()); assert_eq!(audit.len(), 15); assert_eq!(audit.checkpoint(), Err(PerfectAuditError::Failed));
    }
}
