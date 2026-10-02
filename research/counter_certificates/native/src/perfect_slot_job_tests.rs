use super::*;
use super::super::tests::{forest, key, oracle_ends, seed};
use std::collections::BTreeSet;

fn snapshot(job: &PerfectSlotJob) -> (PerfectSlotStage, PerfectSlotJobWork, usize, Option<PerfectSlotRoot>) {
    (job.stage(), job.work(), job.heap_bytes(), job.root())
}
fn drive(entries: &[(Hash, usize)], seed: Hash, mode: PerfectSlotMode, budget: usize,
    stages: &mut BTreeSet<String>) -> (Option<PerfectSlotProduct>, PerfectSlotJobWork)
{
    let (d, m) = (entries.len(), entries.iter().map(|row| row.1).sum::<usize>());
    // Charge deliberately excessive input capacity, not just the live key count.
    let mut input = Vec::with_capacity(2 * d + 3); input.extend_from_slice(entries);
    let input_bytes = input.capacity() * size_of::<(Hash, usize)>();
    let mut observed_peak = input_bytes;
    let mut job = PerfectSlotJob::new(input, seed, mode).unwrap(); let r = job.vertices;
    assert_eq!(job.work().input_capacity_bytes, input_bytes); assert_eq!(job.heap_bytes(), input_bytes);
    let initial = snapshot(&job);
    assert_eq!(job.advance_encoding(1), Err(PerfectSlotError::WrongPhase)); assert_eq!(snapshot(&job), initial);
    while !job.graph_ready() && !job.is_cyclic() {
        stages.insert(format!("{:?}", job.stage())); let before = snapshot(&job);
        assert_eq!(job.advance_graph(0), Ok(0)); assert_eq!(snapshot(&job), before); assert_eq!(job.root(), None);
        let used = job.advance_graph(budget).unwrap(); assert!(used > 0 && used <= budget);
        observed_peak = observed_peak.max(job.heap_bytes());
        assert_eq!(job.work().graph_steps - before.1.graph_steps, used);
        assert!(job.work().hashes() - before.1.hashes() <= used);
        assert_eq!(job.work().encoding_steps, 0); assert_eq!(job.work().build.orientation_assignments, 0);
    }
    let graph = job.work(); let paused = snapshot(&job);
    assert_eq!(job.advance_graph(usize::MAX), Ok(0)); assert_eq!(snapshot(&job), paused);
    assert_eq!(graph.graph_steps, 2 * d + 2 * r + graph.build.queue_pops + 4);
    assert_eq!(graph.validated_keys, d); assert_eq!(graph.zeroed_graph_vertices, r);
    assert_eq!(graph.build.key_hashes, d); assert!(graph.build.queue_pops <= r);
    assert_eq!(graph.allocations, 5); assert_eq!(graph.peak_graph_heap_bytes, input_bytes + (3 * r + 4 * d) * size_of::<usize>());
    assert!(graph.graph_steps <= 30 * m); assert_eq!(graph.build.orientation, WideBuildWork::default());
    assert_eq!(graph.build.counters, WideBuildWork::default()); assert_eq!(graph.build.pivots, SelectBuildWork::default());
    let edges: Vec<_> = entries.iter().map(|row| oracle_ends(seed, row.0, r / 2)).collect();
    assert_eq!(job.graph_ready(), forest(&edges, r));
    if job.is_cyclic() {
        stages.insert("Cyclic".into()); assert_eq!(job.advance_encoding(1), Err(PerfectSlotError::WrongPhase));
        assert_eq!(snapshot(&job), paused); let recovered = job.into_retry_input().unwrap();
        assert_eq!(recovered, entries); assert_eq!(recovered.capacity() * size_of::<(Hash, usize)>(), input_bytes);
        return (None, graph);
    }
    assert_eq!(job.heap_bytes(), input_bytes + 4 * d * size_of::<usize>());
    while !job.complete() {
        stages.insert(format!("{:?}", job.stage())); let before = snapshot(&job);
        assert_eq!(job.advance_encoding(0), Ok(0)); assert_eq!(snapshot(&job), before); assert_eq!(job.root(), None);
        let used = job.advance_encoding(budget).unwrap(); assert!(used > 0 && used <= budget);
        observed_peak = observed_peak.max(job.heap_bytes());
        assert_eq!(job.work().encoding_steps - before.1.encoding_steps, used);
        assert!(job.work().hashes() - before.1.hashes() <= used);
        if budget == 1 && before.0 == PerfectSlotStage::Pivots && job.stage() == PerfectSlotStage::StartOrientation {
            assert!(job.work().peak_heap_bytes >= job.heap_bytes() + d * size_of::<usize>());
            observed_peak = observed_peak.max(job.heap_bytes() + d * size_of::<usize>());
        }
        assert_eq!(job.advance_graph(1), Err(PerfectSlotError::WrongPhase));
        assert_eq!(job.work().graph_steps, graph.graph_steps);
    }
    stages.insert("Complete".into()); let completed = snapshot(&job);
    assert_eq!(job.advance_encoding(usize::MAX), Ok(0)); assert_eq!(snapshot(&job), completed);
    let w = job.work(); let root = job.root().unwrap(); let bits = root.orientation.bit_len + root.counters.bit_len;
    if budget == 1 { assert_eq!(w.peak_heap_bytes, observed_peak); }
    let blocks = root.orientation.bit_len.div_ceil(256) + root.counters.bit_len.div_ceil(256);
    let words = root.orientation.bit_len.div_ceil(64) + root.counters.bit_len.div_ceil(64);
    assert_eq!(w.zeroed_value_vertices, r); assert_eq!(w.build.orientation_assignments, d);
    assert!(bits <= m + 3 * r + 2); assert!(w.peak_heap_bytes >= w.peak_graph_heap_bytes);
    assert_eq!(w.build.orientation.counters + w.build.counters.counters, 2 * r);
    assert_eq!(w.build.orientation.marker_writes + w.build.counters.marker_writes, 2 * r + 2);
    if mode == PerfectSlotMode::Root {
        assert_eq!(w.encoding_steps, d + 3 * r + 4 * blocks + 4); assert!(w.encoding_steps <= 40 * m);
        assert_eq!(w.counter_steps, 2 * r + 4 * blocks); assert_eq!(w.allocations, 9);
        assert_eq!(w.build.orientation.packed_words + w.build.counters.packed_words, 0);
        assert_eq!((w.helper_vertices, w.helper_words, w.build.pivots), (0, 0, SelectBuildWork::default()));
        assert_eq!(job.heap_bytes(), 0);
    } else {
        assert_eq!(w.encoding_steps, d + 4 * r + r.div_ceil(64) + w.build.pivots.steps + words + 4 * blocks + 10);
        assert!(w.build.pivots.steps <= 16 * r); assert!(w.encoding_steps <= 192 * m);
        assert_eq!(w.counter_steps, 2 * r + words + 4 * blocks + 4);
        assert_eq!(w.allocations, 13 + w.build.pivots.allocations
            + usize::from(root.orientation.bit_len > 256) + usize::from(root.counters.bit_len > 256));
        assert_eq!((w.helper_vertices, w.helper_words), (r, r.div_ceil(64)));
        assert_eq!(w.build.orientation.packed_words + w.build.counters.packed_words, words);
    }
    let heap = job.heap_bytes(); let product = job.finish().unwrap(); assert_eq!(product.root(), root);
    assert_eq!(heap, product.heap_bytes()); (Some(product), w)
}

#[test]
fn perfect_slot_jobs_pause_at_each_phase_and_match_old_roots_proofs_and_work() {
    let mut stages = BTreeSet::new(); let (mut trials, mut cyclic, mut jobs, mut queries) = (0, 0, 0, 0);
    for d in [1usize, 2, 3, 8, 9, 16, 17, 32, 33, 64, 65, 128, 129] { for pattern in 0..3 {
        let entries: Vec<_> = (0..d).map(|i| (key(i), match pattern {
            0 => 1, 1 => if i == 0 { 257 } else { 1 }, _ => (i * 7 + 3) % 19 + 1,
        })).collect();
        for s in 0..4 {
            let (table, expected) = PerfectSlotTable::attempt(&entries, seed(s)).unwrap(); trials += 1;
            let (root, rw) = PerfectSlotRoot::attempt(&entries, seed(s)).unwrap();
            assert_eq!(root, table.as_ref().map(PerfectSlotTable::root)); cyclic += usize::from(root.is_none());
            for mode in [PerfectSlotMode::Table, PerfectSlotMode::Root] { for budget in [1, 7, usize::MAX] {
                let (product, w) = drive(&entries, seed(s), mode, budget, &mut stages); jobs += 1;
                assert_eq!(product.as_ref().map(PerfectSlotProduct::root), root);
                assert_eq!((w.hashes(), w.hashed_bytes(), w.sha256_compressions()),
                    (expected.hashes(), expected.hashed_bytes(), expected.sha256_compressions()));
                if mode == PerfectSlotMode::Table { assert_eq!(w.build, expected); }
                else {
                    let mut expected = rw.assignment; expected.orientation = rw.orientation.encoding; expected.counters = rw.counters.encoding;
                    assert_eq!(w.build, expected);
                }
                if let Some(PerfectSlotProduct::Table(actual)) = product {
                    let expected = table.as_ref().unwrap(); assert_eq!(actual.memory(), expected.memory());
                    for i in [0, d / 2, d - 1, d, d + 1, 1000] {
                        let key = key(i); let proof = actual.open(&key).unwrap(); queries += 1;
                        assert_eq!(proof, expected.open(&key).unwrap()); assert_eq!(actual.vertex(&key), expected.vertex(&key));
                        assert_eq!(actual.ordinal(&key), expected.ordinal(&key));
                        assert_eq!(verify_perfect_slot(actual.root(), &key, &proof).unwrap().vertex, actual.vertex(&key));
                    }
                }
            } }
        }
    } }
    assert_eq!((trials, jobs), (156, 936)); assert!(cyclic > 0 && queries > 2000);
    let expected: BTreeSet<_> = ["Validate", "ReserveRows", "ZeroRows", "ReserveEdges", "HashEdges", "ReserveQueue", "Queue", "Peel", "CheckGraph",
        "GraphReady", "Cyclic", "ZeroValues", "Orient", "ReserveHelpers", "ZeroHelper", "ScanVertices", "StartPivots", "Pivots",
        "StartOrientation", "Orientation", "StartCounters", "Counters", "Finish", "Complete"].into_iter().map(String::from).collect();
    assert_eq!(stages, expected);
}

#[test]
fn perfect_slot_jobs_keep_linear_budgets_across_large_select_and_counter_boundaries() {
    let mut jobs = 0; let mut stages = BTreeSet::new();
    for (d, hot) in [(1, 65539), (17, 65539), (1025, 1), (4099, 65539), (65539, 1)] {
        let entries: Vec<_> = (0..d).map(|i| (key(i), if i == 0 { hot } else { 1 })).collect();
        let (table, expected) = (0..128).find_map(|s| {
            let (table, work) = PerfectSlotTable::attempt(&entries, seed(s)).unwrap(); table.map(|t| (t, work))
        }).expect("bounded deterministic fixture search");
        for mode in [PerfectSlotMode::Table, PerfectSlotMode::Root] { for budget in [1, 7, usize::MAX] {
            let (product, w) = drive(&entries, table.root().seed, mode, budget, &mut stages); jobs += 1;
            assert_eq!(product.unwrap().root(), table.root()); assert_eq!(w.hashes(), expected.hashes());
            if mode == PerfectSlotMode::Table { assert_eq!(w.build, expected); }
        } }
    }
    assert_eq!(jobs, 30);
}

#[test]
fn perfect_slot_jobs_return_cyclic_input_without_copying_or_implicit_retry() {
    let mut entries = Vec::with_capacity(51); entries.extend((0..17).map(|i| (key(i), i + 1)));
    let bad = (0..1024).find(|&s| PerfectSlotTable::attempt(&entries, seed(s)).unwrap().0.is_none()).unwrap();
    let good = (0..1024).find(|&s| PerfectSlotTable::attempt(&entries, seed(s)).unwrap().0.is_some()).unwrap();
    let (address, capacity) = (entries.as_ptr(), entries.capacity()); let mut attempted = 0;
    for s in [bad, bad, good] {
        let mut job = PerfectSlotJob::new(entries, seed(s), PerfectSlotMode::Table).unwrap();
        job.advance_graph(usize::MAX).unwrap(); attempted += 1;
        assert_eq!(job.work().build.key_hashes, 17); assert_eq!(job.work().hashes(), 17); assert_eq!(job.root(), None);
        if s == bad {
            entries = job.into_retry_input().unwrap(); assert_eq!((entries.as_ptr(), entries.capacity()), (address, capacity));
        } else {
            assert!(job.graph_ready()); job.advance_encoding(usize::MAX).unwrap(); assert!(job.finish().is_ok()); break;
        }
    }
    assert_eq!(attempted, 3);
}

#[test]
fn perfect_slot_jobs_fail_closed_on_unchecked_input_or_interrupted_encoding() {
    assert!(matches!(PerfectSlotJob::new(Vec::new(), seed(0), PerfectSlotMode::Root), Err(PerfectSlotError::Empty)));
    let cases = [
        (vec![(key(1), 1), (key(0), 1)], PerfectSlotError::KeyOrder),
        (vec![(key(0), 1), (key(0), 1)], PerfectSlotError::KeyOrder),
        (vec![(key(0), 0)], PerfectSlotError::ZeroCount),
        (vec![(key(0), 1), (key(1), 0)], PerfectSlotError::ZeroCount),
        (vec![(key(0), usize::MAX)], PerfectSlotError::SizeOverflow),
        (vec![(key(0), usize::MAX - 10), (key(1), 11)], PerfectSlotError::SizeOverflow),
    ];
    for (entries, expected) in cases { for mode in [PerfectSlotMode::Table, PerfectSlotMode::Root] {
        let mut job = PerfectSlotJob::new(entries.clone(), seed(0), mode).unwrap();
        assert_eq!(job.work().validated_keys, 0); assert_eq!(job.advance_graph(usize::MAX), Err(expected));
        assert_eq!(job.stage(), PerfectSlotStage::Failed); assert_eq!(job.root(), None);
        assert_eq!(job.work().allocations, 0); assert_eq!(job.work().hashes(), 0);
        let failed = snapshot(&job);
        assert_eq!(job.advance_graph(0), Err(PerfectSlotError::Failed)); assert_eq!(job.advance_encoding(1), Err(PerfectSlotError::Failed));
        assert_eq!(snapshot(&job), failed); assert!(matches!(job.finish(), Err(PerfectSlotError::Failed)));
    } }
    assert!(matches!(PerfectSlotJob::new(vec![(key(0), 1)], seed(0), PerfectSlotMode::Table).unwrap().finish(), Err(PerfectSlotError::Incomplete)));
    for mode in [PerfectSlotMode::Table, PerfectSlotMode::Root] {
        let mut job = PerfectSlotJob::new(vec![(key(0), 1)], seed(0), mode).unwrap(); job.advance_graph(usize::MAX).unwrap();
        assert!(job.graph_ready()); assert_eq!(job.advance_encoding(0), Ok(0)); assert_eq!(job.root(), None);
        assert!(matches!(job.into_retry_input(), Err(PerfectSlotError::WrongPhase)));
        let mut job = PerfectSlotJob::new(vec![(key(0), 1)], seed(0), mode).unwrap(); job.advance_graph(usize::MAX).unwrap();
        while job.stage() != PerfectSlotStage::StartOrientation { job.advance_encoding(1).unwrap(); }
        // Private-state fault: the actual nested builder must reject a mismatch,
        // even after earlier graph work succeeded and its seed was disclosed.
        job.values[0] += 1;
        assert!(matches!(job.advance_encoding(usize::MAX), Err(PerfectSlotError::CounterBuild(crate::CounterBuildError::TotalMismatch))));
        assert_eq!(job.stage(), PerfectSlotStage::Failed); assert_eq!(job.root(), None);
        let failed = snapshot(&job); assert_eq!(job.advance_encoding(1), Err(PerfectSlotError::Failed)); assert_eq!(snapshot(&job), failed);
        assert!(matches!(job.finish(), Err(PerfectSlotError::Failed)));
    }
}
