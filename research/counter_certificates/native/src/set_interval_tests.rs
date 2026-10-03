use super::*;
use std::collections::{BTreeMap, BTreeSet};
use crate::{Event, SetChainExclusion, SetChainLeaf, SetChainOwner, set_chain_oracle as oracle,
    verify_set_chain_exclusion, verify_set_chain_source};

fn key(label: usize) -> Hash { oracle::hash(&[b"set-interval-key", &(label as u64).to_be_bytes()]) }
fn source(length: usize, pattern: usize) -> Vec<Event> {
    (0..length).map(|i| Event { key: key(match pattern {
        0 => 0, 1 => i, 2 => i % 3, 3 => i % 19, 4 => if i % 11 == 0 { i } else { 0 },
        5 => i / 8, 6 => (i * i + 3 * i) % 29, _ => (i + i / 2) % 11 }),
        record: oracle::hash(&[b"interval-record", &(i as u64).to_be_bytes()]) }).collect()
}
fn run(values: &[SetChainLeaf], interval: Interval) -> SetRun {
    if interval.height == 0 { return SetRun::leaf(interval.start, values[interval.start].event.key).unwrap(); }
    let (a, b) = interval.children().unwrap(); let mut job = SetRunBuilder::new(run(values, a), run(values, b)).unwrap();
    job.advance(usize::MAX).unwrap(); job.finish().unwrap()
}
fn new_job(context: SetChainContext, values: &[SetChainLeaf], node: &oracle::Node, mode: PackedSetMode) -> SetIntervalJob {
    let children = node.children.as_ref().unwrap();
    SetIntervalJob::new(context, (run(values, children[0].interval), children[0].root),
        (run(values, children[1].interval), children[1].root), mode, 128).unwrap()
}
fn check_work(work: SetIntervalWork, d: usize, height: u32, mode: PackedSetMode) {
    let r = (2 * d).next_power_of_two() * 2; let blocks = r.div_ceil(128);
    assert_eq!(work.merge.steps, d + work.merge.consumed_rows + 2);
    assert_eq!(work.keys_copied, d); assert_eq!(work.seed_requests, work.trials);
    assert_eq!(work.packed.validated_keys, work.trials * d); assert_eq!(work.packed.graph_vertices, work.trials * r);
    assert_eq!(work.packed.graph_steps, work.trials * (2 * d + 2 * r + 4) + work.packed.queue_pops);
    assert_eq!(work.prepare_steps, work.merge.steps + d + work.packed.graph_steps + 2 * work.trials + 1);
    assert!(work.prepare_steps <= (32 * work.trials + 7) * d);
    assert_eq!(work.packed.key_hashes, work.trials * d); assert_eq!(work.packed.oriented_keys, d);
    assert_eq!((work.packed.leaf_hashes, work.packed.parent_hashes), (blocks, blocks - 1));
    assert_eq!((work.set_commitments, work.branch_hashes), (1, 1));
    match mode {
        PackedSetMode::Table => {
            let j = work.representatives.steps; let i = work.inverse.steps;
            assert_eq!(work.packed.encoding_steps, d + 7 * blocks);
            assert_eq!(work.finalize_steps, work.packed.encoding_steps + d + j + i + 9);
            assert_eq!(work.representative_rows, d); assert_eq!(work.ordinal_hashes, d);
            assert_eq!(work.inverse.build.forward_evaluations, d);
            assert_eq!(i, 4 * d + 2 * d.div_ceil(64) + work.inverse.build.shortcuts + work.inverse.pointer_words + 4);
            assert!(j <= 200 * d && i <= 12 * d && work.finalize_steps <= 230 * d);
            assert_eq!(work.own_allocations, 3); assert_eq!(work.packed.allocations, 5 * work.trials + 4);
            assert!(work.inverse.build.shortcuts <= 2 * d.div_ceil(height as usize));
        }
        PackedSetMode::Root => {
            assert_eq!(work.packed.encoding_steps, d + 4 * blocks + 1);
            assert_eq!(work.finalize_steps, work.packed.encoding_steps + 4); assert!(work.finalize_steps <= 10 * d);
            assert_eq!(work.own_allocations, 1); assert_eq!(work.packed.allocations, 5 * work.trials + 2);
            assert_eq!((work.ordinal_hashes, work.representative_rows), (0, 0));
            assert_eq!(work.representatives, RepresentativeWork::default()); assert_eq!(work.inverse, InverseJobWork::default());
        }
    }
    assert_eq!(work.hashes(), work.trials * d + work.ordinal_hashes + 2 * blocks + 1);
    let frames = [(work.packed.key_hashes + work.ordinal_hashes, b"ats-packed-set/key/v1\0".len() + 64),
        (blocks, b"ats-packed-set/block/v1\0".len() + 48), (blocks - 1, b"ats-packed-set/node/v1\0".len() + 64),
        (1, b"ats-packed-set/root/v1\0".len() + 104), (1, b"ats-set-chain/branch/v1\0".len() + 144)];
    assert_eq!(work.hashed_bytes(), frames.iter().map(|&(n, b)| n as u128 * b as u128).sum::<u128>());
    assert_eq!(work.sha256_compressions(), frames.iter().map(|&(n, b)| n as u128 * (b + 9).div_ceil(64) as u128).sum::<u128>());
}
fn drain(mut job: SetIntervalJob, budget: usize, seen: &mut BTreeSet<String>,
    mut seed: impl FnMut(Interval, usize) -> Option<Hash>) -> (SetIntervalProduct, SetIntervalWork)
{
    let mut observed = job.heap_bytes();
    assert_eq!(job.advance_finalize(0), Err(SetIntervalError::WrongPhase));
    while !job.prepared() {
        seen.insert(format!("{:?}", job.stage())); let before = (job.stage(), job.work(), job.heap_bytes());
        assert_eq!(job.advance_prepare(0, |_, _| panic!("zero budget seed")), Ok(0));
        assert_eq!((job.stage(), job.work(), job.heap_bytes()), before);
        assert!(job.product().is_none()); assert!(job.accepted_seed().is_none());
        let used = job.advance_prepare(budget, &mut seed).unwrap(); assert!(used > 0 && used <= budget);
        if budget == 1 { assert!(job.work().hashes() - before.1.hashes() <= 1); }
        observed = observed.max(job.heap_bytes()); assert!(job.work().peak_heap_bytes >= observed);
    }
    assert!(job.product().is_none()); assert!(job.accepted_seed().is_some());
    assert_eq!(job.advance_prepare(budget, |_, _| panic!("prepared seed")), Ok(0));
    while !job.complete() {
        seen.insert(format!("{:?}", job.stage())); let before = (job.stage(), job.work(), job.heap_bytes());
        assert_eq!(job.advance_finalize(0), Ok(0)); assert_eq!((job.stage(), job.work(), job.heap_bytes()), before);
        assert!(job.product().is_none());
        let used = job.advance_finalize(budget).unwrap(); assert!(used > 0 && used <= budget);
        if budget == 1 { assert!(job.work().hashes() - before.1.hashes() <= 1); }
        observed = observed.max(job.heap_bytes()); assert!(job.work().peak_heap_bytes >= observed);
    }
    seen.insert(format!("{:?}", job.stage()));
    assert_eq!(job.advance_finalize(budget), Ok(0)); assert_eq!(job.advance_prepare(0, |_, _| None), Err(SetIntervalError::WrongPhase));
    assert_eq!((job.keys.capacity(), job.positions.capacity(), job.permutation.capacity()), (0, 0, 0));
    assert!(job.merge.is_none() && job.run.is_none() && job.packed.is_none() && job.table.is_none()
        && job.representative_job.is_none() && job.representatives.is_none() && job.inverse_job.is_none() && job.inverse.is_none());
    let work = job.work(); let retained = job.heap_bytes(); let product = job.finish().unwrap();
    assert_eq!(retained, product.heap_bytes()); assert!(retained <= work.peak_heap_bytes);
    check_work(work, product.set.distinct, product.interval.height, if product.table.is_some() { PackedSetMode::Table } else { PackedSetMode::Root });
    (product, work)
}
fn check_product(context: SetChainContext, source: &[Event], expected: &oracle::Node, product: &SetIntervalProduct) -> usize {
    assert_eq!(product.interval, expected.interval); assert_eq!(product.root, expected.root);
    assert_eq!(product.set, expected.set.as_ref().unwrap().root());
    let mut first = BTreeMap::new();
    for position in product.interval.start..product.interval.end().unwrap() { first.entry(source[position].key).or_insert(position); }
    assert_eq!(product.run.entries().iter().map(|e| (e.key, e.first)).collect::<Vec<_>>(), first.iter().map(|(&k, &p)| (k, p)).collect::<Vec<_>>());
    let Some(table) = &product.table else { return 0; };
    let mut positions: Vec<_> = first.values().copied().collect(); positions.sort_unstable();
    assert_eq!((0..positions.len()).map(|i| table.source_position(i).unwrap()).collect::<Vec<_>>(), positions);
    assert_eq!(table.interval(), product.interval);
    assert_eq!(table.memory().heap_bytes, table.set.memory().heap_bytes + table.representatives.memory().heap_bytes + table.inverse.memory().heap_bytes);
    let memory = table.memory(); let blocks = product.set.vertices().unwrap().div_ceil(128);
    assert_eq!(memory.set.heap_bytes, 104 * blocks - 24);
    assert!(memory.inverse.pointer_bits <= 2 * first.len());
    assert!(memory.representatives.high_bits < 3 * first.len());
    let queries: Vec<_> = first.keys().copied().chain((10000..10004).map(key)).collect();
    for q in &queries {
        let mut reads = 0;
        let (answer, work) = table.locate(q, |i| {
            assert!(i >= product.interval.start && i < product.interval.end().unwrap()); reads += 1; Some(source[i].key)
        }).unwrap();
        assert_eq!(reads, work.source_reads); let slot = table.set.slot(q);
        let owner = match answer {
            SetIntervalLookup::Unoccupied => {
                assert!(!slot.occupied && !first.contains_key(q));
                assert_eq!(work, SetIntervalQueryWork { key_hashes: 1, ..Default::default() }); None
            }
            SetIntervalLookup::Owner { position, key } => {
                assert!(slot.occupied); assert_eq!(source[position].key, key); assert_eq!(first[&key], position);
                assert_eq!(table.set.slot(&key), slot);
                assert_eq!(work.source_reads, work.inverse.forward_evaluations + 1);
                assert_eq!(work.representative_selects, work.source_reads); assert_eq!(work.key_hashes, work.source_reads + 1);
                assert!(work.inverse.forward_evaluations <= (product.interval.height as usize).min(first.len()));
                if first.contains_key(q) { assert_eq!(key, *q); }
                let source = expected.source(position);
                assert_eq!(verify_set_chain_source(context, product.interval, product.root, &source), Some(source.leaf));
                Some(SetChainOwner { source, slot: table.open(&key) })
            }
        };
        let children = expected.children.as_ref().unwrap();
        let exclusion = SetChainExclusion::Branch { set: product.set, children: [children[0].root, children[1].root], query: table.open(q), owner };
        assert_eq!(verify_set_chain_exclusion(context, product.interval, product.root, q, &exclusion), !first.contains_key(q));
    }
    queries.len()
}

#[test]
fn complete_interval_jobs_match_literal_source_roots_and_exact_service() {
    let log = [41; 32]; let context = SetChainContext::new(log); let mut seen = BTreeSet::new();
    let mut jobs = 0; let mut queries = 0; let mut saved = Vec::new();
    for length in [2usize, 4, 8] { for bits in 0..1usize << length {
        let source: Vec<_> = (0..length).map(|i| Event { key: key((bits >> i) & 1), record: key(i + 77) }).collect();
        let values = oracle::leaves(log, &source);
        let tree = oracle::Node::build(context.binding(), &values, Interval { start: 0, height: length.trailing_zeros() });
        tree.visit(&mut |node| { if node.interval.height > 0 { for mode in [PackedSetMode::Table, PackedSetMode::Root] {
            let mut reference = None;
            for budget in [1, 7, usize::MAX] {
                let (product, work) = drain(new_job(context, &values, node, mode), budget, &mut seen, |i, t| Some(oracle::seed(i, t)));
                queries += check_product(context, &source, node, &product); jobs += 1;
                if let Some(previous) = reference { assert_eq!(work, previous); } else { reference = Some(work); }
                if node.interval == tree.interval && mode == PackedSetMode::Table && budget == 1 {
                    saved.push((source.clone(), values.clone(), product));
                }
            }
        } } });
    } }
    for (mut source, values, product) in saved {
        source.extend((source.len()..source.len() + 19).map(|i| Event { key: key(i % 7), record: key(i + 700) }));
        assert_eq!(&oracle::leaves(log, &source)[..values.len()], &values);
        let tree = oracle::Node::build(context.binding(), &values, product.interval);
        queries += check_product(context, &source, &tree, &product);
    }
    assert_eq!(jobs, 11064);
    assert!(queries > 30000);
    for stage in [SetIntervalStage::Merge, SetIntervalStage::TakeRun, SetIntervalStage::ReserveKeys, SetIntervalStage::Keys,
        SetIntervalStage::StartTrial, SetIntervalStage::Graph, SetIntervalStage::Retry, SetIntervalStage::Prepared,
        SetIntervalStage::Encoding, SetIntervalStage::TakeSet, SetIntervalStage::ReserveHelpers, SetIntervalStage::EmitRepresentatives,
        SetIntervalStage::StartRepresentatives, SetIntervalStage::Representatives, SetIntervalStage::TakeRepresentatives,
        SetIntervalStage::StartInverse, SetIntervalStage::Inverse, SetIntervalStage::TakeInverse, SetIntervalStage::HashSet,
        SetIntervalStage::HashBranch, SetIntervalStage::Finish, SetIntervalStage::Complete] {
        assert!(seen.contains(&format!("{stage:?}")), "missing {stage:?}");
    }
    eprintln!("set-interval exhaustive jobs={jobs} owner/exclusion_queries={queries} service_states={}", seen.len());
}

#[test]
fn recursive_producer_and_selected_seed_root_replay_discard_temporary_helpers() {
    fn build(context: SetChainContext, values: &[SetChainLeaf], oracle: &oracle::Node, mode: PackedSetMode,
        budget: usize, jobs: &mut usize, queries: &mut usize, source: &[Event]) -> (SetRun, Hash)
    {
        if let Some(leaf) = oracle.leaf { return (SetRun::leaf(leaf.position, leaf.event.key).unwrap(), leaf.hash(context).unwrap()); }
        let children = oracle.children.as_ref().unwrap();
        let a = build(context, values, &children[0], mode, budget, jobs, queries, source);
        let b = build(context, values, &children[1], mode, budget, jobs, queries, source);
        let selected = oracle.set.as_ref().unwrap().root().seed;
        let cap = if mode == PackedSetMode::Root { 1 } else { 128 };
        let job = SetIntervalJob::new(context, a, b, mode, cap).unwrap();
        let (product, work) = drain(job, budget, &mut BTreeSet::new(), |i, t|
            Some(if mode == PackedSetMode::Root { selected } else { oracle::seed(i, t) }));
        if mode == PackedSetMode::Root { assert_eq!(work.trials, 1); assert!(product.table.is_none()); }
        assert_eq!(product.root, oracle.root); *jobs += 1;
        if oracle.interval.height >= 6 { *queries += check_product(context, source, oracle, &product); }
        if let Some(table) = &product.table {
            assert_eq!(table.inverse.len(), product.set.distinct); assert_eq!(table.representatives.len(), product.set.distinct);
            assert_eq!(table.representatives.universe(), 1usize << product.interval.height);
        }
        // Only the parent live run moves to the next ancestor. All historical
        // table/helper ownership is separate and temporary permutation is gone.
        (product.run, product.root)
    }
    let log = [43; 32]; let context = SetChainContext::new(log); let mut jobs = 0; let mut queries = 0;
    for length in [128usize, 512] { for pattern in 0..8 {
        let source = source(length, pattern); let values = oracle::leaves(log, &source);
        let tree = oracle::Node::build(context.binding(), &values, Interval { start: 0, height: length.trailing_zeros() });
        for mode in [PackedSetMode::Table, PackedSetMode::Root] { for budget in [1, 11, usize::MAX] {
            let (_, root) = build(context, &values, &tree, mode, budget, &mut jobs, &mut queries, &source); assert_eq!(root, tree.root);
        } }
    } }
    assert_eq!(jobs, 30624); assert!(queries > 10000);
    eprintln!("set-interval recursive jobs={jobs} larger owner/exclusion_queries={queries}");
}

#[test]
fn unavailable_exhausted_unwinding_and_corrupt_helpers_fail_without_false_certification() {
    let log = [47; 32]; let context = SetChainContext::new(log); let source = source(2, 1);
    let values = oracle::leaves(log, &source); let tree = oracle::Node::build(context.binding(), &values, Interval { start: 0, height: 1 });
    let sorted: Vec<_> = source.iter().map(|e| e.key).collect::<BTreeSet<_>>().into_iter().collect();
    let bad_seed = (0..10000).find_map(|trial| {
        let seed = oracle::seed(tree.interval, trial); let mut job = PackedSetJob::new(sorted.clone(), seed, PackedSetMode::Root).unwrap();
        job.advance_graph(usize::MAX).unwrap(); job.is_cyclic().then_some(seed)
    }).unwrap();
    let selected = tree.set.as_ref().unwrap().root().seed;
    for budget in [1, 7, usize::MAX] { for mode in [PackedSetMode::Table, PackedSetMode::Root] {
        let job = new_job(context, &values, &tree, mode);
        let (product, work) = drain(job, budget, &mut BTreeSet::new(), |_, trial| Some(if trial < 3 { bad_seed } else { selected }));
        assert_eq!(work.trials, 4); assert_eq!(product.root, tree.root);
    } }
    let mut missing = new_job(context, &values, &tree, PackedSetMode::Table);
    assert_eq!(missing.advance_prepare(usize::MAX, |_, _| None), Err(SetIntervalError::UnavailableSeed));
    assert_eq!((missing.work().seed_requests, missing.work().trials), (1, 0));
    let mut exhausted = new_job(context, &values, &tree, PackedSetMode::Table); exhausted.trial_limit = 2;
    assert_eq!(exhausted.advance_prepare(usize::MAX, |_, _| Some(bad_seed)), Err(SetIntervalError::TrialLimit));
    assert_eq!((exhausted.work().seed_requests, exhausted.work().trials), (2, 2));
    let mut unwind = new_job(context, &values, &tree, PackedSetMode::Table);
    assert!(std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        unwind.advance_prepare(usize::MAX, |_, _| panic!("fixture sampler unwind")).ok();
    })).is_err());
    for job in [&mut missing, &mut exhausted, &mut unwind] {
        assert_eq!(job.stage(), SetIntervalStage::Failed); assert!(job.accepted_seed().is_none() && job.product().is_none());
        assert_eq!(job.advance_prepare(0, |_, _| Some(selected)), Err(SetIntervalError::Failed));
        assert_eq!(job.advance_finalize(0), Err(SetIntervalError::Failed));
    }
    let mut overflow = new_job(context, &values, &tree, PackedSetMode::Root); overflow.work.prepare_steps = usize::MAX;
    assert_eq!(overflow.advance_prepare(1, |_, _| Some(selected)), Err(SetIntervalError::SizeOverflow));
    assert!(overflow.finish().is_err());
    let mut overflow = new_job(context, &values, &tree, PackedSetMode::Root);
    overflow.advance_prepare(usize::MAX, |_, _| Some(selected)).unwrap(); overflow.work.finalize_steps = usize::MAX;
    assert_eq!(overflow.advance_finalize(1), Err(SetIntervalError::SizeOverflow)); assert!(overflow.accepted_seed().is_none());
    let unfinished = new_job(context, &values, &tree, PackedSetMode::Root); assert!(matches!(unfinished.finish(), Err(SetIntervalError::Incomplete)));
    assert!(SetIntervalJob::new(context, (run(&values, Interval { start: 0, height: 0 }), [0; 32]),
        (run(&values, Interval { start: 1, height: 0 }), [0; 32]), PackedSetMode::Table, 0).is_err());
    assert!(SetIntervalJob::new(context, (run(&values, Interval { start: 1, height: 0 }), [0; 32]),
        (run(&values, Interval { start: 0, height: 0 }), [0; 32]), PackedSetMode::Table, 1).is_err());

    let mut bad_permutation = new_job(context, &values, &tree, PackedSetMode::Table);
    bad_permutation.advance_prepare(usize::MAX, |_, _| Some(selected)).unwrap();
    while bad_permutation.stage() != SetIntervalStage::StartInverse { bad_permutation.advance_finalize(1).unwrap(); }
    bad_permutation.permutation[1] = bad_permutation.permutation[0];
    assert_eq!(bad_permutation.advance_finalize(usize::MAX), Err(SetIntervalError::Inverse(InverseIndexError::NotPermutation)));
    assert!(bad_permutation.product().is_none() && bad_permutation.accepted_seed().is_none());
    assert_eq!(bad_permutation.advance_finalize(1), Err(SetIntervalError::Failed));

    let (product, _) = drain(new_job(context, &values, &tree, PackedSetMode::Table), 1, &mut BTreeSet::new(), |_, _| Some(selected));
    let table = product.table.as_ref().unwrap(); let q = source[0].key;
    assert!(table.locate(&q, |_| None).is_none());
    let (_, honest_work) = table.locate(&q, |p| Some(source[p].key)).unwrap(); let mut reads = 0;
    let empty = (1000..10000).map(key).find(|q| !table.set.slot(q).occupied).unwrap();
    assert!(table.locate(&q, |p| { reads += 1; Some(if reads == honest_work.source_reads { empty } else { source[p].key }) }).is_none());
    let mut bad_table = product.table.unwrap();
    bad_table.representatives = RepresentativeIndex::new(20, vec![17, 18]).unwrap().0;
    assert!(bad_table.locate(&q, |_| panic!("out-of-interval source read")).is_none());

    // Local geometry does not authenticate supplied child roots.
    let mut false_job = new_job(context, &values, &tree, PackedSetMode::Root); false_job.children[0][0] ^= 1;
    let (false_product, _) = drain(false_job, 1, &mut BTreeSet::new(), |_, _| Some(selected));
    assert_ne!(false_product.root, tree.root);
}

#[test]
fn shifted_native_address_boundary_and_single_key_child_capacity_are_counted() {
    let context = SetChainContext::new([53; 32]); let start = usize::MAX - 3;
    let interval = Interval { start, height: 1 };
    let leaves = [SetChainLeaf::next(context, start, Event { key: key(0), record: key(700) }, None).unwrap(),
        SetChainLeaf::next(context, start + 1, Event { key: key(1), record: key(701) }, None).unwrap()];
    let children = [leaves[0].hash(context).unwrap(), leaves[1].hash(context).unwrap()];
    let mut roots = Vec::new();
    for mode in [PackedSetMode::Table, PackedSetMode::Root] {
        let job = SetIntervalJob::new(context, (SetRun::leaf(start, leaves[0].event.key).unwrap(), children[0]),
            (SetRun::leaf(start + 1, leaves[1].event.key).unwrap(), children[1]), mode, 128).unwrap();
        let (product, _) = drain(job, 1, &mut BTreeSet::new(), |i, t| Some(oracle::seed(i, t)));
        assert_eq!(product.root, oracle::branch(context.binding(), interval, product.set, children)); roots.push(product.root);
        if let Some(table) = product.table {
            for i in 0..2 {
                let (answer, _) = table.locate(&leaves[i].event.key, |p| leaves.get(p - start).map(|l| l.event.key)).unwrap();
                assert_eq!(answer, SetIntervalLookup::Owner { position: start + i, key: leaves[i].event.key });
                let proof = crate::SetChainSourceProof { leaf: leaves[i], path: vec![crate::SetChainStep { set: product.set, sibling: children[1 - i] }] };
                assert_eq!(verify_set_chain_source(context, interval, product.root, &proof), Some(leaves[i]));
            }
        }
    }
    assert_eq!(roots[0], roots[1]);
    let log = [59; 32]; let context = SetChainContext::new(log); let source = source(16, 0);
    let values = oracle::leaves(log, &source); let tree = oracle::Node::build(context.binding(), &values, Interval { start: 0, height: 4 });
    for mode in [PackedSetMode::Table, PackedSetMode::Root] {
        let job = new_job(context, &values, &tree, mode);
        let input = job.work().merge.input_capacity_bytes;
        // Each single-key child owns capacity two after a real child merge.
        assert_eq!(input, 4 * size_of::<crate::SetRunEntry>());
        let (product, work) = drain(job, 1, &mut BTreeSet::new(), |i, t| Some(oracle::seed(i, t)));
        assert_eq!(product.run.entries().len(), 1); assert_eq!(product.run.memory().entry_capacity, 2);
        assert!(work.peak_heap_bytes >= input); assert!(work.merge.peak_heap_bytes >= input);
    }
}
