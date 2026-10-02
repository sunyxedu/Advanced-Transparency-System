use std::collections::BTreeMap;
use sha2::{Digest, Sha256};
use crate::*;

fn key(value: usize) -> Hash { Sha256::digest(format!("key/{value}").as_bytes()).into() }
fn event(position: usize, label: usize) -> Event {
    Event { key: key(label), record: Sha256::digest(format!("record/{position}/{label}").as_bytes()).into() }
}
fn seed(interval: Interval, salt: usize) -> BucketSeed {
    // Reproducible correctness fixture, NOT independently sampled randomness.
    let mut bytes = Vec::new();
    for block in 0..3 {
        bytes.extend_from_slice(&Sha256::digest(format!("seed/{salt}/{}/{}/{block}", interval.start, interval.height).as_bytes()));
    }
    BucketSeed::decode(bytes[..80].try_into().unwrap())
}

fn recursive_group(context: &Hash, q: &Hash, occurrences: &[Occurrence]) -> Group {
    if occurrences.len() == 1 { return singleton_group(context, q, occurrences[0]).unwrap(); }
    let first = occurrences[0].position;
    let last = occurrences.last().unwrap().position;
    let height = usize::BITS - (first ^ last).leading_zeros();
    let middle = (first & !((1usize << height) - 1)) + (1usize << (height - 1));
    let cut = occurrences.partition_point(|occurrence| occurrence.position < middle);
    join_groups(context, q, recursive_group(context, q, &occurrences[..cut]), recursive_group(context, q, &occurrences[cut..])).unwrap()
}

fn direct_batch(context: &Hash, interval: Interval, entries: &[BatchEntry]) -> Hash {
    if entries.len() == 1 { return crate::protocol::batch_leaf(context, interval, entries[0]); }
    let mut hash = Sha256::new();
    hash.update(if entries.is_empty() { &b"ats-counter/batch-empty/v1\0"[..] } else { &b"ats-counter/batch-branch/v1\0"[..] });
    hash.update(context);
    for value in [interval.start, interval.height as usize] { hash.update((value as u64).to_be_bytes()); }
    if !entries.is_empty() {
        let middle = entries.len() / 2;
        hash.update(direct_batch(context, interval, &entries[..middle]));
        hash.update(direct_batch(context, interval, &entries[middle..]));
    }
    hash.finalize().into()
}

// Deliberately independent, unoptimized replay oracle: rescan source events,
// count their buckets individually, and partition complete occurrence lists.
// This is not the production auditor or its advertised construction bound.
fn replay_interval(context: &Hash, events: &[Event], interval: Interval, seed_fn: &impl Fn(Interval) -> BucketSeed) -> Hash {
    if interval.height == 0 {
        let source = events[interval.start];
        return singleton_group(context, &source.key, Occurrence { position: interval.start, record: source.record }).unwrap().hash;
    }
    let end = interval.end().unwrap();
    let mut groups = BTreeMap::<Hash, Vec<Occurrence>>::new();
    for (position, source) in events.iter().enumerate().take(end).skip(interval.start) {
        groups.entry(source.key).or_default().push(Occurrence { position, record: source.record });
    }
    let seed = seed_fn(interval);
    let mut counts = vec![0; bucket_count(groups.len()).unwrap()];
    for source in &events[interval.start..end] {
        let bucket = seed.bucket(&source.key, counts.len()).unwrap();
        counts[bucket] += 1;
    }
    let counters = CounterTree::build(&counts, usize::BITS - end.leading_zeros()).unwrap().root();
    let (left, right) = interval.children().unwrap();
    let mut born = Vec::new();
    for (q, occurrences) in &groups {
        if occurrences[0].position < right.start && occurrences.last().unwrap().position >= right.start {
            born.push(BatchEntry { key: *q, group: recursive_group(context, q, occurrences) });
        }
    }
    let header = Header { distinct: groups.len(), seed, counters, births: born.len(), batch: direct_batch(context, interval, &born) };
    branch_root(context, interval, header.hash(context, interval),
        [replay_interval(context, events, left, seed_fn), replay_interval(context, events, right, seed_fn)])
}

fn replay(context: &Hash, events: &[Event], count: usize, seed_fn: &impl Fn(Interval) -> BucketSeed) -> Checkpoint {
    let roots: Vec<_> = cover(count).into_iter().map(|interval| replay_interval(context, events, interval, seed_fn)).collect();
    checkpoint(context, count, &roots).unwrap()
}

fn expected(events: &[Event], count: usize, q: &Hash) -> Vec<Occurrence> {
    events.iter().enumerate().take(count).filter(|(_, event)| event.key == *q)
        .map(|(position, event)| Occurrence { position, record: event.record }).collect()
}

#[test]
fn all_small_histories_match_source_replay_and_survive_later_appends() {
    let context = [41; 32];
    let mut cases = 0;
    for length in 0..=5 {
        for mut encoding in 0..3usize.pow(length) {
            let mut archive = EagerArchive::new(context);
            let mut events = Vec::new();
            let mut saved = Vec::new();
            for n in 0..=length as usize {
                if n != 0 {
                    let source = event(n - 1, encoding % 3);
                    encoding /= 3;
                    archive.append(source, |interval| seed(interval, 17)).unwrap();
                    events.push(source);
                }
                let cp = archive.checkpoint(n).unwrap();
                assert_eq!(cp, replay(&context, &events, n, &|interval| seed(interval, 17)));
                for label in 0..4 {
                    let q = key(label);
                    let (proof, work) = archive.prove_history(n, &q).unwrap();
                    assert_eq!(verify_history(&context, cp, &q, &proof), Some(expected(&events, n, &q)));
                    assert_eq!(work.visited, n.count_ones() as usize + 2 * work.splits);
                    assert!(work.searched_position_entries <= n);
                    assert!(work.directory_bits <= 256);
                    saved.push((cp, q, proof));
                    cases += 1;
                }
            }
            for (cp, q, proof) in saved {
                assert_eq!(archive.checkpoint(cp.count).unwrap(), cp);
                assert_eq!(archive.prove_history(cp.count, &q).unwrap().0, proof);
                assert_eq!(verify_history(&context, cp, &q, &proof), Some(expected(&events, cp.count, &q)));
            }
        }
    }
    assert_eq!(cases, 8020);
}

#[test]
fn larger_original_roots_batches_and_archive_capacities_match_independent_definitions() {
    let context = [52; 32];
    for pattern in 0..4 {
        let mut archive = EagerArchive::new(context);
        let events: Vec<_> = (0..129).map(|i| event(i, match pattern { 0 => i, 1 => 0, 2 => i % 7, _ => (i / 5) ^ (i % 3) })).collect();
        let mut saved = Vec::new();
        for (i, &source) in events.iter().enumerate() {
            let previous_storage = archive.storage_work();
            archive.append(source, |interval| seed(interval, 23)).unwrap();
            let n = i + 1;
            let storage = archive.storage_work();
            assert_eq!(storage.items - previous_storage.items, 2 + n.trailing_zeros() as usize);
            assert!(storage.descriptor_items_at_growth - previous_storage.descriptor_items_at_growth
                <= 3 * (usize::BITS - (n + 1).leading_zeros()) as usize);
            let cp = archive.checkpoint(n).unwrap();
            if n <= 17 || [31, 32, 63, 64, 65, 127, 128, 129].contains(&n) {
                assert_eq!(cp, replay(&context, &events, n, &|interval| seed(interval, 23)));
                for label in [0, 1, 3, 7, 64, 128, 999] {
                    let q = key(label);
                    let (proof, work) = archive.prove_history(n, &q).unwrap();
                    assert_eq!(verify_history(&context, cp, &q, &proof), Some(expected(&events, n, &q)));
                    assert_eq!(work.visited, n.count_ones() as usize + 2 * work.splits);
                    assert!(work.maximum_searched_birth_entries <= usize::BITS as usize - n.leading_zeros() as usize);
                    saved.push((cp, q, proof));
                }
            }
            let memory = archive.memory();
            assert_eq!(memory.intervals, n - n.count_ones() as usize);
            assert_eq!(memory.position_entries, n);
            assert!(memory.branch_groups <= n - archive.distinct());
            assert_eq!(memory.branch_groups, archive.work().group_joins);
            assert_eq!(archive.build_work().index_hashes() + archive.work().source_hashes + archive.work().publication_hashes,
                archive.work().index_hashes());
            assert_eq!(memory.counter_hashes, 2 * memory.counter_words - memory.intervals);
            if pattern == 0 { assert_eq!(memory.batches, 0); }
            assert!(memory.heap_bytes() > 0);
        }
        for (cp, q, proof) in saved {
            assert_eq!(archive.checkpoint(cp.count).unwrap(), cp);
            let (later, work) = archive.prove_history(cp.count, &q).unwrap();
            assert_eq!(later, proof);
            assert!(work.searched_position_entries <= cp.count);
        }
        for height in 1..=7 {
            let size = 1usize << height;
            for start in (0..=129 - size).step_by(size) {
                let interval = Interval { start, height };
                let node = archive.node(interval).unwrap();
                assert_eq!(node.batch.root, direct_batch(&context, interval, &node.batch.entries));
                for (index, &entry) in node.batch.entries.iter().enumerate() {
                    let proof = node.batch.prove(index).unwrap();
                    assert!(verify_batch(&context, interval, node.batch.entries.len(), node.batch.root, entry, &proof));
                    let mut bad = proof.clone(); bad.index = node.batch.entries.len();
                    assert!(!verify_batch(&context, interval, node.batch.entries.len(), node.batch.root, entry, &bad));
                    let mut changed = entry; changed.key[0] ^= 1;
                    assert!(!verify_batch(&context, interval, node.batch.entries.len(), node.batch.root, changed, &proof));
                    for at in 0..proof.siblings.len() {
                        let mut bad = proof.clone(); bad.siblings[at][0] ^= 1;
                        assert!(!verify_batch(&context, interval, node.batch.entries.len(), node.batch.root, entry, &bad));
                    }
                }
            }
        }
    }
}

#[test]
fn all_bucket_collisions_increase_search_work_but_never_drop_real_results() {
    let context = [63; 32];
    let constant = BucketSeed { coefficients: [0; 4], offset: 0 };
    let events: Vec<_> = (0..65).map(|i| event(i, i)).collect();
    let mut archive = EagerArchive::new(context);
    for &source in &events { archive.append(source, |_| constant).unwrap(); }
    for n in 1..=events.len() {
        let cp = archive.checkpoint(n).unwrap();
        for label in [0, 31, 64, 999] {
            let q = key(label);
            let (proof, work) = archive.prove_history(n, &q).unwrap();
            assert_eq!(verify_history(&context, cp, &q, &proof), Some(expected(&events, n, &q)));
            assert_eq!(work.visited, 2 * n - n.count_ones() as usize);
            assert_eq!(work.splits, n - n.count_ones() as usize);
        }
    }
    let mut hot = EagerArchive::new(context);
    for i in 0..64 { hot.append(event(i, 0), |_| constant).unwrap(); }
    let (proof, work) = hot.prove_history(64, &key(0)).unwrap();
    assert_eq!(work.visited, 1);
    assert_eq!(work.output, 64);
    assert_eq!(work.groups, 1);
    assert_eq!(verify_history(&context, hot.checkpoint(64).unwrap(), &key(0), &proof).unwrap().len(), 64);
}

#[test]
fn group_history_proofs_reject_omission_duplication_context_and_birth_path_splicing() {
    let context = [74; 32];
    let events: Vec<_> = (0..16).map(|i| event(i, if i < 2 { 0 } else { i })).collect();
    let q = key(0);
    let (archive, original) = (0..1000).find_map(|salt| {
        let mut archive = EagerArchive::new(context);
        for &source in &events { archive.append(source, |interval| seed(interval, salt)).unwrap(); }
        let proof = archive.prove_history(16, &q).unwrap().0;
        matches!(&proof.roots[0], QueryProof::Group { .. }).then_some((archive, proof))
    }).unwrap();
    let cp = archive.checkpoint(16).unwrap();
    let rejects = |proof: &HistoryProof| assert!(verify_history(&context, cp, &q, proof).is_none());
    assert_eq!(verify_history(&context, cp, &q, &original), Some(expected(&events, 16, &q)));
    assert!(verify_history(&[75; 32], cp, &q, &original).is_none());
    assert!(verify_history(&context, cp, &key(1), &original).is_none());
    assert!(verify_history(&context, Checkpoint { count: 15, ..cp }, &q, &original).is_none());
    for case in 0..13 {
        let mut changed = original.clone();
        let QueryProof::Group { header, children, counter, occurrences, certificate } = &mut changed.roots[0] else { unreachable!() };
        match case {
            0 => { occurrences.pop(); }
            1 => { occurrences.push(occurrences[0]); }
            2 => { occurrences.swap(0, 1); }
            3 => { occurrences[0].record[0] ^= 1; }
            4 => { occurrences[1].position = 2; }
            5 => { header.seed.offset ^= 1; }
            6 => { children[0][0] ^= 1; }
            7 => { counter.start.block ^= 1; }
            8 => { certificate.path.pop(); }
            9 => { certificate.path[0].sibling[0] ^= 1; }
            10 => { certificate.birth.as_mut().unwrap().children[0][0] ^= 1; }
            11 => { certificate.birth.as_mut().unwrap().batch.index = 9; }
            12 => { certificate.birth = None; }
            _ => unreachable!(),
        }
        rejects(&changed);
    }
    let mut changed = original.clone(); changed.roots.clear(); rejects(&changed);
    let mut changed = original.clone(); changed.roots.push(original.roots[0].clone()); rejects(&changed);
    let mut changed = original.clone();
    let QueryProof::Group { header, children, counter, .. } = changed.roots.remove(0) else { unreachable!() };
    changed.roots.push(QueryProof::Zero { header, children, counter }); rejects(&changed);
}

#[test]
fn semantic_replay_is_required_and_detects_a_cryptographically_valid_false_zero_index() {
    let context = [85; 32];
    let events = [event(0, 0), event(1, 1)];
    let interval = Interval { start: 0, height: 1 };
    let mut archive = EagerArchive::new(context);
    for &source in &events { archive.append(source, |interval| seed(interval, 41)).unwrap(); }
    let honest = archive.checkpoint(2).unwrap();
    let node = archive.node(interval).unwrap();
    let mut header = node.header;
    let bucket = header.seed.bucket(&key(0), header.counters.counters().unwrap()).unwrap();
    let mut false_counts = vec![0; header.counters.counters().unwrap()];
    // Keep the total and all public dimensions valid while moving the mass out
    // of the requested bucket. This index must fail FULL semantic replay.
    false_counts[(bucket + 1) % header.counters.counters().unwrap()] = 2;
    let counters = CounterTree::build(&false_counts, header.counters.block_bits).unwrap();
    header.counters = counters.root();
    assert!(header.valid(interval));
    let children = [archive.root(Interval { start: 0, height: 0 }).unwrap(), archive.root(Interval { start: 1, height: 0 }).unwrap()];
    let root = branch_root(&context, interval, header.hash(&context, interval), children);
    let false_checkpoint = checkpoint(&context, 2, &[root]).unwrap();
    let proof = HistoryProof { roots: vec![QueryProof::Zero { header, children, counter: counters.open_counter(bucket).unwrap().1 }] };
    assert_eq!(verify_history(&context, false_checkpoint, &key(0), &proof), Some(Vec::new()));
    assert!(verify_history(&context, honest, &key(0), &proof).is_none());
    assert_ne!(false_checkpoint, replay(&context, &events, 2, &|interval| seed(interval, 41)));
    assert_eq!(honest, replay(&context, &events, 2, &|interval| seed(interval, 41)));
}

#[test]
fn malformed_query_shapes_and_unavailable_checkpoints_fail_closed() {
    let context = [96; 32];
    let mut archive = EagerArchive::new(context);
    let empty = archive.checkpoint(0).unwrap();
    assert_eq!(verify_history(&context, empty, &key(0), &HistoryProof { roots: vec![] }), Some(vec![]));
    assert_eq!(archive.checkpoint(1), Err(ArchiveError::OutsideHistory));
    assert_eq!(archive.prove_history(1, &key(0)), Err(ArchiveError::OutsideHistory));
    archive.append(event(0, 0), |_| unreachable!()).unwrap();
    let cp = archive.checkpoint(1).unwrap();
    let good = archive.prove_history(1, &key(0)).unwrap().0;
    let bad = HistoryProof { roots: vec![QueryProof::Split { header: [0; 32], left: Box::new(good.roots[0].clone()), right: Box::new(good.roots[0].clone()) }] };
    assert!(verify_history(&context, cp, &key(0), &bad).is_none());
    assert_eq!(verify_chronicle(&context, Interval { start: 0, height: 1 }, Interval { start: 0, height: 0 }, [0; 32], &[]), None);
    assert_eq!(verify_chronicle(&context, Interval { start: 1, height: 1 }, Interval { start: 0, height: 2 }, [0; 32], &[]), None);
    assert!(checkpoint(&context, 3, &[[0; 32]]).is_none());
}

#[test]
fn zero_and_split_proofs_bind_all_children_and_interrupted_appends_poison_publication() {
    let context = [107; 32];
    let constant = BucketSeed { coefficients: [0; 4], offset: 0 };
    let mut archive = EagerArchive::new(context);
    for i in 0..4 { archive.append(event(i, i), |_| constant).unwrap(); }
    let cp = archive.checkpoint(4).unwrap();
    let q = key(99);
    let good = archive.prove_history(4, &q).unwrap().0;
    assert_eq!(verify_history(&context, cp, &q, &good), Some(vec![]));
    for change in 0..4 {
        let mut proof = good.clone();
        let QueryProof::Split { header, left, right } = &mut proof.roots[0] else { unreachable!() };
        match change {
            0 => { header[0] ^= 1; }
            1 => { std::mem::swap(left, right); }
            2 => { *left = Box::new(QueryProof::Leaf(event(0, 0))); }
            3 => {
                let QueryProof::Split { left, .. } = &mut **left else { unreachable!() };
                *left = Box::new(QueryProof::Leaf(event(0, 99)));
            }
            _ => unreachable!(),
        }
        assert!(verify_history(&context, cp, &q, &proof).is_none());
    }
    let mut honest = EagerArchive::new(context);
    for i in 0..8 { honest.append(event(i, 0), |interval| seed(interval, 71)).unwrap(); }
    let (q, proof) = (1..100).find_map(|i| {
        let q = key(i);
        let proof = honest.prove_history(8, &q).unwrap().0;
        matches!(&proof.roots[0], QueryProof::Zero { .. }).then_some((q, proof))
    }).unwrap();
    let cp = honest.checkpoint(8).unwrap();
    assert_eq!(verify_history(&context, cp, &q, &proof), Some(vec![]));
    for change in 0..4 {
        let mut altered = proof.clone();
        let QueryProof::Zero { header, children, counter } = &mut altered.roots[0] else { unreachable!() };
        match change {
            0 => { header.counters.summary.bit_len -= 1; }
            1 => { header.distinct = usize::MAX; }
            2 => { children[1][0] ^= 1; }
            3 => { counter.end.leaf_index = usize::MAX; }
            _ => unreachable!(),
        }
        assert!(verify_history(&context, cp, &q, &altered).is_none());
    }
    let mut interrupted = EagerArchive::new(context);
    interrupted.append(event(0, 0), |_| constant).unwrap();
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        interrupted.append(event(1, 1), |_| panic!("injected seed provider interruption"))
    }));
    assert!(result.is_err());
    assert_eq!(interrupted.checkpoint(1), Err(ArchiveError::Failed));
    assert_eq!(interrupted.prove_history(1, &key(0)), Err(ArchiveError::Failed));
    assert_eq!(interrupted.append(event(2, 2), |_| constant), Err(ArchiveError::Failed));
}

#[test]
fn cached_peak_publication_matches_full_reconstruction_and_linear_index_hash_ledger() {
    // Independent Python/hashlib fixture for the versioned framed encoding.
    let fixture = checkpoint(&[7; 32], 3, &[[1; 32], [2; 32]]).unwrap();
    let hex: String = fixture.root.iter().map(|byte| format!("{byte:02x}")).collect();
    assert_eq!(hex, "2fe6261af3de574a8fb8c5fe6abfd193a32051469c2797d38c388ffdf6eb3e95");
    assert_ne!(fixture.root, checkpoint(&[7; 32], 5, &[[1; 32], [2; 32]]).unwrap().root);
    assert_ne!(fixture.root, checkpoint(&[7; 32], 3, &[[2; 32], [1; 32]]).unwrap().root);
    assert_ne!(fixture.root, checkpoint(&[8; 32], 3, &[[1; 32], [2; 32]]).unwrap().root);
    let context = [162; 32];
    for pattern in 0..3 {
        let mut archive = EagerArchive::new(context);
        let mut saved = vec![archive.checkpoint(0).unwrap()];
        assert_eq!(archive.work().index_hashes(), 2);
        for i in 0..1025 {
            archive.append(event(i, match pattern { 0 => i, 1 => 0, _ => i % 17 }), |interval| seed(interval, 83)).unwrap();
            let n = i + 1;
            let roots: Vec<_> = cover(n).into_iter().map(|interval| archive.root(interval).unwrap()).collect();
            let cp = archive.checkpoint(n).unwrap();
            assert_eq!(Some(cp), checkpoint(&context, n, &roots));
            saved.push(cp);
            let work = archive.work();
            assert_eq!(work.source_hashes, n);
            assert_eq!(work.publication_hashes, 2 * (n + 1));
            assert!(work.counter_words <= 68 * n);
            assert!(work.counter_hashes <= 136 * n);
            assert!(work.index_hashes() <= 145 * n + 2);
            assert!(work.counter_buckets <= 32 * work.merged_keys);
            assert_eq!(work.counter_markers, work.counter_buckets + work.intervals);
            if pattern == 1 { assert_eq!(work.merged_keys, work.intervals); }
        }
        for (count, cp) in saved.into_iter().enumerate() { assert_eq!(archive.checkpoint(count).unwrap(), cp); }
        assert!(archive.memory().checkpoints >= 1026 * std::mem::size_of::<Hash>());
    }
}
