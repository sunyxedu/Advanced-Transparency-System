use super::*;
use crate::*;
pub(super) use crate::compact_oracle as oracle;
use crate::compact_protocol::large_root;
use oracle::{Oracle, Stats, events, key, seed};

fn check_work(archive: &CompactArchive, expected: Stats, count: usize) {
    let work = archive.work(); let memory = archive.memory();
    assert_eq!((work.job_steps, work.job_allocations), (expected.job_steps, expected.job_allocations));
    assert_eq!(work.source_hashes, count);
    assert_eq!((work.merged_keys, work.group_joins), (expected.merged, expected.joins));
    assert_eq!((work.single_nodes, work.pair_nodes, work.small_nodes, work.large_nodes), (expected.single, expected.pair, expected.small, expected.large));
    assert_eq!(work.seed_requests, expected.large);
    assert_eq!((work.buckets, work.bucket_additions), (expected.buckets, expected.bucket_additions));
    assert_eq!((work.counter_words, work.counter_markers, work.counter_hashes), (expected.words, expected.markers, expected.counter_hashes));
    assert_eq!((work.counter_hashed_bytes, work.counter_sha256_compressions), (expected.counter_bytes, expected.counter_compressions));
    assert_eq!((work.large_birth_entries, work.batch_hashes), (expected.births, expected.batch_hashes));
    assert_eq!(work.header_hashes, expected.small + expected.large);
    assert_eq!(work.chronology_hashes, expected.pair + expected.small + expected.large);
    assert_eq!(work.publication_hashes, 2 * count + 2);
    assert_eq!(work.index_hashes(), expected.hashes(count));
    assert_eq!(memory.intervals, count - count.count_ones() as usize);
    assert_eq!(memory.position_entries, count);
    assert_eq!(memory.large_birth_entries, expected.births);
    assert!(memory.slots <= 2 * count * std::mem::size_of::<usize>() + 48 * (count + 1).ilog2() as usize);
    assert!(memory.heap_bytes() >= 64 * count);
}
fn build(oracle: &Oracle, zero: bool) -> CompactArchive {
    let mut archive = CompactArchive::new(oracle.context);
    for &event in &oracle.events { archive.append(event, |interval| seed(interval, zero)).unwrap(); }
    check_work(&archive, oracle.cumulative[oracle.events.len()], oracle.events.len()); archive
}
fn coverage(proof: &CompactQueryProof, counts: &mut [usize; 12]) {
    let index = match proof { CompactQueryProof::Leaf(_) => 0, CompactQueryProof::Pair(_) => 1,
        CompactQueryProof::Dense { .. } => 2, CompactQueryProof::Small { .. } => 3, CompactQueryProof::Zero { .. } => 4,
        CompactQueryProof::Group { claim, .. } => {
            let kind = match &claim.certificate { CompactGroupCertificate::Local(_) => 7,
                CompactGroupCertificate::Remote { birth, .. } => match birth { CompactBirth::Leaf => 8,
                    CompactBirth::Dense { .. } => 9, CompactBirth::Small(_) => 10, CompactBirth::Large { .. } => 11 } };
            counts[kind] += 1; 5
        },
        CompactQueryProof::Split { left, right, .. } => { coverage(left, counts); coverage(right, counts); 6 },
    };
    counts[index] += 1;
}

#[test]
fn compact_nodes_original_histories_and_hash_ledgers_match_independent_source_reconstruction() {
    let (mut nodes, mut checkpoints, mut queries, mut suffixes) = (0, 0, 0, 0); let mut covered = [0; 12];
    for (density, limit) in [(3, 2), (4, 4)] {
        for pattern in 0..9 {
            let oracle = Oracle::new(density, limit, events(pattern, 65), false);
            let mut archive = CompactArchive::new(oracle.context); let mut saved = Vec::new(); let mut transcripts = vec![Vec::new()];
            assert_eq!(archive.checkpoint(0).unwrap(), oracle.checkpoint(0)); checkpoints += 1;
            for (position, &event) in oracle.events.iter().enumerate() {
                let count = position + 1; let mut sampled = Vec::new();
                archive.append(event, |interval| { let value = seed(interval, false); sampled.push(value); value }).unwrap();
                assert_eq!(archive.seed_transcript(count).unwrap(), sampled); transcripts.push(sampled);
                assert_eq!(archive.checkpoint(count).unwrap(), oracle.checkpoint(count)); checkpoints += 1;
                check_work(&archive, oracle.cumulative[count], count);
                for height in 0..=count.trailing_zeros() {
                    let interval = Interval { start: count - (1 << height), height };
                    assert_eq!(archive.root(interval, &mut CompactQueryWork::default()).unwrap(), oracle.root(interval)); nodes += 1;
                    if height != 0 { assert_eq!(Some(archive.label(interval, &mut CompactQueryWork::default()).unwrap()), oracle.nodes[&(interval.start, height)].label); }
                }
                if [1, 8, 16, 33, 65].contains(&count) {
                    saved.push((count, archive.prove_history(count, &key(0)).unwrap().0, archive.prove_summary(count, &key(1)).unwrap().0));
                }
            }
            for count in 0..=65 {
                let cp = archive.checkpoint(count).unwrap(); assert_eq!(cp, oracle.checkpoint(count));
                assert_eq!(archive.seed_transcript(count).unwrap(), transcripts[count]);
                for label in [0, 1, 2, 3, 6, 10, 100, 999] {
                    let query = key(label); let expected = oracle.history(count, query);
                    let (proof, work) = archive.prove_history(count, &query).unwrap();
                    assert_eq!(verify_compact_history(oracle.context, cp, &query, &proof), Some(expected.clone()));
                    assert_eq!(work.output, expected.len()); assert!(work.maximum_position_search <= count && work.maximum_batch_search <= count);
                    let (summary, work) = archive.prove_summary(count, &query).unwrap();
                    assert_eq!(verify_compact_summary(oracle.context, cp, &query, &summary), Some(CompactAnswer { count: expected.len(), latest: expected.last().copied() }));
                    assert_eq!(verify_compact_latest(oracle.context, cp, &query, &summary), Some(expected.last().copied()));
                    assert_eq!(work.output, 0); assert!(work.maximum_position_search <= count && work.maximum_batch_search <= count);
                    for root in &proof.roots { coverage(root, &mut covered); }
                    for start in [0, count / 2, count, count + 1] {
                        let absent = start <= count && expected.last().is_none_or(|last| last.position < start);
                        assert_eq!(verify_compact_suffix_absence(oracle.context, cp, &query, start, &summary), absent);
                        let generated = archive.prove_suffix_absence(count, &query, start);
                        assert_eq!(generated.is_ok(), absent);
                        if let Ok((proof, work)) = generated { assert!(verify_compact_suffix_absence(oracle.context, cp, &query, start, &proof)); assert_eq!(work.output, 0); }
                        suffixes += 1;
                    }
                    queries += 1;
                }
            }
            for (count, history, summary) in saved {
                assert_eq!(archive.prove_history(count, &key(0)).unwrap().0, history);
                assert_eq!(archive.prove_summary(count, &key(1)).unwrap().0, summary);
            }
        }
    }
    assert_eq!((nodes, checkpoints, queries, suffixes), (2304, 1188, 9504, 38016));
    assert!(covered.iter().all(|&count| count > 0), "missing query/birth variant: {covered:?}");
}

#[test]
fn compact_source_and_extension_proofs_keep_all_original_roots_without_catalog_searches() {
    let (mut sources, mut extensions) = (0, 0);
    for pattern in [0, 1, 4, 5, 7, 8] {
        let oracle = Oracle::new(3, 2, events(pattern, 33), false); let archive = build(&oracle, false);
        for count in 0..=33 {
            let cp = archive.checkpoint(count).unwrap(); assert_eq!(cp, oracle.checkpoint(count));
            for position in 0..count {
                let (proof, work) = archive.prove_source(count, position).unwrap();
                assert_eq!(verify_compact_source(oracle.context, cp, position, &proof), Some(oracle.events[position]));
                assert_eq!((work.maximum_position_search, work.small_catalogs, work.visited), (0, 0, 0)); sources += 1;
            }
            for old in 0..=count {
                let (proof, work) = archive.prove_extension(old, count).unwrap();
                assert!(verify_compact_extension(oracle.context, archive.checkpoint(old).unwrap(), cp, &proof));
                assert_eq!((work.maximum_position_search, work.small_catalogs, work.visited), (0, 0, 0)); extensions += 1;
            }
        }
        let cp = archive.checkpoint(17).unwrap(); let (mut source, _) = archive.prove_source(17, 4).unwrap();
        source.event.record[0] ^= 1; assert!(verify_compact_source(oracle.context, cp, 4, &source).is_none());
        let (mut extension, _) = archive.prove_extension(7, 17).unwrap(); extension.suffix_roots[0][0] ^= 1;
        assert!(!verify_compact_extension(oracle.context, archive.checkpoint(7).unwrap(), cp, &extension));
    }
    assert_eq!((sources, extensions), (3366, 3570));
}

#[test]
fn compact_larger_wide_counters_and_internal_only_birth_batches_match_source_bytes() {
    let (mut roots, mut queries) = (0, 0); let mut wide = 0; let mut odd_batches = 0; let mut singleton_batches = 0;
    for (density, limit) in [(3, 2), (4, 4)] {
        for pattern in [0, 4, 5, 7, 8] {
            let oracle = Oracle::new(density, limit, events(pattern, 257), false); let archive = build(&oracle, false);
            for (&(start, height), node) in &oracle.nodes {
                let interval = Interval { start, height };
                assert_eq!(archive.root(interval, &mut CompactQueryWork::default()).unwrap(), node.root); roots += 1;
                if let Some(header) = node.header {
                    let opening = archive.large_opening(interval, &mut CompactQueryWork::default()).unwrap();
                    assert_eq!(opening.header, header);
                    wide += usize::from(header.counters.bit_len > 256);
                    odd_batches += usize::from(header.births > 1 && header.births % 2 == 1);
                    singleton_batches += usize::from(header.births == 1);
                    let reference = archive.node(interval).unwrap(); let batch = &archive.large[reference.index()].batch;
                    assert_eq!(batch.hashes.len(), batch.entries.len().saturating_sub(1));
                    for entry in &node.entries {
                        if entry.group.birth() != Some(interval) { continue; }
                        let mut work = CompactQueryWork::default(); let index = batch.find(&archive.events, &entry.key, &mut work).unwrap();
                        let proof = batch.prove(oracle.context, interval, &archive.events, index, &mut work).unwrap();
                        assert!(verify_compact_batch(oracle.context, interval, header.births, header.batch, *entry, &proof));
                    }
                }
            }
            for count in [0, 1, 2, 3, 17, 64, 129, 256, 257] {
                let cp = archive.checkpoint(count).unwrap(); assert_eq!(cp, oracle.checkpoint(count));
                for label in [0, 1, 6, 999] {
                    let query = key(label); let expected = oracle.history(count, query);
                    assert_eq!(verify_compact_history(oracle.context, cp, &query, &archive.prove_history(count, &query).unwrap().0), Some(expected.clone()));
                    assert_eq!(verify_compact_latest(oracle.context, cp, &query, &archive.prove_summary(count, &query).unwrap().0), Some(expected.last().copied())); queries += 1;
                }
            }
        }
    }
    assert_eq!((roots, queries), (5120, 360)); assert!(wide > 0 && odd_batches > 0 && singleton_batches > 0);
}

#[test]
fn compact_all_bucket_collisions_only_expand_search_and_never_omit_results() {
    for pattern in [0, 4, 5] {
        let oracle = Oracle::new(3, 2, events(pattern, 65), true); let archive = build(&oracle, true);
        for count in [0, 1, 2, 7, 8, 31, 32, 64, 65] {
            let cp = archive.checkpoint(count).unwrap(); assert_eq!(cp, oracle.checkpoint(count));
            for label in [0, 1, 3, 999] {
                let query = key(label); let expected = oracle.history(count, query);
                let (proof, work) = archive.prove_history(count, &query).unwrap();
                assert_eq!(verify_compact_history(oracle.context, cp, &query, &proof), Some(expected.clone()));
                assert_eq!(work.groups, 0); assert_eq!(work.counter_openings, work.splits);
                if count >= 8 { assert!(work.splits > 0); }
                assert_eq!(verify_compact_latest(oracle.context, cp, &query, &archive.prove_summary(count, &query).unwrap().0), Some(expected.last().copied()));
            }
        }
    }
}

fn mutate(proof: &mut CompactQueryProof, kind: usize) -> bool {
    match (kind, &mut *proof) {
        (0, CompactQueryProof::Leaf(event)) => event.record[0] ^= 1,
        (1, CompactQueryProof::Pair(events)) => events[0].record[0] ^= 1,
        (2, CompactQueryProof::Dense { children, .. }) => children[0][0] ^= 1,
        (3, CompactQueryProof::Small { opening, .. }) => opening.entries[0].last_record[0] ^= 1,
        (4, CompactQueryProof::Zero { counter, .. }) => counter.start.words[0] ^= 1,
        (5, CompactQueryProof::Group { claim, .. }) => claim.last_record[0] ^= 1,
        (6, CompactQueryProof::Split { header, .. }) => header[0] ^= 1,
        (7, CompactQueryProof::Group { occurrences, .. } | CompactQueryProof::Small { occurrences, .. }) => *occurrences = None,
        (8, CompactQueryProof::Group { claim, .. }) => claim.group.count += 1,
        (9, CompactQueryProof::Group { claim, .. }) => claim.group.hash[0] ^= 1,
        (10, CompactQueryProof::Group { claim, .. }) => match &mut claim.certificate {
            CompactGroupCertificate::Local(batch) => batch.siblings.push([0; 32]),
            CompactGroupCertificate::Remote { path, .. } => path.push(SharedStep { label: SharedLabel::Indexed([0; 32]), sibling: [0; 32] }),
        },
        (11..=15, CompactQueryProof::Group { claim, .. }) => match (&mut claim.certificate, kind) {
            (CompactGroupCertificate::Remote { birth: CompactBirth::Dense { children, .. }, .. }, 11) => children[0][0] ^= 1,
            (CompactGroupCertificate::Remote { birth: CompactBirth::Dense { last_path, .. }, .. }, 12) => { last_path.pop(); },
            (CompactGroupCertificate::Remote { birth: CompactBirth::Small(opening), .. }, 13) => opening.entries[0].last_record[0] ^= 1,
            (CompactGroupCertificate::Remote { birth: CompactBirth::Large { opening, .. }, .. }, 14) => opening.header.counters.node.hash[0] ^= 1,
            (CompactGroupCertificate::Remote { birth: CompactBirth::Large { batch, .. }, .. }, 15) => batch.siblings.push([0; 32]),
            _ => return false,
        },
        _ => return match proof { CompactQueryProof::Split { left, right, .. } => mutate(left, kind) || mutate(right, kind), _ => false },
    }
    true
}
#[test]
fn compact_proofs_reject_wrong_payloads_claims_modes_shapes_and_profiles() {
    let mut covered = [0; 16];
    for pattern in 0..9 {
        let oracle = Oracle::new(3, 2, events(pattern, 65), false); let archive = build(&oracle, false);
        // Large-prefix proofs can terminate above smaller node forms. Retain
        // every original boundary while exercising all remote birth forms.
        for count in [2, 8, 16, 33, 64, 65] {
        for label in [0, 1, 2, 3, 6, 10, 100, 999] {
            let query = key(label); let cp = archive.checkpoint(count).unwrap();
            let history = archive.prove_history(count, &query).unwrap().0;
            for kind in 0..covered.len() {
                let mut bad = history.clone();
                if bad.roots.iter_mut().any(|proof| mutate(proof, kind)) {
                    assert!(verify_compact_history(oracle.context, cp, &query, &bad).is_none(), "accepted mutation {kind}, pattern {pattern}, query {label}"); covered[kind] += 1;
                }
            }
            let mut bad = history.clone(); bad.roots.pop(); assert!(verify_compact_history(oracle.context, cp, &query, &bad).is_none());
            let mut bad = history.clone(); bad.roots.push(bad.roots[0].clone()); assert!(verify_compact_history(oracle.context, cp, &query, &bad).is_none());
            for other in [CompactContext::new([26; 32], 3, 2).unwrap(), CompactContext::new([25; 32], 4, 2).unwrap(), CompactContext::new([25; 32], 3, 3).unwrap()] {
                assert!(verify_compact_history(other, cp, &query, &history).is_none());
            }
            assert!(verify_compact_history(oracle.context, Checkpoint { count: count - 1, ..cp }, &query, &history).is_none());
            let summary = archive.prove_summary(count, &query).unwrap().0;
            let as_history = CompactHistoryProof { roots: summary.roots.clone() };
            if archive.prove_history(count, &query).unwrap().1.groups > 0 { assert!(verify_compact_history(oracle.context, cp, &query, &as_history).is_none()); }
            for kind in [3, 5, 8, 9, 10, 11, 12, 13, 14, 15] {
                let mut bad = summary.clone();
                if bad.roots.iter_mut().any(|proof| mutate(proof, kind)) { assert!(verify_compact_summary(oracle.context, cp, &query, &bad).is_none()); }
            }
        }
        }
    }
    assert!(covered.iter().all(|&count| count > 0), "missing mutation type {covered:?}");
}

#[test]
fn compact_counter_completeness_still_requires_semantic_audit_despite_valid_source_and_extension() {
    let oracle = Oracle::new(3, 2, events(4, 16), false); let archive = build(&oracle, false);
    let interval = Interval { start: 0, height: 3 }; let query = key(0);
    let mut opening = archive.large_opening(interval, &mut CompactQueryWork::default()).unwrap();
    let r = opening.header.counters.counters().unwrap(); let bucket = opening.header.seed.bucket(&query, r).unwrap();
    let mut false_counts = vec![0; r]; false_counts[(bucket + 1) % r] = 8;
    let (tree, _) = WideCounterTree::build(&false_counts, 256).unwrap(); opening.header.counters = tree.root();
    let root = large_root(oracle.context, interval, opening).unwrap();
    let old = shared_checkpoint(oracle.context.chronology(), 8, &[root]).unwrap();
    let counter = tree.open_counter(bucket).unwrap().1;
    let false_history = CompactHistoryProof { roots: vec![CompactQueryProof::Zero { opening, counter }] };
    assert_eq!(verify_compact_history(oracle.context, old, &query, &false_history), Some(Vec::new()));
    assert!(!oracle.history(8, query).is_empty()); assert_ne!(old, oracle.checkpoint(8));
    let (mut source, _) = archive.prove_source(8, 0).unwrap(); source.inclusion.roots[0] = root;
    source.inclusion.path.last_mut().unwrap().label = SharedLabel::Indexed(opening.header.hash(oracle.context, interval));
    assert_eq!(verify_compact_source(oracle.context, old, 0, &source), Some(oracle.events[0]));
    let parent = Interval { start: 0, height: 4 }; let right = oracle.root(Interval { start: 8, height: 3 });
    let label = archive.label(parent, &mut CompactQueryWork::default()).unwrap();
    let new_root = shared_branch(oracle.context.chronology(), parent, label, [root, right]).unwrap();
    let new = shared_checkpoint(oracle.context.chronology(), 16, &[new_root]).unwrap();
    assert!(verify_compact_extension(oracle.context, old, new,
        &SharedExtensionProof { old_roots: vec![root], suffix_roots: vec![right], merge_labels: vec![label] }));
    assert_ne!(new, oracle.checkpoint(16));
}

#[test]
fn compact_unaudited_same_root_accepts_conflicting_zero_and_positive_complete_histories() {
    for (density, limit) in [(3, 2), (4, 4)] {
        let oracle = Oracle::new(density, limit, events(4, 8), true);
        let archive = build(&oracle, true);
        let interval = Interval { start: 0, height: 3 }; let query = key(0);
        let expected = oracle.history(8, query);
        assert_eq!(expected.iter().map(|value| value.position).collect::<Vec<_>>(), [0, 7]);
        let original = archive.large_opening(interval, &mut CompactQueryWork::default()).unwrap();
        let r = original.header.counters.counters().unwrap();
        let bucket = original.header.seed.bucket(&query, r).unwrap();
        for false_count in [0, 1] {
            let mut counts = vec![0; r]; counts[bucket] = false_count;
            counts[(bucket + 1) % r] = 8 - false_count;
            let (tree, _) = WideCounterTree::build(&counts, 256).unwrap();
            let mut opening = original; opening.header.counters = tree.root();
            assert!(opening.header.valid(oracle.context, interval));
            let header = opening.header.hash(oracle.context, interval);
            let root = large_root(oracle.context, interval, opening).unwrap();
            let cp = shared_checkpoint(oracle.context.chronology(), 8, &[root]).unwrap();
            assert_ne!(cp, oracle.checkpoint(8)); // Independent source replay detects the false header.
            let counter = tree.open_counter(bucket).unwrap().1;

            // All collisions force honest Split proofs. Only the parent header is changed;
            // the child histories and chronological hashes remain genuine.
            let mut complete = archive.prove_history(8, &query).unwrap().0;
            let mut summary = archive.prove_summary(8, &query).unwrap().0;
            for proof in [&mut complete.roots[0], &mut summary.roots[0]] {
                let CompactQueryProof::Split { header: bound, .. } = proof else { panic!("expected collision fallback"); };
                *bound = header;
            }
            assert_eq!(verify_compact_history(oracle.context, cp, &query, &complete), Some(expected.clone()));
            assert_eq!(verify_compact_summary(oracle.context, cp, &query, &summary),
                Some(CompactAnswer { count: 2, latest: expected.last().copied() }));
            assert!(!verify_compact_suffix_absence(oracle.context, cp, &query, 1, &summary));

            if false_count == 0 {
                let proof = CompactQueryProof::Zero { opening, counter };
                let history = CompactHistoryProof { roots: vec![proof.clone()] };
                let summary = CompactSummaryProof { roots: vec![proof] };
                assert_eq!(verify_compact_history(oracle.context, cp, &query, &history), Some(Vec::new()));
                assert_eq!(verify_compact_latest(oracle.context, cp, &query, &summary), Some(None));
                assert!(verify_compact_suffix_absence(oracle.context, cp, &query, 1, &summary));
            } else {
                // Two different nonempty answers use the same Group branch and count.
                // Merely choosing a canonical stop-versus-split rule cannot fix this.
                for &occurrence in &expected {
                    let (mut source, _) = archive.prove_source(8, occurrence.position).unwrap();
                    source.inclusion.roots[0] = root;
                    source.inclusion.path.last_mut().unwrap().label = SharedLabel::Indexed(header);
                    assert_eq!(verify_compact_source(oracle.context, cp, occurrence.position, &source),
                        Some(oracle.events[occurrence.position]));
                    let group = singleton_group(&oracle.context.chronology().binding(), &query, occurrence).unwrap();
                    let claim = CompactClaim { group, last_record: occurrence.record,
                        certificate: CompactGroupCertificate::Remote { birth: CompactBirth::Leaf, path: source.inclusion.path } };
                    let history = CompactHistoryProof { roots: vec![CompactQueryProof::Group {
                        opening, counter: counter.clone(), claim: claim.clone(), occurrences: Some(vec![occurrence]),
                    }] };
                    let summary = CompactSummaryProof { roots: vec![CompactQueryProof::Group {
                        opening, counter: counter.clone(), claim, occurrences: None,
                    }] };
                    assert_eq!(verify_compact_history(oracle.context, cp, &query, &history), Some(vec![occurrence]));
                    assert_eq!(verify_compact_summary(oracle.context, cp, &query, &summary),
                        Some(CompactAnswer { count: 1, latest: Some(occurrence) }));
                    assert_eq!(verify_compact_latest(oracle.context, cp, &query, &summary), Some(Some(occurrence)));
                    assert_eq!(verify_compact_suffix_absence(oracle.context, cp, &query, 1, &summary), occurrence.position == 0);
                }
            }
        }
    }
}

#[test]
fn compact_hot_history_native_limits_and_interrupted_append_fail_closed() {
    let context = CompactContext::new([25; 32], 3, 2).unwrap(); let mut archive = CompactArchive::new(context);
    let input = events(1, 4097); let mut saved = None;
    for (index, &event) in input.iter().enumerate() {
        archive.append(event, |_| panic!("single-key intervals need no seed")).unwrap();
        if index == 16 { saved = Some((archive.checkpoint(17).unwrap(), archive.prove_history(17, &key(0)).unwrap().0)); }
    }
    let (cp, proof) = saved.unwrap(); assert_eq!(archive.prove_history(17, &key(0)).unwrap().0, proof);
    assert_eq!(verify_compact_history(context, cp, &key(0), &proof).unwrap().len(), 17);
    let (_, old_work) = archive.prove_history(17, &key(0)).unwrap(); assert!(old_work.maximum_position_search <= 17);
    let (latest, work) = archive.prove_summary(4097, &key(0)).unwrap(); assert_eq!(work.output, 0); assert!(work.source_event_reads < 64);
    assert_eq!(verify_compact_latest(context, archive.checkpoint(4097).unwrap(), &key(0), &latest).unwrap().unwrap().position, 4096);
    assert_eq!(archive.memory().posting_tail_allocations, 1);
    assert_eq!(std::mem::size_of::<Option<NodeRef>>(), std::mem::size_of::<usize>());
    assert_eq!(std::mem::size_of::<SmallEntry>(), 40); assert_eq!(std::mem::size_of::<SmallNode>(), 80);
    assert_eq!(std::mem::size_of::<RunEntry>(), 64);
    for index in 0..100 { for kind in 0..4 { let value = NodeRef::new(index, kind).unwrap(); assert_eq!((value.index(), value.kind()), (index, kind)); } }
    assert!(NodeRef::new(usize::MAX, SINGLE).is_err()); assert!(NodeRef::new(0, 4).is_err());
    assert!(context.buckets(0).is_none() && context.buckets(usize::MAX).is_none());
    assert!(CompactContext::new([0; 32], 2, 2).is_none()); assert!(CompactContext::new([0; 32], 3, 5).is_none());
    assert!(archive.checkpoint(4098).is_err()); assert!(archive.prove_source(17, 17).is_err()); assert!(archive.prove_extension(17, 16).is_err());
    let mut broken = CompactArchive::new(context); let input = events(0, 4);
    for &event in &input[..3] { broken.append(event, |_| panic!("no large interval yet")).unwrap(); }
    let interrupted = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| { let _ = broken.append(input[3], |_| panic!("interrupted seed sampling")); }));
    assert!(interrupted.is_err()); assert_eq!(broken.checkpoint(0), Err(ArchiveError::Failed)); assert_eq!(broken.checkpoint(3), Err(ArchiveError::Failed));
    assert_eq!(broken.append(input[3], |_| seed(Interval { start: 0, height: 2 }, false)), Err(ArchiveError::Failed));
    assert!(broken.prove_history(3, &key(0)).is_err()); assert!(broken.prove_summary(3, &key(0)).is_err());
}
