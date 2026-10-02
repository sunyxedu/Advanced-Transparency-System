use super::*;
use crate::*;
use crate::perfect_oracle::{self as oracle, Oracle, events, key, ranges};
use std::collections::BTreeSet;

fn seed(interval: Interval, attempt: usize) -> Option<Hash> {
    let mut bytes = b"perfect-protocol-fixture/".to_vec();
    for n in [interval.start, interval.height as usize, attempt] { bytes.extend((n as u64).to_be_bytes()); }
    Some(oracle::digest(&bytes))
}
fn query_key(index: usize) -> Hash { key(if index < 12 { index } else { 1000 + index }) }
fn build(reference: &Oracle) -> PerfectArchive {
    let mut archive = PerfectArchive::new(reference.context, 128).unwrap();
    for &event in &reference.events { archive.append(event, seed).unwrap(); }
    archive
}
fn classify(proof: &PerfectQueryProof, forms: &mut BTreeSet<&'static str>, births: &mut BTreeSet<&'static str>) {
    forms.insert(match proof {
        PerfectQueryProof::Leaf(_) => "leaf", PerfectQueryProof::Pair(_) => "pair",
        PerfectQueryProof::Dense { .. } => "dense", PerfectQueryProof::Small { .. } => "small",
        PerfectQueryProof::Zero { .. } => "zero", PerfectQueryProof::Collision { .. } => "collision",
        PerfectQueryProof::Group { claim, .. } => {
            births.insert(match &claim.certificate { PerfectGroupCertificate::Local(_) => "local",
                PerfectGroupCertificate::Remote { birth, .. } => match birth {
                    PerfectBirth::Leaf => "leaf", PerfectBirth::Dense { .. } => "dense",
                    PerfectBirth::Small(_) => "small", PerfectBirth::Large { .. } => "large",
                } }); "group"
        }
    });
}
fn check_query(work: PerfectQueryWork, count: usize, proof: &[PerfectQueryProof], output: usize) {
    assert_eq!(work.visited, ranges(0, count).len()); assert_eq!(work.output, output);
    assert!(work.maximum_position_search <= count && work.maximum_batch_search <= count);
    assert!(work.directory_bits <= 256);
    let mut counter_openings = 0; let mut hashes = work.inverse_forward_calls; let mut inverse_bound = 0;
    let mut collisions = 0; let mut groups = 0;
    for (interval, root) in ranges(0, count).into_iter().zip(proof) {
        match root {
            PerfectQueryProof::Zero { .. } => { counter_openings += 3; hashes += 1; }
            PerfectQueryProof::Group { .. } => { counter_openings += 3; hashes += 1; groups += 1; }
            PerfectQueryProof::Collision { opening, .. } => {
                counter_openings += 6; hashes += 3; collisions += 1;
                inverse_bound += (interval.height as usize).min(opening.header.slots.distinct);
            }
            _ => {}
        }
    }
    assert_eq!((work.counter_openings, work.key_hashes, work.collisions, work.groups), (counter_openings, hashes, collisions, groups));
    assert!(work.inverse_forward_calls <= inverse_bound && work.inverse_forward_calls >= collisions);
    assert!(work.inverse_shortcut_reads <= collisions);
    assert!(work.source_event_reads >= work.inverse_forward_calls);
}

#[test]
fn perfect_archive_original_roots_proofs_and_queries_match_literal_source_oracle() {
    let (mut nodes, mut checkpoints, mut queries, mut suffixes, mut saved_pairs) = (0, 0, 0, 0, 0);
    let (mut forms, mut births) = (BTreeSet::new(), BTreeSet::new());
    for limit in 2..=4 {
        for pattern in 0..9 {
            let reference = Oracle::new(limit, events(pattern, 65)); let context = reference.context;
            let mut archive = PerfectArchive::new(context, 128).unwrap(); let mut saved = Vec::new();
            let mut transcripts = vec![Vec::new()];
            assert_eq!(archive.checkpoint(0).unwrap(), reference.checkpoint(0)); checkpoints += 1;
            for (position, &event) in reference.events.iter().enumerate() {
                let count = position + 1;
                archive.append(event, seed).unwrap(); assert_eq!(archive.len(), count);
                assert_eq!(archive.checkpoint(count).unwrap(), reference.checkpoint(count)); checkpoints += 1;
                let mut accepted = Vec::new();
                for height in 0..=count.trailing_zeros() {
                    let interval = Interval { start: count - (1 << height), height };
                    assert_eq!(archive.root(interval, &mut PerfectQueryWork::default()).unwrap(), reference.root(interval)); nodes += 1;
                    if height != 0 { assert_eq!(Some(archive.label(interval, &mut PerfectQueryWork::default()).unwrap()), reference.node(interval).label); }
                    if let Some(header) = reference.node(interval).header { accepted.push(header.slots.seed); }
                }
                assert_eq!(archive.accepted_seed_transcript(count).unwrap(), accepted); transcripts.push(accepted);
                if [1, 8, 16, 33].contains(&count) {
                    for q in 0..14 { let key = query_key(q);
                        saved.push((count, key, archive.prove_history(count, &key).unwrap().0, archive.prove_summary(count, &key).unwrap().0));
                    }
                }
            }
            for count in 0..=65 {
                let cp = archive.checkpoint(count).unwrap(); assert_eq!(archive.accepted_seed_transcript(count).unwrap(), transcripts[count]);
                for q in 0..14 {
                    let key = query_key(q); let expected = reference.history(0, count, key);
                    let (history, hw) = archive.prove_history(count, &key).unwrap();
                    let (summary, sw) = archive.prove_summary(count, &key).unwrap();
                    assert_eq!(history, reference.history_proof(count, key)); assert_eq!(summary, reference.summary_proof(count, key));
                    assert_eq!(verify_perfect_history(context, cp, &key, &history), Some(expected.clone()));
                    assert_eq!(verify_perfect_summary(context, cp, &key, &summary), Some(PerfectAnswer { count: expected.len(), latest: expected.last().copied() }));
                    assert_eq!(verify_perfect_latest(context, cp, &key, &summary), Some(expected.last().copied()));
                    check_query(hw, count, &history.roots, expected.len()); check_query(sw, count, &summary.roots, 0);
                    for proof in &history.roots { classify(proof, &mut forms, &mut births); }
                    for start in [0, count / 2, count, count + 1] {
                        let absent = start <= count && expected.last().is_none_or(|last| last.position < start);
                        let result = archive.prove_suffix_absence(count, &key, start);
                        assert_eq!(result.is_ok(), absent);
                        assert_eq!(verify_perfect_suffix_absence(context, cp, &key, start, &summary), absent);
                        if let Ok((proof, work)) = result {
                            assert_eq!(proof, summary); assert_eq!(work.output, 0);
                            assert!(verify_perfect_suffix_absence(context, cp, &key, start, &proof));
                        }
                        suffixes += 1;
                    }
                    queries += 1;
                }
            }
            for (count, key, history, summary) in saved {
                assert_eq!(archive.prove_history(count, &key).unwrap().0, history);
                assert_eq!(archive.prove_summary(count, &key).unwrap().0, summary); saved_pairs += 1;
            }
        }
    }
    assert_eq!((nodes, checkpoints, queries, suffixes, saved_pairs), (3456, 1782, 24948, 99792, 1512));
    assert_eq!(forms, BTreeSet::from(["leaf", "pair", "dense", "small", "zero", "collision", "group"]));
    assert_eq!(births, BTreeSet::from(["leaf", "dense", "small", "large", "local"]));
}

#[test]
fn perfect_archive_source_extensions_and_labels_use_immutable_cached_nodes() {
    let (mut sources, mut extensions) = (0, 0);
    for limit in 2..=4 {
        for pattern in [0, 1, 4, 5, 7, 8] {
            let reference = Oracle::new(limit, events(pattern, 33)); let archive = build(&reference);
            for count in 0..=33 {
                let cp = archive.checkpoint(count).unwrap();
                for position in 0..count {
                    let (proof, work) = archive.prove_source(count, position).unwrap();
                    assert_eq!(proof, reference.source(count, position));
                    assert_eq!(verify_perfect_source(reference.context, cp, position, &proof), Some(reference.events[position]));
                    assert_eq!((work.directory_bits, work.position_comparisons, work.batch_comparisons, work.counter_openings, work.inverse_forward_calls), (0, 0, 0, 0, 0));
                    sources += 1;
                }
                for old in 0..=count {
                    let (proof, work) = archive.prove_extension(old, count).unwrap();
                    assert_eq!(proof, reference.extension(old, count));
                    assert!(verify_perfect_extension(reference.context, archive.checkpoint(old).unwrap(), cp, &proof));
                    assert_eq!((work.directory_bits, work.position_comparisons, work.batch_comparisons, work.counter_openings, work.inverse_forward_calls), (0, 0, 0, 0, 0));
                    extensions += 1;
                }
            }
            for (&(start, height), node) in &reference.nodes {
                if node.header.is_some() {
                    let mut work = PerfectQueryWork::default();
                    assert_eq!(Some(archive.label(Interval { start, height }, &mut work).unwrap()), node.label);
                    assert_eq!(work, PerfectQueryWork::default());
                }
            }
        }
    }
    assert_eq!((sources, extensions), (10098, 10710));
}

#[test]
fn perfect_archive_charges_retries_inverse_hashes_births_and_all_retained_buffers() {
    let mut total_cyclic = 0;
    for limit in 2..=4 {
        for pattern in 0..9 {
            let reference = Oracle::new(limit, events(pattern, 65)); let mut archive = PerfectArchive::new(reference.context, 128).unwrap();
            let mut expected = PerfectWork { publication_hashes: 2, ..Default::default() };
            let (mut mass, mut small_entries, mut trial_mass, mut graph_peak, mut inverse_peak) = (0, 0, 0, 0, 0);
            for (position, &event) in reference.events.iter().enumerate() {
                let count = position + 1;
                archive.append(event, |interval, attempt| {
                    let n = reference.node(interval).entries.len(); let r = 2 * (2 * n).next_power_of_two();
                    expected.trial_attempts += 1; expected.graph_vertices += r;
                    expected.graph_key_hashes += n; expected.slot_hashes += n;
                    let seed = seed(interval, attempt).unwrap();
                    let counts: Vec<_> = reference.node(interval).entries.iter().map(|e| (e.key, e.group.count)).collect();
                    // The old synchronous primitive is independent of the new
                    // service state machine used by the actual archive.
                    let (table, work) = PerfectSlotTable::attempt(&counts, seed).unwrap();
                    expected.queue_pops += work.queue_pops; expected.peeled_edges += work.peeled_edges;
                    expected.slot_graph_steps += 2 * n + 2 * r + work.queue_pops + 4;
                    expected.interval_prepare_steps += 1 + 2 * n + 2 * r + work.queue_pops + 4;
                    expected.slot_allocations += 5; trial_mass += 1usize << interval.height;
                    expected.interval_allocations += 5;
                    graph_peak = graph_peak.max(n * std::mem::size_of::<(Hash, usize)>() + (3 * r + 4 * n) * std::mem::size_of::<usize>());
                    if let Some(table) = table {
                        let roots = table.root(); let blocks = roots.orientation.bit_len.div_ceil(256) + roots.counters.bit_len.div_ceil(256);
                        let packed = roots.orientation.bit_len.div_ceil(64) + roots.counters.bit_len.div_ceil(64);
                        expected.slot_encoding_steps += n + 4 * r + r.div_ceil(64) + work.pivots.steps + packed + 4 * blocks + 10;
                        expected.interval_finalize_steps += n + 4 * r + r.div_ceil(64) + work.pivots.steps + packed + 4 * blocks + 10;
                        expected.slot_allocations += 8 + work.pivots.allocations
                            + usize::from(roots.orientation.bit_len > 256) + usize::from(roots.counters.bit_len > 256);
                        expected.interval_allocations += 8 + work.pivots.allocations
                            + usize::from(roots.orientation.bit_len > 256) + usize::from(roots.counters.bit_len > 256);
                    }
                    Some(seed)
                }).unwrap();
                expected.source_hashes += 1; expected.publication_hashes += 2;
                for height in 1..=count.trailing_zeros() {
                    let interval = Interval { start: count - (1 << height), height }; let node = reference.node(interval);
                    expected.merged_keys += node.entries.len(); expected.group_joins += node.born.len();
                    expected.interval_prepare_steps += node.entries.len() + 2; expected.interval_allocations += 1;
                    if node.entries.len() == 1 { expected.single_nodes += 1; expected.interval_finalize_steps += 1; }
                    else if height == 1 { expected.pair_nodes += 1; expected.chronology_hashes += 1; expected.interval_finalize_steps += 2; }
                    else if node.header.is_none() {
                        expected.small_nodes += 1; expected.header_hashes += 1; expected.chronology_hashes += 1;
                        expected.interval_finalize_steps += node.entries.len() + 4; expected.interval_allocations += 2;
                        small_entries += node.entries.len();
                        expected.source_event_reads += node.entries.iter().map(|e| 1 + usize::from(e.group.first != e.group.last)).sum::<usize>();
                    } else {
                        let slots = node.header.unwrap().slots; let words = slots.orientation.bit_len.div_ceil(256) + slots.counters.bit_len.div_ceil(256);
                        expected.large_nodes += 1; expected.header_hashes += 2; expected.chronology_hashes += 1;
                        expected.slot_hashes += 2 * words - 2;
                        expected.orientation_assignments += node.entries.len();
                        expected.representative_words += (1usize << height).div_ceil(64);
                        expected.representative_marks += node.entries.len(); expected.inverse_forward_calls += node.entries.len();
                        expected.source_event_reads += node.entries.len() + 2 * node.born.len();
                        expected.large_birth_entries += node.born.len(); expected.batch_hashes += (2 * node.born.len()).saturating_sub(1);
                        mass += 1usize << height;
                        let stored = &archive.large[archive.node(interval).unwrap().index()];
                        let im = stored.inverse.memory();
                        let n = node.entries.len(); let rank_words = n.div_ceil(64); let pointer_words = im.pointer_bits.div_ceil(64);
                        expected.inverse_steps += 4 * n + 2 * rank_words + im.shortcuts + pointer_words + 4;
                        expected.inverse_allocations += 5 + usize::from(pointer_words > 0);
                        expected.interval_prepare_steps += n + 1;
                        inverse_peak = inverse_peak.max((2 * rank_words * std::mem::size_of::<u64>() + 2 * n * std::mem::size_of::<usize>())
                            .max((rank_words + pointer_words) * std::mem::size_of::<u64>() + (n + rank_words + 1) * std::mem::size_of::<usize>()));
                        assert_eq!(im.mark_bits, node.entries.len());
                        assert!(im.shortcuts * height as usize <= 2 * node.entries.len());
                        assert!(im.pointer_bits <= 2 * node.entries.len());
                        assert_eq!(stored.representatives.len(), 1 << height);
                        assert_eq!(stored.representatives.ones(), node.entries.len());
                        let mut first: Vec<_> = node.entries.iter().map(|e| e.group.first - interval.start).collect(); first.sort_unstable();
                        for (i, &p) in first.iter().enumerate() { assert_eq!(stored.representatives.select(i), Some(p)); }
                        let (_, selection) = SelectIndex::new_owned(1 << height, first).unwrap();
                        expected.representative_select_steps += selection.steps;
                        expected.interval_allocations += 3 + selection.allocations + 5 + usize::from(pointer_words > 0)
                            + 2 * usize::from(!node.born.is_empty()) + usize::from(node.born.len() > 1);
                        expected.interval_finalize_steps += 2 * (1usize << height).div_ceil(64) + 2 * n + selection.steps + 4
                            + 4 * n + 2 * rank_words + im.shortcuts + pointer_words + 4
                            + n + if node.born.is_empty() { 0 } else { 4 * node.born.len() - 3 } + 10;
                        assert_eq!(stored.batch.entries.len(), node.born.len());
                        assert_eq!(stored.batch.hashes.len(), node.born.len().saturating_sub(1));
                    }
                }
                let w = archive.work(); let m = archive.memory();
                macro_rules! same { ($($field:ident),*) => { $(assert_eq!(w.$field, expected.$field, stringify!($field));)* }; }
                same!(source_hashes, merged_keys, group_joins, source_event_reads, single_nodes, pair_nodes,
                    small_nodes, large_nodes, trial_attempts, graph_vertices, graph_key_hashes, queue_pops, peeled_edges,
                    orientation_assignments, slot_hashes, representative_words, representative_marks,
                    inverse_forward_calls, large_birth_entries, batch_hashes, header_hashes, chronology_hashes, publication_hashes,
                    slot_graph_steps, slot_encoding_steps, slot_allocations, inverse_steps, inverse_allocations,
                    representative_select_steps, interval_prepare_steps, interval_finalize_steps, interval_allocations);
                assert!(w.slot_graph_steps <= 30 * trial_mass); assert!(w.slot_encoding_steps <= 192 * mass);
                assert!(w.peak_slot_heap_bytes >= graph_peak);
                assert!(w.inverse_steps <= 12 * w.inverse_forward_calls); assert_eq!(w.peak_inverse_heap_bytes, inverse_peak);
                assert_eq!(w.index_hashes(), expected.index_hashes());
                assert_eq!(w.seed_requests, w.trial_attempts); assert_eq!(w.cyclic_trials, w.trial_attempts - w.large_nodes);
                assert_eq!(w.representative_word_reads, w.representative_words);
                assert_eq!((m.published_events, m.retained_events, m.position_entries), (count, count, count));
                assert_eq!(m.intervals, count - count.count_ones() as usize);
                assert_eq!((m.small_entry_count, m.large_birth_entries, m.large_interval_events), (small_entries, expected.large_birth_entries, mass));
                assert!(m.large_birth_entries <= count - archive.directory.distinct());
                assert!(m.frontier_entries <= count); assert!(m.inverse_pointer_bits <= 2 * w.inverse_forward_calls);
                assert!(m.slot_payload_bits <= 42 * mass + 2 * w.large_nodes);
                let retained = archive.events.heap_bytes() + archive.checkpoints.heap_bytes() + archive.directory.heap_bytes() + archive.nodes.heap_bytes()
                    + archive.terminals.heap_bytes() + archive.small.heap_bytes() + archive.small_entries.heap_bytes() + archive.large.heap_bytes()
                    + archive.frontier.capacity() * std::mem::size_of::<Option<Run>>()
                    + archive.frontier.iter().flatten().map(|r| r.entries.capacity() * std::mem::size_of::<RunEntry>()).sum::<usize>()
                    + archive.large.iter().map(|n| n.table.memory().heap_bytes + n.representatives.allocated_heap_bytes() + n.inverse.memory().heap_bytes + n.batch.heap_bytes()).sum::<usize>();
                assert_eq!(m.heap_bytes(), retained);
                assert!(m.heap_bytes() >= 64 * count);
            }
            total_cyclic += archive.work().cyclic_trials;
        }
    }
    assert!(total_cyclic > 0);
}

#[test]
fn perfect_archive_failure_stops_new_publication_but_preserves_every_old_query() {
    let mut source = events(0, 16); source[15].key = source[0].key;
    let reference = Oracle::new(4, source); let target = Interval { start: 0, height: 4 };
    let counts: Vec<_> = reference.node(target).entries.iter().map(|e| (e.key, e.group.count)).collect();
    let bad = (0..1024usize).find_map(|i| {
        let value = key(i + 10000); PerfectSlotTable::attempt(&counts, value).unwrap().0.is_none().then_some(value)
    }).expect("deterministic cyclic fixture");
    let mut old_pairs = 0;
    for mode in 0..3 {
        let mut archive = PerfectArchive::new(reference.context, 2).unwrap();
        for &event in &reference.events[..15] { archive.append(event, seed).unwrap(); }
        let mut saved = Vec::new();
        for count in 0..=15 { for q in 0..18 {
            let k = key(q); saved.push((count, k, archive.checkpoint(count).unwrap(),
                archive.prove_history(count, &k).unwrap().0, archive.prove_summary(count, &k).unwrap().0));
        } }
        let before = archive.work(); let mut callbacks = 0;
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| archive.append(reference.events[15], |interval, attempt| {
            callbacks += 1;
            if interval != target { return seed(interval, attempt); }
            match mode { 0 => None, 1 => Some(bad), _ => panic!("interrupted test seed callback") }
        })));
        match mode { 0 => assert_eq!(result.unwrap(), Err(PerfectArchiveError::SeedUnavailable)),
            1 => assert_eq!(result.unwrap(), Err(PerfectArchiveError::TrialLimit)), _ => assert!(result.is_err()) }
        assert!(archive.is_failed()); assert_eq!(archive.len(), 15);
        assert_eq!(archive.memory().retained_events, 16); assert_eq!(archive.memory().published_events, 15);
        assert_eq!(archive.work().source_hashes - before.source_hashes, 1);
        assert_eq!(archive.work().seed_requests - before.seed_requests, callbacks);
        assert_eq!(archive.work().publication_hashes, before.publication_hashes);
        assert_eq!(archive.checkpoint(16), Err(PerfectArchiveError::OutsideHistory));
        assert!(archive.prove_history(16, &key(0)).is_err()); assert!(archive.prove_source(16, 0).is_err());
        assert!(archive.prove_extension(15, 16).is_err()); assert!(archive.accepted_seed_transcript(16).is_err());
        assert_eq!(archive.append(reference.events[0], |_, _| panic!("failed archive must not call sampler")), Err(PerfectArchiveError::Failed));
        for (count, key, cp, h, s) in saved {
            assert_eq!(archive.checkpoint(count).unwrap(), cp);
            let (actual, work) = archive.prove_history(count, &key).unwrap(); assert_eq!(actual, h);
            check_query(work, count, &actual.roots, reference.history(0, count, key).len());
            assert_eq!(archive.prove_summary(count, &key).unwrap().0, s);
            assert_eq!(verify_perfect_history(reference.context, cp, &key, &h), Some(reference.history(0, count, key))); old_pairs += 1;
        }
        for old in 0..=15 { let proof = archive.prove_extension(old, 15).unwrap().0;
            assert_eq!(proof, reference.extension(old, 15));
            assert!(verify_perfect_extension(reference.context, archive.checkpoint(old).unwrap(), archive.checkpoint(15).unwrap(), &proof));
        }
        for position in 0..15 { assert_eq!(archive.prove_source(15, position).unwrap().0, reference.source(15, position)); }
    }
    assert_eq!(old_pairs, 864);
    assert!(matches!(PerfectArchive::new(reference.context, 0), Err(PerfectArchiveError::ZeroTrialLimit)));
    let empty = PerfectArchive::new(reference.context, usize::MAX).unwrap(); assert!(empty.is_empty());
    assert_eq!(empty.checkpoint(usize::MAX), Err(PerfectArchiveError::OutsideHistory));
    assert!(empty.prove_source(0, 0).is_err()); assert!(empty.prove_extension(1, 0).is_err());
    assert!(empty.prove_suffix_absence(0, &key(0), 1).is_err());
    for interval in [Interval { start: 1, height: 1 }, Interval { start: 0, height: usize::BITS },
        Interval { start: usize::MAX, height: 1 }] { assert!(empty.root(interval, &mut PerfectQueryWork::default()).is_err()); }
}

#[test]
fn perfect_archive_large_boundaries_and_later_postings_keep_original_search_domains() {
    let mut queries = 0; let mut saved_pairs = 0;
    for pattern in [0, 1, 4, 7] {
        let source = events(pattern, 4099); let initial = Oracle::new(4, source[..65].to_vec());
        let mut archive = PerfectArchive::new(initial.context, 128).unwrap(); let mut saved = Vec::new();
        for (position, &event) in source.iter().enumerate() {
            let count = position + 1; archive.append(event, seed).unwrap();
            if [1, 8, 16, 33, 65].contains(&count) { for q in 0..14 {
                let k = query_key(q); saved.push((count, k, archive.prove_history(count, &k).unwrap().0, archive.prove_summary(count, &k).unwrap().0));
            } }
            if ![127, 128, 255, 256, 1023, 1024, 4096, 4099].contains(&count) { continue; }
            for q in 0..14 {
                let k = query_key(q); let expected: Vec<_> = source[..count].iter().enumerate()
                    .filter_map(|(position, e)| (e.key == k).then_some(Occurrence { position, record: e.record })).collect();
                let cp = archive.checkpoint(count).unwrap(); let (h, hw) = archive.prove_history(count, &k).unwrap();
                let (s, sw) = archive.prove_summary(count, &k).unwrap();
                assert_eq!(verify_perfect_history(initial.context, cp, &k, &h), Some(expected.clone()));
                assert_eq!(verify_perfect_latest(initial.context, cp, &k, &s), Some(expected.last().copied()));
                check_query(hw, count, &h.roots, expected.len()); check_query(sw, count, &s.roots, 0); queries += 1;
            }
        }
        for (count, key, h, s) in saved {
            assert_eq!(archive.checkpoint(count).unwrap(), initial.checkpoint(count));
            let (new_h, hw) = archive.prove_history(count, &key).unwrap(); let (new_s, sw) = archive.prove_summary(count, &key).unwrap();
            assert_eq!(new_h, h); assert_eq!(new_s, s); assert_eq!(h, initial.history_proof(count, key));
            check_query(hw, count, &h.roots, initial.history(0, count, key).len()); check_query(sw, count, &s.roots, 0); saved_pairs += 1;
        }
        let m = archive.memory(); let distinct = source.iter().map(|e| e.key).collect::<BTreeSet<_>>().len();
        assert_eq!(m.position_entries, source.len()); assert!(m.large_birth_entries <= source.len() - distinct);
        assert!(m.frontier_entries <= source.len()); assert!(m.large_interval_events <= source.len() * 12);
    }
    assert_eq!((queries, saved_pairs), (448, 280));
}
