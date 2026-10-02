use super::*;
use crate::{PerfectSlotOpening, WideCounterTree};
use crate::perfect_oracle::{self as oracle, Oracle, events, key, ranges};
use std::collections::{BTreeMap, BTreeSet};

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

#[test]
fn perfect_protocol_original_histories_latest_and_suffixes_match_source_scans() {
    let (mut checkpoints, mut histories, mut summaries, mut suffixes) = (0, 0, 0, 0);
    let (mut forms, mut births) = (BTreeSet::new(), BTreeSet::new());
    for limit in 2..=4 {
        for pattern in 0..9 {
            let initial = Oracle::new(limit, events(pattern, 33));
            let later = Oracle::new(limit, events(pattern, 65));
            assert_eq!(initial.context, later.context); let context = initial.context;
            for count in 0..=65 {
                let cp = later.checkpoint(count); checkpoints += 1;
                let reference = if count <= 33 { assert_eq!(initial.checkpoint(count), cp); &initial } else { &later };
                for q in 0..12 {
                    let query = key(q); let expected = later.history(0, count, query);
                    let h = reference.history_proof(count, query); let s = reference.summary_proof(count, query);
                    for p in &h.roots { classify(p, &mut forms, &mut births); }
                    assert_eq!(h.roots.len(), ranges(0, count).len());
                    let answer = PerfectAnswer { count: expected.len(), latest: expected.last().copied() };
                    assert_eq!(verify_perfect_history(context, cp, &query, &h), Some(expected.clone())); histories += 1;
                    assert_eq!(verify_perfect_summary(context, cp, &query, &s), Some(answer)); summaries += 1;
                    assert_eq!(verify_perfect_latest(context, cp, &query, &s), Some(answer.latest));
                    for start in [0, count / 2, count, count + 1] {
                        let absent = start <= count && expected.iter().all(|v| v.position < start);
                        assert_eq!(verify_perfect_suffix_absence(context, cp, &query, start, &s), absent); suffixes += 1;
                    }
                    if count <= 33 {
                        // Proofs generated with the earlier source stop remain
                        // identical and valid after additional immutable nodes.
                        assert_eq!(later.history_proof(count, query), h); assert_eq!(later.summary_proof(count, query), s);
                        assert_eq!(verify_perfect_history(context, later.checkpoint(count), &query, &h), Some(expected)); histories += 1;
                        assert_eq!(verify_perfect_summary(context, later.checkpoint(count), &query, &s), Some(answer)); summaries += 1;
                    }
                }
            }
            let total_births: usize = later.nodes.values().map(|n| n.born.len()).sum();
            let distinct = later.events.iter().map(|e| e.key).collect::<BTreeSet<_>>().len();
            assert!(total_births <= later.events.len() - distinct);
            for (&(start, height), node) in &later.nodes {
                if let Some(header) = node.header {
                    let i = Interval { start, height };
                    assert_eq!(header.hash(context, i), Some(oracle::header_hash(context.chronology().binding(), i, header)));
                    assert_eq!(large_root(context, i, later.opening(i)), Some(node.root));
                }
            }
        }
    }
    assert_eq!((checkpoints, histories, summaries, suffixes), (1782, 32400, 32400, 85536));
    assert_eq!(forms, BTreeSet::from(["leaf", "pair", "dense", "small", "zero", "collision", "group"]));
    assert_eq!(births, BTreeSet::from(["leaf", "dense", "small", "large", "local"]));
}

#[test]
fn perfect_protocol_source_and_extension_paths_preserve_original_roots() {
    let (mut sources, mut extensions) = (0, 0);
    for limit in 2..=4 {
        for pattern in 0..9 {
            let initial = Oracle::new(limit, events(pattern, 33)); let later = Oracle::new(limit, events(pattern, 65));
            for count in 0..=33 {
                let cp = initial.checkpoint(count);
                for position in 0..count {
                    let proof = initial.source(count, position);
                    assert_eq!(verify_perfect_source(initial.context, cp, position, &proof), Some(initial.events[position]));
                    assert_eq!(later.source(count, position), proof);
                    assert_eq!(verify_perfect_source(later.context, later.checkpoint(count), position, &proof), Some(later.events[position]));
                    sources += 2;
                }
                for old in 0..=count {
                    let proof = initial.extension(old, count);
                    assert!(verify_perfect_extension(initial.context, initial.checkpoint(old), cp, &proof));
                    assert_eq!(later.extension(old, count), proof);
                    assert!(verify_perfect_extension(later.context, later.checkpoint(old), later.checkpoint(count), &proof));
                    extensions += 2;
                }
            }
            for old in [0, 1, 2, 8, 13, 33, 64, 65] {
                let proof = later.extension(old, 65);
                assert!(verify_perfect_extension(later.context, later.checkpoint(old), later.checkpoint(65), &proof)); extensions += 1;
            }
            assert!(!verify_perfect_extension(later.context, later.checkpoint(65), later.checkpoint(33), &later.extension(33, 65)));
            let proof = later.source(65, 0); let mut changed = proof.clone(); changed.event.record[0] ^= 1;
            assert!(verify_perfect_source(later.context, later.checkpoint(65), 0, &changed).is_none());
            assert!(verify_perfect_source(later.context, later.checkpoint(65), 65, &proof).is_none());
            let mut changed = later.extension(13, 65); changed.old_roots[0][0] ^= 1;
            assert!(!verify_perfect_extension(later.context, later.checkpoint(13), later.checkpoint(65), &changed));
        }
    }
    assert_eq!((sources, extensions), (30294, 32346));
}

#[test]
fn perfect_protocol_rejects_spliced_occupants_claims_and_cross_profile_answers() {
    let o = Oracle::new(2, events(8, 32)); let context = o.context; let cp = o.checkpoint(32); let query = key(0);
    let proof = o.history_proof(32, query); let summary = o.summary_proof(32, query);
    assert!(verify_perfect_history(context, cp, &query, &proof).is_some());
    let mut bad = Vec::new(); let mut p = proof.clone(); p.roots.clear(); bad.push(p);
    let mut p = proof.clone(); p.roots.push(p.roots[0].clone()); bad.push(p);
    for mutation in 0..16 {
        let mut p = proof.clone();
        let PerfectQueryProof::Group { opening, slot, claim, occurrences } = &mut p.roots[0] else { panic!() };
        match mutation {
            0 => opening.header.slots.seed[0] ^= 1, 1 => opening.header.births += 1,
            2 => opening.header.batch[0] ^= 1, 3 => opening.children[0][0] ^= 1,
            4 => slot.count += 1, 5 => slot.bits[0] = !slot.bits[0],
            6 => claim.group.count += 1, 7 => claim.group.first += 1, 8 => claim.group.last -= 1,
            9 => claim.group.hash[0] ^= 1, 10 => claim.last_record[0] ^= 1,
            11 => { occurrences.as_mut().unwrap().pop(); }
            12 => occurrences.as_mut().unwrap().reverse(),
            13 => occurrences.as_mut().unwrap()[0].record[0] ^= 1,
            14 => *occurrences = None,
            _ => claim.certificate = PerfectGroupCertificate::Local(BatchProof { index: 0, siblings: Vec::new() }),
        }
        bad.push(p);
    }
    for mutation in 0..4 {
        let mut p = proof.clone(); let PerfectQueryProof::Group { claim, .. } = &mut p.roots[0] else { panic!() };
        let PerfectGroupCertificate::Remote { birth, path } = &mut claim.certificate else { panic!() };
        let PerfectBirth::Large { opening, batch } = birth else { panic!() };
        match mutation { 0 => opening.children[0][0] ^= 1, 1 => batch.index = usize::MAX,
            2 => { path.pop(); }, _ => path[0].sibling[0] ^= 1 }
        bad.push(p);
    }
    assert_eq!(bad.len(), 22); for p in bad { assert!(verify_perfect_history(context, cp, &query, &p).is_none()); }
    assert!(verify_perfect_summary(context, cp, &query, &PerfectSummaryProof { roots: proof.roots.clone() }).is_none());
    assert!(verify_perfect_history(context, cp, &query, &PerfectHistoryProof { roots: summary.roots }).is_none());
    assert!(verify_perfect_history(PerfectContext::new([26; 32], 2).unwrap(), cp, &query, &proof).is_none());
    assert!(verify_perfect_history(PerfectContext::new([25; 32], 3).unwrap(), cp, &query, &proof).is_none());
    assert!(verify_perfect_history(context, Checkpoint { count: 31, ..cp }, &query, &proof).is_none());
    assert!(verify_perfect_history(context, cp, &key(1), &proof).is_none());
    assert!(PerfectContext::new([25; 32], 1).is_none()); assert!(PerfectContext::new([25; 32], 5).is_none());
    assert_ne!(context.chronology().binding(), crate::CompactContext::new([25; 32], 4, 2).unwrap().chronology().binding());

    let o = Oracle::new(2, events(0, 16)); let cp = o.checkpoint(16);
    let (query, proof) = (1000..10000).find_map(|q| {
        let proof = o.history_proof(16, key(q)); matches!(proof.roots[0], PerfectQueryProof::Collision { .. }).then_some((key(q), proof))
    }).unwrap();
    assert_eq!(verify_perfect_history(o.context, cp, &query, &proof), Some(Vec::new()));
    for mutation in 0..12 {
        let mut p = proof.clone(); let PerfectQueryProof::Collision { opening, slot, occupant } = &mut p.roots[0] else { panic!() };
        match mutation {
            0 => occupant.event.key = query, 1 => occupant.event.record[0] ^= 1,
            2 => occupant.position = 16, 3 => occupant.position ^= 1,
            4 => { occupant.path.pop(); }, 5 => occupant.path.push(occupant.path[0]),
            6 => occupant.path[0].sibling[0] ^= 1, 7 => occupant.path[0].label = SharedLabel::Indexed([0xaa; 32]),
            8 => occupant.slot.count += 1, 9 => occupant.slot.bits[0] = !occupant.slot.bits[0],
            10 => opening.children[0][0] ^= 1, _ => slot.count = 0,
        }
        assert!(verify_perfect_history(o.context, cp, &query, &p).is_none());
    }
}

fn fake_ends(seed: Hash, key: Hash, part: usize) -> [usize; 2] {
    let mut bytes = b"ats-perfect-slots/key/v1\0".to_vec(); bytes.extend(seed); bytes.extend(key);
    let h = oracle::digest(&bytes);
    [u64::from_be_bytes(h[..8].try_into().unwrap()) as usize % part,
        part + u64::from_be_bytes(h[8..16].try_into().unwrap()) as usize % part]
}
fn fake_source_forest(seed: Hash, ids: &[usize]) -> bool {
    let mut parent: Vec<_> = (0..32).collect();
    for &id in ids {
        let [mut a, mut b] = fake_ends(seed, key(id), 16);
        while parent[a] != a { a = parent[a]; } while parent[b] != b { b = parent[b]; }
        if a == b { return false; } parent[a] = b;
    }
    true
}
fn fake_slot(root: PerfectSlotRoot, orientation: &WideCounterTree, counts: &WideCounterTree, query: Hash) -> PerfectSlotOpening {
    let ends = fake_ends(root.seed, query, root.vertices().unwrap() / 2);
    let (_, a) = orientation.open_counter(ends[0]).unwrap(); let (_, b) = orientation.open_counter(ends[1]).unwrap();
    let (count, counter) = counts.open_counter(ends[0]).unwrap();
    PerfectSlotOpening { bits: [false; 2], orientation: [a, b], count, counter }
}

fn check_noninjective_root(require_forest: bool) {
    let seed = [0; 32]; let mut seen = BTreeMap::new(); let mut pair = None;
    for i in 0..513 {
        let ends = fake_ends(seed, key(i), 16);
        if let Some(before) = seen.insert(ends[0], i) {
            if !require_forest || fake_ends(seed, key(before), 16)[1] != ends[1] { pair = Some([before, i]); break; }
        }
    }
    let pair = pair.unwrap(); let mut ids = pair.to_vec();
    for i in 0..128 {
        if ids.contains(&i) { continue; }
        let mut candidate = ids.clone(); candidate.push(i);
        if !require_forest || fake_source_forest(seed, &candidate) { ids = candidate; }
        if ids.len() == 8 { break; }
    }
    assert_eq!(ids.len(), 8); assert_eq!(fake_source_forest(seed, &ids), require_forest);
    let source: Vec<_> = ids.iter().enumerate().map(|(i, &id)| Event { key: key(id), record: key(100 + i) }).collect();
    let mut o = Oracle::new(2, source.clone()); let honest = o.checkpoint(8); let context = o.context;
    let interval = Interval { start: 0, height: 3 }; let query = source[0].key; let other = source[1];
    let original = o.history_proof(8, query);
    let (orientation, _) = WideCounterTree::build(&[0; 32], 256).unwrap();
    let vertex = fake_ends(seed, query, 16)[0]; assert_eq!(fake_ends(seed, other.key, 16)[0], vertex);
    let mut values = [0; 32]; values[vertex] = 1; values[(vertex + 1) % 32] = 7;
    let (counts, _) = WideCounterTree::build(&values, 256).unwrap();
    let slots = PerfectSlotRoot { distinct: 8, seed, orientation: orientation.root(), counters: counts.root() };
    let header = PerfectHeader { slots, births: 0, batch: [0; 32] }; assert!(header.valid(context, interval));
    let header_hash = oracle::header_hash(context.chronology().binding(), interval, header);
    let opening = PerfectLargeOpening { header, children: o.children(interval) };
    let false_root = oracle::indexed_root(context.chronology().binding(), interval, header_hash, opening.children);
    let node = o.nodes.get_mut(&(0, 3)).unwrap(); node.root = false_root; node.header = Some(header); node.label = Some(SharedLabel::Indexed(header_hash));
    let cp = o.checkpoint(8); assert_ne!(cp, honest);
    let mut positive = original;
    let PerfectQueryProof::Group { opening: p_opening, slot, claim, .. } = &mut positive.roots[0] else { panic!() };
    *p_opening = opening; *slot = fake_slot(slots, &orientation, &counts, query);
    let PerfectGroupCertificate::Remote { path, .. } = &mut claim.certificate else { panic!() };
    *path = o.path(Interval { start: 0, height: 0 }, interval);
    let negative = PerfectHistoryProof { roots: vec![PerfectQueryProof::Collision { opening,
        slot: fake_slot(slots, &orientation, &counts, query), occupant: PerfectOccupant {
            position: 1, event: other, path: o.path(Interval { start: 1, height: 0 }, interval),
            slot: fake_slot(slots, &orientation, &counts, other.key) } }] };
    assert_eq!(verify_perfect_history(context, cp, &query, &positive), Some(vec![Occurrence { position: 0, record: source[0].record }]));
    assert_eq!(verify_perfect_history(context, cp, &query, &negative), Some(Vec::new()));
    let mut summary = positive.roots;
    if let PerfectQueryProof::Group { occurrences, .. } = &mut summary[0] { *occurrences = None; }
    let positive = PerfectSummaryProof { roots: summary }; let negative = PerfectSummaryProof { roots: negative.roots };
    assert_eq!(verify_perfect_latest(context, cp, &query, &positive), Some(Some(Occurrence { position: 0, record: source[0].record })));
    assert_eq!(verify_perfect_latest(context, cp, &query, &negative), Some(None));
    assert!(!verify_perfect_suffix_absence(context, cp, &query, 0, &positive));
    assert!(verify_perfect_suffix_absence(context, cp, &query, 0, &negative));
    for position in 0..8 { assert_eq!(verify_perfect_source(context, cp, position, &o.source(8, position)), Some(source[position])); }
    assert!(verify_perfect_extension(context, o.checkpoint(4), cp, &o.extension(4, 8)));
    let honest_oracle = Oracle::new(2, source.clone()); assert_eq!(honest_oracle.checkpoint(8), honest);
    let mut audit = crate::StreamingPerfectAudit::new(context);
    for count in 1usize..8 {
        let seeds: Vec<_> = (1..=count.trailing_zeros()).filter_map(|height| {
            let i = Interval { start: count - (1 << height), height }; honest_oracle.node(i).header.map(|h| h.slots.seed)
        }).collect();
        audit.append(source[count - 1], &seeds, honest_oracle.checkpoint(count)).unwrap();
    }
    let mut seeds: Vec<_> = (1..=8usize.trailing_zeros()).filter_map(|height| {
        let i = Interval { start: 8 - (1 << height), height }; honest_oracle.node(i).header.map(|h| h.slots.seed)
    }).collect();
    *seeds.last_mut().unwrap() = seed;
    let true_counts: Vec<_> = { let mut keys: Vec<_> = source.iter().map(|e| (e.key, 1)).collect(); keys.sort_unstable(); keys };
    assert_eq!(PerfectSlotRoot::attempt(&true_counts, seed).unwrap().0.is_some(), require_forest);
    let error = if require_forest { crate::PerfectAuditError::CheckpointMismatch } else { crate::PerfectAuditError::CyclicSeed };
    assert_eq!(audit.append(source[7], &seeds, cp), Err(error));
    assert_eq!(audit.checkpoint(), Err(crate::PerfectAuditError::Failed));
    // Both query paths bind to this same false index root with genuine source
    // paths. Full source reconstruction rejects it; no certified API is bypassed.
}

#[test]
fn perfect_protocol_noninjective_unaudited_root_still_needs_full_semantic_replay() {
    for require_forest in [false, true] { check_noninjective_root(require_forest); }
}
