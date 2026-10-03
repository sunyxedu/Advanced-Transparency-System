use super::*;
use crate::{MappingError, ReplayError, verify_baseline_source, verify_scheduled_compact_source};
use ats_grouped_catalog_research::verify_source_inclusion;
use crate::compact_oracle::seed;
use crate::raw_test_oracle as oracle;
use oracle::{Mapper, context, profiles, fixture, IndexOracle};

#[test]
fn raw_backends_match_source_only_roots_original_queries_and_own_state_auditors() {
    let fixtures: Vec<_> = (0..33).map(fixture).collect();
    let labels: &[&[u8]] = &[b"hot", b"a", b"", &[255, 0], b"z\x07", b"missing"];
    let (mut boundaries, mut queries, mut suffixes, mut replayed, mut event_roots, mut inclusions) = (0, 0, 0, 0, 0, 0);
    for profile in profiles() { for zero in [false, true] {
        let ctx = context(profile); let expected = IndexOracle::new(ctx, &fixtures, zero);
        assert_eq!(ctx.projection_binding(), oracle::binding(ctx));
        let mut archive = RawLogArchive::new(ctx, Mapper).unwrap();
        let mut cps = vec![archive.checkpoint(0).unwrap()]; let mut works = Vec::new(); let mut memories = Vec::new(); let mut transcripts = Vec::new(); let mut saved = Vec::new();
        assert_eq!(archive.setup_work().hashes(), 9); assert!(archive.is_empty());
        assert_eq!(cps[0].index, expected.checkpoint(0)); assert_eq!(cps[0].source_root, oracle::source(&[])); boundaries += 1;
        let (mut total_bytes, mut event_count) = (0, 0);
        for (position, f) in fixtures.iter().enumerate() {
            let before = archive.index_construction_hashes();
            let work = archive.append(&f.raw, |i| {
                assert!(matches!(profile, RawIndexProfile::Compact { .. })); seed(i, zero)
            }).unwrap();
            event_count += f.labels.len() + 1; total_bytes += f.raw.len();
            assert_eq!(work.source_leaf_hash_bytes, 2 * (f.raw.len() + 1));
            assert_eq!((work.mapper_output_labels, work.label_bytes, work.distinct_labels, work.events), (f.duplicates, f.label_bytes, f.labels.len(), f.labels.len() + 1));
            assert_eq!(work.label_hash_bytes, f.label_bytes + f.duplicates * (b"ats-raw/key/v1\0".len() + 40));
            assert_eq!(work.event_hash_bytes, work.events * (b"ats-raw/event/v1\0".len() + 113));
            assert_eq!(work.index_hashes, archive.index_construction_hashes() - before);
            assert_eq!(work.storage.items, work.events + 2); assert_eq!(work.retained_record_bytes, f.raw.len());
            assert!(work.compact_service_steps as u128 <= work.compact_service_bound);
            let cp = archive.checkpoint(position + 1).unwrap(); assert_eq!(cp.index, expected.checkpoint(event_count));
            assert_eq!(cp.source_root, oracle::source(&fixtures[..position + 1])); assert_eq!(cp.digest(), oracle::checkpoint_digest(cp));
            assert_eq!((archive.len(), archive.event_len()), (position + 1, event_count));
            let memory = archive.memory(); assert_eq!(memory.record_payloads, total_bytes);
            assert_eq!(memory.heap_bytes(), memory.index.heap_bytes() + memory.source_tree + memory.boundaries + memory.event_metadata + memory.record_descriptors + total_bytes);
            let (transcript, tw) = archive.transcript(position + 1).unwrap(); assert_eq!(transcript.len(), work.events);
            match profile {
                RawIndexProfile::Persistent => assert_eq!(tw, RawTranscriptWork { checkpoint_rehashes: work.events - 1, ..Default::default() }),
                RawIndexProfile::Compact { .. } => assert_eq!(tw.checkpoint_rehashes, 0),
                RawIndexProfile::Perfect { .. } | RawIndexProfile::SetChain { .. } | RawIndexProfile::CappedChain { .. } => unreachable!("separate typed replay tests"),
            }
            cps.push(cp); works.push(work); memories.push(memory); transcripts.push(transcript); boundaries += 1;
            if [1, 7, 17, 33].contains(&(position + 1)) {
                saved.push((position + 1, archive.prove_history(position + 1, b"hot").unwrap().0, archive.prove_latest(position + 1, b"hot").unwrap().0));
            }
        }
        let mut auditor = RawAuditReplica::new(ctx, Mapper).unwrap(); assert_eq!(auditor.setup_work(), archive.setup_work());
        assert_eq!(auditor.checkpoint().unwrap(), cps[0]);
        for (position, f) in fixtures.iter().enumerate() {
            let (transcript, tw) = archive.transcript(position + 1).unwrap(); assert_eq!(transcript, transcripts[position]);
            if matches!(profile, RawIndexProfile::Persistent) { assert_eq!(tw.checkpoint_rehashes, transcript.len() - usize::from(position + 1 == fixtures.len())); }
            for entry in &transcript { assert_eq!(entry.checkpoint, expected.checkpoint(entry.checkpoint.count)); event_roots += 1; }
            let before = auditor.index_construction_hashes(); let (cp, mut work) = auditor.advance(&f.raw, &transcript, cps[position + 1]).unwrap();
            assert_eq!(cp, cps[position + 1]); assert_eq!(auditor.checkpoint().unwrap(), cp);
            assert_eq!(auditor.index_construction_hashes() - before, work.index_hashes);
            assert_eq!(work.seed_transcript_height_visits, tw.height_visits); assert_eq!(work.seed_transcript_reads, tw.seed_reads);
            assert_eq!((work.retained_record_bytes, work.storage), (0, SegmentWork::default()));
            work.seed_transcript_height_visits = 0; work.seed_transcript_reads = 0;
            let mut producer = works[position]; producer.retained_record_bytes = 0; producer.storage = SegmentWork::default(); assert_eq!(work, producer);
            assert_eq!(auditor.memory(), RawAuditMemory { index: memories[position].index, source_tree: memories[position].source_tree }); replayed += 1;
        }
        assert_eq!(archive.transcript(0).unwrap(), (Vec::new(), RawTranscriptWork::default()));
        for count in 0..=fixtures.len() {
            let cp = archive.checkpoint(count).unwrap(); assert_eq!(cp, cps[count]);
            for &label in labels {
                let expected = oracle::history(&fixtures[..count], label);
                let (history, hw) = archive.prove_history(count, label).unwrap();
                assert_eq!(verify_raw_history(ctx, cp, label, &history), Some(expected.as_slice()));
                assert_eq!(hw.metadata_lookups, expected.len()); assert_eq!(hw.returned_bytes, expected.iter().map(|r| r.leaf_input.len()).sum::<usize>());
                let (latest, lw) = archive.prove_latest(count, label).unwrap();
                assert_eq!(verify_raw_latest(ctx, cp, label, &latest), Some(expected.last()));
                assert_eq!(lw.metadata_lookups, usize::from(!expected.is_empty()));
                assert_eq!(lw.returned_bytes, expected.last().map_or(0, |r| r.leaf_input.len()));
                match lw.index { RawIndexQueryWork::Compact(w) => assert_eq!(w.output, 0), RawIndexQueryWork::Persistent(w) => assert_eq!(w.posting_reads, 0),
                    RawIndexQueryWork::Perfect(_) | RawIndexQueryWork::SetChain(_) | RawIndexQueryWork::CappedChain(_) => unreachable!("separate typed replay tests") }
                for start in [0, count / 2, count, count + 1] {
                    let absent = start <= count && expected.last().is_none_or(|r| r.position < start);
                    assert_eq!(verify_raw_suffix_absence(ctx, cp, label, start, &latest), absent);
                    assert_eq!(archive.prove_suffix_absence(count, label, start).is_ok(), absent); suffixes += 1;
                }
                queries += 1;
            }
        }
        for (count, history, latest) in saved {
            assert_eq!(archive.prove_history(count, b"hot").unwrap().0, history); assert_eq!(archive.prove_latest(count, b"hot").unwrap().0, latest);
        }
        let source_events: Vec<_> = fixtures.iter().enumerate().flat_map(|(i, f)| oracle::events(ctx, i, f)).collect();
        for (position, event) in source_events.iter().enumerate() {
            let actual = match &archive.index {
                index::Index::Perfect(_) | index::Index::SetChain(_) | index::Index::CappedChain(_) => unreachable!("separate typed replay tests"),
                index::Index::Compact(a) => verify_scheduled_compact_source(a.context(), cps.last().unwrap().index, position, &a.prove_source(event_count, position).unwrap().0),
                index::Index::Persistent(a) => verify_baseline_source(&oracle::binding(ctx), cps.last().unwrap().index, position, &a.prove_source(event_count, position).unwrap()),
            };
            assert_eq!(actual, Some(*event)); inclusions += 1;
        }
    } }
    assert_eq!((boundaries, queries, suffixes, replayed, event_roots, inclusions), (272, 1632, 6528, 264, 1560, 1560));
}

#[test]
fn raw_backends_preserve_every_small_source_boundary_and_paired_extension() {
    let fixtures: Vec<_> = (0..17).map(fixture).collect(); let (mut inclusions, mut extensions) = (0, 0);
    for profile in profiles() {
        let ctx = context(profile); let mut archive = RawLogArchive::new(ctx, Mapper).unwrap();
        for f in &fixtures { archive.append(&f.raw, |i| seed(i, false)).unwrap(); }
        for count in 0..=fixtures.len() {
            let cp = archive.checkpoint(count).unwrap();
            for position in 0..count {
                let proof = archive.prove_source(count, position).unwrap();
                assert!(verify_source_inclusion(&cp.source(), position, &oracle::raw_leaf(&fixtures[position].raw), &proof.hashes)); inclusions += 1;
            }
            for old in 0..=count {
                let proof = archive.prove_extension(old, count).unwrap();
                assert!(verify_raw_extension(ctx, archive.checkpoint(old).unwrap(), cp, &proof)); extensions += 1;
            }
        }
        assert_eq!(archive.checkpoint(18), Err(ProjectionError::UnknownCheckpoint));
        assert!(archive.prove_extension(17, 16).is_err()); assert!(archive.prove_source(17, 17).is_err());
    }
    assert_eq!((inclusions, extensions), (612, 684));
}

#[test]
fn raw_backends_reject_changed_queries_records_profiles_and_extension_parts() {
    let fixtures: Vec<_> = (0..17).map(fixture).collect(); let mut all = Vec::new();
    for profile in profiles() {
        let ctx = context(profile); let mut archive = RawLogArchive::new(ctx, Mapper).unwrap();
        for f in &fixtures { archive.append(&f.raw, |i| seed(i, false)).unwrap(); }
        let cp = archive.checkpoint(17).unwrap(); let history = archive.prove_history(17, b"hot").unwrap().0;
        let latest = archive.prove_latest(17, b"hot").unwrap().0;
        for change in 0..7 {
            let mut bad = history.clone(); match change {
                0 => { bad.records.pop(); }, 1 => bad.records.reverse(), 2 => bad.records.push(bad.records[0].clone()),
                3 => bad.records[0].leaf_input.push(0), 4 => bad.records[0].position += 1,
                5 => bad.records[0].ordinal += 1, _ => bad.records[0].position = cp.source_count,
            }
            assert!(verify_raw_history(ctx, cp, b"hot", &bad).is_none());
        }
        for change in 0..4 {
            let mut bad = latest.clone(); match change {
                0 => bad.record = None, 1 => bad.record.as_mut().unwrap().leaf_input.push(0),
                2 => bad.record.as_mut().unwrap().ordinal += 1, _ => bad.record.as_mut().unwrap().position = 17,
            }
            assert!(verify_raw_latest(ctx, cp, b"hot", &bad).is_none());
        }
        assert!(verify_raw_history(ctx, cp, b"other", &history).is_none()); assert!(verify_raw_latest(ctx, cp, b"other", &latest).is_none());
        for change in 0..5 {
            let mut wrong = ctx; match change { 0 => wrong.source_id[0] ^= 1, 1 => wrong.source_format[0] ^= 1,
                2 => wrong.mapper_id[0] ^= 1, 3 => wrong.profile = RawIndexProfile::Compact { density: 8, max_keys: 3, base_height: 1 },
                _ => wrong.profile = RawIndexProfile::Compact { density: 2, max_keys: 2, base_height: 0 } }
            assert!(verify_raw_history(wrong, cp, b"hot", &history).is_none());
            let mut rebound = cp; rebound.context = wrong;
            assert!(verify_raw_latest(wrong, rebound, b"hot", &latest).is_none());
        }
        let old = archive.checkpoint(5).unwrap(); let extension = archive.prove_extension(5, 17).unwrap();
        let mut bad = extension.clone(); bad.source[0][0] ^= 1; assert!(!verify_raw_extension(ctx, old, cp, &bad));
        let mut changed = cp; changed.source_root[0] ^= 1; assert!(!verify_raw_extension(ctx, old, changed, &extension));
        changed = cp; changed.index.root[0] ^= 1; assert!(!verify_raw_extension(ctx, old, changed, &extension));
        changed = cp; changed.source_count = cp.index.count + 1; assert!(!verify_raw_extension(ctx, old, changed, &extension));
        assert!(!verify_raw_extension(ctx, cp, old, &extension));
        all.push((ctx, old, cp, history, latest, extension));
    }
    for (i, &(ctx, old, cp, _, _, _)) in all.iter().enumerate() {
        for (j, (_, _, _, history, latest, extension)) in all.iter().enumerate() { if i != j {
            assert!(verify_raw_history(ctx, cp, b"hot", history).is_none()); assert!(verify_raw_latest(ctx, cp, b"hot", latest).is_none());
            assert!(!verify_raw_extension(ctx, old, cp, extension));
        } }
    }
}

#[test]
fn raw_constructor_mapping_errors_and_interrupted_updates_have_explicit_failure_states() {
    for profile in profiles() {
        let ctx = context(profile); let mut wrong = ctx; wrong.mapper_id[0] ^= 1;
        assert!(matches!(RawLogArchive::new(wrong, Mapper), Err(ProjectionError::MapperMismatch)));
        assert!(matches!(RawAuditReplica::new(wrong, Mapper), Err(ProjectionError::MapperMismatch)));
        let mut archive = RawLogArchive::new(ctx, Mapper).unwrap(); let cp = archive.checkpoint(0).unwrap();
        for (raw, error) in [(&[][..], MappingError::MalformedRecord), (&[1, 3, 0][..], MappingError::MalformedRecord), (&[255][..], MappingError::UnsupportedRecord)] {
            assert_eq!(archive.append(raw, |_| panic!("mapping must precede mutation")), Err(ProjectionError::Mapping(error)));
            assert_eq!(archive.checkpoint(0).unwrap(), cp); assert_eq!(archive.len(), 0);
        }
        archive.append(&fixture(0).raw, |_| panic!("no Large node" )).unwrap(); assert_eq!(archive.len(), 1);
        if matches!(profile, RawIndexProfile::Compact { .. }) {
            let mut interrupted = false;
            for position in 1..33 {
                let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| archive.append(&fixture(position).raw, |_| panic!("seed interruption fixture"))));
                if result.is_err() { interrupted = true; break; }
                result.unwrap().unwrap();
            }
            assert!(interrupted); assert_eq!(archive.checkpoint(0), Err(ProjectionError::Failed));
            assert_eq!(archive.append(&fixture(0).raw, |_| seed(Interval { start: 0, height: 0 }, false)), Err(ProjectionError::Failed));
        }
    }
    for profile in [RawIndexProfile::Compact { density: 2, max_keys: 2, base_height: 0 },
        RawIndexProfile::Compact { density: 3, max_keys: 1, base_height: 0 },
        RawIndexProfile::Compact { density: 3, max_keys: 2, base_height: usize::BITS }] {
        assert!(RawLogArchive::new(context(profile), Mapper).is_err()); assert!(RawAuditReplica::new(context(profile), Mapper).is_err());
    }
}

#[test]
fn raw_auditors_reject_count_seed_checkpoint_and_source_transcript_changes() {
    for profile in profiles() {
        let ctx = context(profile); let mut archive = RawLogArchive::new(ctx, Mapper).unwrap();
        let fixtures: Vec<_> = (0..17).map(fixture).collect();
        for f in &fixtures { archive.append(&f.raw, |i| seed(i, false)).unwrap(); }
        let point = match profile {
            RawIndexProfile::Perfect { .. } | RawIndexProfile::SetChain { .. } | RawIndexProfile::CappedChain { .. } => unreachable!("separate typed replay tests"),
            RawIndexProfile::Persistent => 4,
            RawIndexProfile::Compact { .. } => (0..17).find(|&i| archive.transcript(i + 1).unwrap().0.iter().any(|e| !e.seeds.is_empty())).unwrap(),
        };
        for change in 0..10 {
            if change == 9 && matches!(profile, RawIndexProfile::Persistent) { continue; }
            let mut audit = RawAuditReplica::new(ctx, Mapper).unwrap();
            for i in 0..point { audit.advance(&fixtures[i].raw, &archive.transcript(i + 1).unwrap().0, archive.checkpoint(i + 1).unwrap()).unwrap(); }
            let mut transcript = archive.transcript(point + 1).unwrap().0; let mut cp = archive.checkpoint(point + 1).unwrap(); let mut raw = fixtures[point].raw.clone();
            match change {
                0 => { transcript.pop(); }, 1 => transcript.push(transcript[0].clone()),
                2 => transcript[0].checkpoint.count += 1, 3 => transcript[0].checkpoint.root[0] ^= 1,
                4 => cp.source_root[0] ^= 1, 5 => cp.source_count += 1, 6 => cp.index.count += 1,
                7 => raw.push(0), 8 => transcript[0].seeds.push(seed(Interval { start: 0, height: 0 }, false)),
                _ => { transcript.iter_mut().find(|e| !e.seeds.is_empty()).unwrap().seeds.pop(); },
            }
            assert!(audit.advance(&raw, &transcript, cp).is_err(), "{profile:?} change {change}");
            assert_eq!(audit.checkpoint(), Err(ProjectionError::Failed));
            assert_eq!(audit.advance(&raw, &transcript, cp), Err(ProjectionError::Failed));
        }
    }
}

#[test]
fn raw_authentic_source_and_self_consistent_false_index_still_need_semantic_audit() {
    struct LyingMapper;
    impl ProjectionMapper for LyingMapper {
        fn id(&self) -> Hash { Mapper.id() }
        fn labels(&self, input: &[u8]) -> Result<Vec<Vec<u8>>, MappingError> {
            Ok(Mapper.labels(input)?.into_iter().map(|label| if label == b"hot" { b"rogue".to_vec() } else { label }).collect())
        }
    }
    let fixtures: Vec<_> = (0..17).map(fixture).collect();
    for profile in profiles() {
        let ctx = context(profile); let mut false_archive = RawLogArchive::new(ctx, LyingMapper).unwrap();
        for f in &fixtures { false_archive.append(&f.raw, |i| seed(i, false)).unwrap(); }
        let cp = false_archive.checkpoint(17).unwrap(); assert_eq!(cp.source_root, oracle::source(&fixtures));
        assert_eq!(cp.index.count, fixtures.iter().map(|f| f.labels.len() + 1).sum::<usize>());
        assert!(!oracle::history(&fixtures, b"hot").is_empty());
        let proof = false_archive.prove_history(17, b"hot").unwrap().0;
        assert_eq!(verify_raw_history(ctx, cp, b"hot", &proof), Some(&[][..]));
        let latest = false_archive.prove_latest(17, b"hot").unwrap().0;
        assert_eq!(verify_raw_latest(ctx, cp, b"hot", &latest), Some(None));
        assert!(verify_raw_extension(ctx, false_archive.checkpoint(0).unwrap(), cp, &false_archive.prove_extension(0, 17).unwrap()));
        let mut audit = RawAuditReplica::new(ctx, Mapper).unwrap();
        audit.advance(&fixtures[0].raw, &false_archive.transcript(1).unwrap().0, false_archive.checkpoint(1).unwrap()).unwrap();
        assert_eq!(audit.advance(&fixtures[1].raw, &false_archive.transcript(2).unwrap().0, false_archive.checkpoint(2).unwrap()), Err(ProjectionError::Replay(ReplayError::IndexRootMismatch)));
        assert_eq!(audit.checkpoint(), Err(ProjectionError::Failed));
    }
}

#[test]
fn raw_changed_deferred_seed_is_rejected_at_the_first_affected_ready_event() {
    let ctx = context(RawIndexProfile::Compact { density: 3, max_keys: 2, base_height: 0 });
    let target = Interval { start: 0, height: 7 }; let release = 193; let ready = 256;
    let fixtures: Vec<_> = (0..65).map(fixture).collect(); let mut archive = RawLogArchive::new(ctx, Mapper).unwrap();
    let mut selected = None;
    for (i, f) in fixtures.iter().enumerate() {
        let mut intervals = Vec::new(); archive.append(&f.raw, |interval| { intervals.push(interval); seed(interval, false) }).unwrap();
        let entries = archive.transcript(i + 1).unwrap().0; let mut supplied = intervals.iter();
        for (j, entry) in entries.iter().enumerate() { for k in 0..entry.seeds.len() {
            if supplied.next() == Some(&target) { assert_eq!(entry.checkpoint.count, release); selected = Some((i, j, k)); }
        } }
        assert!(supplied.next().is_none());
    }
    let (at_record, at_event, at_seed) = selected.unwrap();
    assert!(archive.checkpoint(at_record + 1).unwrap().index.count < ready);
    let mut audit = RawAuditReplica::new(ctx, Mapper).unwrap(); let mut delayed = 0; let mut rejected = false;
    for (i, f) in fixtures.iter().enumerate() {
        let mut transcript = archive.transcript(i + 1).unwrap().0;
        if i == at_record { transcript[at_event].seeds[at_seed].offset ^= 1; }
        let claimed = archive.checkpoint(i + 1).unwrap(); let result = audit.advance(&f.raw, &transcript, claimed);
        if claimed.index.count < ready {
            assert_eq!(result.unwrap().0, claimed); if i >= at_record { delayed += 1; }
        } else {
            assert!(transcript.iter().any(|entry| entry.checkpoint.count == ready));
            assert_eq!(result, Err(ProjectionError::Replay(ReplayError::IndexRootMismatch))); rejected = true; break;
        }
    }
    assert!(delayed > 0 && rejected); assert_eq!(audit.checkpoint(), Err(ProjectionError::Failed));
}
