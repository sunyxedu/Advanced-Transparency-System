use super::*;
use crate::*;
use crate::raw_test_oracle as oracle;
use oracle::{Mapper, fixture, context, IndexOracle};
use std::collections::BTreeSet;
use ats_grouped_catalog_research::verify_source_inclusion;

pub(super) fn seed(interval: Interval, attempt: usize) -> Option<Hash> {
    let mut bytes = b"perfect-protocol-fixture/".to_vec();
    for n in [interval.start, interval.height as usize, attempt] { bytes.extend((n as u64).to_be_bytes()); }
    Some(crate::perfect_oracle::digest(&bytes))
}
fn round_trip(message: RawWireMessage) -> RawWireMessage {
    let bytes = encode_raw_message(&message).unwrap(); let result = decode_raw_message(&bytes).unwrap();
    assert_eq!(result, message); assert_eq!(encode_raw_message(&result).unwrap(), bytes); result
}
fn form(proof: &PerfectQueryProof, forms: &mut BTreeSet<usize>, births: &mut BTreeSet<usize>) {
    forms.insert(match proof {
        PerfectQueryProof::Leaf(_) => 0, PerfectQueryProof::Pair(_) => 1, PerfectQueryProof::Dense { .. } => 2,
        PerfectQueryProof::Small { .. } => 3, PerfectQueryProof::Zero { .. } => 4, PerfectQueryProof::Collision { .. } => 5,
        PerfectQueryProof::Group { claim, .. } => {
            births.insert(match &claim.certificate {
                PerfectGroupCertificate::Local(_) => 0,
                PerfectGroupCertificate::Remote { birth, .. } => match birth {
                    PerfectBirth::Leaf => 1, PerfectBirth::Dense { .. } => 2, PerfectBirth::Small(_) => 3, PerfectBirth::Large { .. } => 4,
                },
            }); 6
        }
    });
}

#[test]
fn raw_perfect_original_queries_wire_and_source_only_audit_match_literal_oracles() {
    let fixtures: Vec<_> = (0..33).map(fixture).collect();
    let labels: &[&[u8]] = &[b"hot", b"a", b"", &[255, 0], b"z\x07", b"missing"];
    let (mut boundaries, mut events, mut queries, mut suffixes, mut inclusions, mut extensions) = (0, 0, 0, 0, 0, 0);
    let mut forms = BTreeSet::new(); let mut births = BTreeSet::new();
    for (max_keys, failure_bits) in [(2, 1), (3, 32), (4, 128)] {
        let ctx = context(RawIndexProfile::Perfect { max_keys, failure_bits }); let expected = IndexOracle::new(ctx, &fixtures, false);
        let IndexOracle::Perfect(reference) = &expected else { unreachable!() };
        let profile = ScheduledPerfectContext::new(oracle::binding(ctx), max_keys, failure_bits).unwrap();
        assert_eq!(profile.perfect(), reference.context);
        let mut archive = RawLogArchive::new(ctx, Mapper).unwrap(); let mut audit = RawStreamingPerfectAudit::new(ctx, Mapper).unwrap();
        assert_eq!(archive.setup_work(), audit.setup_work()); assert_eq!(archive.setup_work().hashes(), 9);
        assert_eq!(archive.perfect_transcript(0).unwrap(), (vec![], RawTranscriptWork::default()));
        let mut cps = vec![archive.checkpoint(0).unwrap()]; let mut transcripts = Vec::new(); let mut saved = Vec::new();
        assert_eq!(cps[0].index, expected.checkpoint(0)); assert_eq!(audit.checkpoint().unwrap(), cps[0]); boundaries += 1;
        for (position, f) in fixtures.iter().enumerate() {
            let start = archive.event_len(); let old_hashes = archive.index_construction_hashes(); let old_audit = audit.index_construction_hashes();
            let work = archive.append_perfect(&f.raw, seed).unwrap(); let cp = archive.checkpoint(position + 1).unwrap();
            assert_eq!(work.events, f.labels.len() + 1); assert_eq!(work.mapper_output_labels, f.duplicates);
            assert_eq!(work.distinct_labels, f.labels.len()); assert_eq!(work.label_bytes, f.label_bytes);
            assert_eq!(work.source_leaf_hash_bytes, 2 * (f.raw.len() + 1)); assert_eq!(work.retained_record_bytes, f.raw.len());
            assert_eq!(work.index_hashes, archive.index_construction_hashes() - old_hashes);
            let limit: u128 = (start + 1..=cp.index.count).map(|n| profile.producer_step_limit(n)).sum();
            assert_eq!(work.perfect_service_bound, limit); assert!(work.perfect_service_steps as u128 <= limit);
            assert_eq!(work.perfect_height_visits, (start + 1..=cp.index.count).map(|n| n.ilog2() as usize + 1).sum::<usize>());
            assert_eq!(work.compact_service_steps + work.compact_height_visits + work.persistent_branch_reads, 0);
            let (transcript, tw) = archive.perfect_transcript(position + 1).unwrap(); assert_eq!(transcript.len(), work.events);
            assert_eq!(tw.height_visits + tw.checkpoint_rehashes, 0);
            assert_eq!(tw.seed_reads, transcript.iter().filter(|e| e.disclosure.is_some_and(|r| r.seed.is_some())).count());
            let RawWireMessage::PerfectTranscript(decoded) = round_trip(RawWireMessage::PerfectTranscript(transcript.clone())) else { unreachable!() };
            for (offset, entry) in decoded.iter().enumerate() {
                let tick = start + offset + 1; assert_eq!(entry.checkpoint, expected.checkpoint(tick)); events += 1;
                let mut release = None;
                for height in 2..=tick.ilog2() {
                    let size = 1 << height;
                    if let Some(end) = tick.checked_sub(3 * size / 4) {
                        if end >= size && end % size == 0 {
                            assert!(release.is_none()); let interval = Interval { start: end - size, height };
                            release = Some(PerfectSeedRelease { interval, seed: reference.node(interval).header.map(|h| h.slots.seed) });
                        }
                    }
                }
                assert_eq!(entry.disclosure, release);
            }
            let (actual, aw) = audit.advance(&f.raw, &decoded, cp).unwrap(); assert_eq!(actual, cp);
            assert_eq!(aw.projection.source_leaf_hash_bytes + aw.source.leaf_hash_bytes, work.source_leaf_hash_bytes);
            assert_eq!(aw.projection.events, work.events); assert_eq!(aw.seed_reads, tw.seed_reads);
            assert_eq!(aw.index_hashes, audit.index_construction_hashes() - old_audit);
            assert_eq!(aw.perfect_service_bound, (start + 1..=cp.index.count).map(|n| profile.audit_step_limit(n)).sum::<u128>());
            assert!(aw.perfect_service_steps as u128 <= aw.perfect_service_bound);
            assert_eq!(aw.perfect_height_visits, work.perfect_height_visits); assert_eq!(aw.source_run_allocations, work.events);
            assert_eq!(cp.source_root, oracle::source(&fixtures[..=position])); assert_eq!(cp.digest(), oracle::checkpoint_digest(cp));
            assert_eq!(cp.index, expected.checkpoint(cp.index.count)); cps.push(cp); transcripts.push(transcript); boundaries += 1;
            if [1, 4, 8, 16, 32].contains(&position) {
                saved.push((position + 1, archive.prove_history(position + 1, b"hot").unwrap().0, archive.prove_latest(position + 1, b"a").unwrap().0));
            }
            let m = archive.memory(); let a = audit.memory(); assert_eq!(m.record_payloads, fixtures[..=position].iter().map(|f| f.raw.len()).sum::<usize>());
            let RawIndexMemory::Perfect(index) = m.index else { unreachable!() }; assert_eq!(index.archive.published_events, cp.index.count);
            assert_eq!(a.source_peaks, (position + 1).count_ones() as usize); assert!(a.index.pending_jobs <= a.index.heights);
        }
        for count in 0..=fixtures.len() {
            let cp = cps[count]; assert_eq!(archive.checkpoint(count).unwrap(), cp);
            if count > 0 { assert_eq!(archive.perfect_transcript(count).unwrap().0, transcripts[count - 1]); }
            for &label in labels {
                let answer = oracle::history(&fixtures[..count], label);
                let (history, hw) = archive.prove_history(count, label).unwrap();
                let RawIndexHistoryProof::Perfect(p) = &history.index else { unreachable!() }; for p in &p.roots { form(p, &mut forms, &mut births); }
                let RawWireMessage::History(history) = round_trip(RawWireMessage::History(history)) else { unreachable!() };
                assert_eq!(verify_raw_history(ctx, cp, label, &history), Some(answer.as_slice()));
                assert_eq!(hw.metadata_lookups, answer.len()); assert_eq!(hw.returned_bytes, answer.iter().map(|r| r.leaf_input.len()).sum::<usize>());
                let (latest, lw) = archive.prove_latest(count, label).unwrap();
                let RawWireMessage::Latest(latest) = round_trip(RawWireMessage::Latest(latest)) else { unreachable!() };
                assert_eq!(verify_raw_latest(ctx, cp, label, &latest), Some(answer.last()));
                let RawIndexQueryWork::Perfect(lw) = lw.index else { unreachable!() }; assert_eq!(lw.output, 0); queries += 1;
                for start in [0, count / 2, count, count + 1] {
                    let absent = start <= count && answer.last().is_none_or(|r| r.position < start);
                    assert_eq!(verify_raw_suffix_absence(ctx, cp, label, start, &latest), absent);
                    assert_eq!(archive.prove_suffix_absence(count, label, start).is_ok(), absent); suffixes += 1;
                }
            }
            for position in 0..count {
                let proof = archive.prove_source(count, position).unwrap();
                assert!(verify_source_inclusion(&cp.source(), position, &oracle::raw_leaf(&fixtures[position].raw), &proof.hashes)); inclusions += 1;
            }
            for new in BTreeSet::from([count, (count + fixtures.len()) / 2, fixtures.len()]) {
                let extension = archive.prove_extension(count, new).unwrap();
                let RawWireMessage::Extension(extension) = round_trip(RawWireMessage::Extension(extension)) else { unreachable!() };
                assert!(verify_raw_extension(ctx, cp, cps[new], &extension)); extensions += 1;
            }
        }
        for (count, history, latest) in saved {
            assert_eq!(archive.prove_history(count, b"hot").unwrap().0, history); assert_eq!(archive.prove_latest(count, b"a").unwrap().0, latest);
        }
    }
    assert_eq!(forms, BTreeSet::from([0, 1, 2, 3, 4, 5, 6]));
    assert_eq!((boundaries, events, queries, suffixes, inclusions, extensions), (102, 585, 612, 2448, 1683, 297));
    assert_eq!(births, BTreeSet::from([0, 1, 3, 4]));
    eprintln!("raw Perfect: {boundaries} boundaries, {events} events, {queries} history/latest, {suffixes} suffixes, {inclusions} inclusions, {extensions} extensions, births={births:?}");
}

#[test]
fn raw_perfect_replay_rejects_source_disclosure_profile_and_checkpoint_mutations() {
    let fixtures: Vec<_> = (0..17).map(fixture).collect(); let ctx = context(RawIndexProfile::Perfect { max_keys: 4, failure_bits: 1 });
    let expected = IndexOracle::new(ctx, &fixtures, false); let IndexOracle::Perfect(reference) = &expected else { unreachable!() };
    let mut archive = RawLogArchive::new(ctx, Mapper).unwrap(); let mut cps = Vec::new(); let mut transcripts = Vec::new();
    for f in &fixtures { archive.append_perfect(&f.raw, seed).unwrap(); cps.push(archive.checkpoint(archive.len()).unwrap()); transcripts.push(archive.perfect_transcript(archive.len()).unwrap().0); }
    let (record, offset, target) = transcripts.iter().enumerate().flat_map(|(r, ts)| ts.iter().enumerate().map(move |(i, e)| (r, i, e)))
        .find_map(|(r, i, e)| e.disclosure.filter(|s| s.seed.is_some()).map(|s| (r, i, s.interval))).unwrap();
    let (small_record, small_offset) = transcripts.iter().enumerate().find_map(|(r, ts)| ts.iter().position(|e| e.disclosure.is_some_and(|s| s.seed.is_none())).map(|i| (r, i))).unwrap();
    let input: Vec<_> = reference.node(target).entries.iter().map(|e| (e.key, e.group.count)).collect();
    let bad = (0..1024).map(|i| crate::perfect_oracle::key(i + 7000)).find(|&s| PerfectSlotRoot::attempt(&input, s).unwrap().0.is_none()).unwrap();
    let alternate = (0..1024).map(|i| crate::perfect_oracle::key(i + 8000)).find(|&s| PerfectSlotRoot::attempt(&input, s).unwrap().0.is_some()).unwrap();
    assert_ne!(Some(alternate), transcripts[record][offset].disclosure.unwrap().seed);
    for mode in 0..17 {
        let at = match mode { 10 => 0, 14 => small_record, _ => record };
        let mut audit = RawStreamingPerfectAudit::new(ctx, Mapper).unwrap(); let mut rejected = false;
        for r in 0..fixtures.len() {
            let mut cp = cps[r]; let mut ts = transcripts[r].clone(); let mut raw = fixtures[r].raw.clone();
            if r == at {
                match mode {
                    0 => { ts.pop(); }, 1 => ts.push(ts[0].clone()), 2 => ts[offset].checkpoint.count += 1,
                    3 => cp.index.count += 1, 4 => cp.source_count += 1, 5 => cp.source_root[0] ^= 1,
                    6 => cp.context.profile = RawIndexProfile::Perfect { max_keys: 4, failure_bits: 2 },
                    7 => ts[offset].checkpoint.root[0] ^= 1, 8 => ts[offset].disclosure = None,
                    9 => ts[offset].disclosure.as_mut().unwrap().interval.start += 1 << target.height,
                    10 => ts[0].disclosure = transcripts[record][offset].disclosure,
                    11 => ts[offset].disclosure.as_mut().unwrap().seed = None,
                    12 => ts[offset].disclosure.as_mut().unwrap().seed = Some(bad),
                    13 => ts[offset].disclosure.as_mut().unwrap().seed = Some(alternate),
                    14 => ts[small_offset].disclosure.as_mut().unwrap().seed = Some([0; 32]),
                    15 => ts.swap(0, 1), _ => { *raw.last_mut().unwrap() ^= 1; },
                }
            }
            if let Err(error) = audit.advance(&raw, &ts, cp) {
                assert!(r >= at); assert!(r <= at + 1);
                match mode {
                    0 | 1 | 3 => assert_eq!(error, ProjectionError::TranscriptMismatch),
                    2 | 15 => assert_eq!(error, ProjectionError::PerfectAudit(PerfectAuditError::CheckpointMismatch)),
                    8..=10 => assert_eq!(error, ProjectionError::PerfectAudit(PerfectAuditError::DisclosureMismatch)),
                    11 => assert_eq!(error, ProjectionError::PerfectAudit(PerfectAuditError::MissingSeed)),
                    12 => assert_eq!(error, ProjectionError::PerfectAudit(PerfectAuditError::CyclicSeed)),
                    14 => assert_eq!(error, ProjectionError::PerfectAudit(PerfectAuditError::ExtraSeed)),
                    _ => {}
                }
                rejected = true; let state = (audit.index_construction_hashes(), audit.memory());
                assert_eq!(audit.checkpoint(), Err(ProjectionError::Failed));
                assert_eq!(audit.advance(&fixtures[r].raw, &transcripts[r], cps[r]), Err(ProjectionError::Failed));
                assert_eq!((audit.index_construction_hashes(), audit.memory()), state); break;
            }
        }
        assert!(rejected, "mutation={mode}");
    }
    // A different forest seed is legitimate when its complete own-state roots
    // also change. The auditor does not require the fixture's first success.
    let mut producer = RawLogArchive::new(ctx, Mapper).unwrap(); let mut audit = RawStreamingPerfectAudit::new(ctx, Mapper).unwrap(); let mut changed = false;
    for (r, f) in fixtures.iter().enumerate() {
        producer.append_perfect(&f.raw, |i, a| if i == target { Some(alternate) } else { seed(i, a) }).unwrap();
        let cp = producer.checkpoint(r + 1).unwrap(); audit.advance(&f.raw, &producer.perfect_transcript(r + 1).unwrap().0, cp).unwrap(); changed |= cp != cps[r];
        let history = producer.prove_history(r + 1, b"hot").unwrap().0;
        assert_eq!(verify_raw_history(ctx, cp, b"hot", &history), Some(oracle::history(&fixtures[..=r], b"hot").as_slice()));
    }
    assert!(changed);
}

#[test]
fn raw_perfect_wrong_interfaces_mapping_and_seed_interruptions_fail_at_their_boundary() {
    let ctx = context(RawIndexProfile::Perfect { max_keys: 4, failure_bits: 1 });
    for (max_keys, failure_bits) in [(1, 1), (5, 1), (4, 0)] {
        let bad = context(RawIndexProfile::Perfect { max_keys, failure_bits });
        assert!(RawLogArchive::new(bad, Mapper).is_err()); assert!(RawStreamingPerfectAudit::new(bad, Mapper).is_err());
    }
    assert_eq!(RawAuditReplica::new(ctx, Mapper).err(), Some(ProjectionError::IndexProfileMismatch));
    for profile in oracle::profiles() {
        let old = context(profile); let mut archive = RawLogArchive::new(old, Mapper).unwrap(); let cp = archive.checkpoint(0).unwrap();
        assert_eq!(archive.append_perfect(&fixture(0).raw, |_, _| panic!()), Err(ProjectionError::IndexProfileMismatch));
        assert_eq!(archive.perfect_transcript(0), Err(ProjectionError::IndexProfileMismatch)); assert_eq!(archive.checkpoint(0).unwrap(), cp);
        assert!(RawStreamingPerfectAudit::new(old, Mapper).is_err());
    }
    let mut archive = RawLogArchive::new(ctx, Mapper).unwrap(); let cp = archive.checkpoint(0).unwrap();
    assert_eq!(archive.append(&fixture(0).raw, |_| panic!()), Err(ProjectionError::IndexProfileMismatch));
    assert_eq!(archive.transcript(0), Err(ProjectionError::IndexProfileMismatch));
    assert_eq!(archive.append_perfect(&[255], seed), Err(ProjectionError::Mapping(MappingError::UnsupportedRecord)));
    assert_eq!(archive.checkpoint(0).unwrap(), cp); archive.append_perfect(&fixture(0).raw, seed).unwrap();
    let mut audit = RawStreamingPerfectAudit::new(ctx, Mapper).unwrap();
    assert!(audit.advance(&[255], &archive.perfect_transcript(1).unwrap().0, archive.checkpoint(1).unwrap()).is_err());
    assert_eq!(audit.checkpoint(), Err(ProjectionError::Failed));
    for panic in [false, true] {
        let mut archive = RawLogArchive::new(ctx, Mapper).unwrap(); let mut stopped = false;
        for i in 0..17 {
            let old = archive.index_construction_hashes();
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| archive.append_perfect(&fixture(i).raw, |_, _| {
                if panic { panic!("raw Perfect sampler interruption"); } None
            })));
            if matches!(result, Ok(Ok(_))) { continue; }
            if panic { assert!(result.is_err()); } else { assert_eq!(result.unwrap(), Err(ProjectionError::Perfect(PerfectArchiveError::SeedUnavailable))); }
            assert_eq!(archive.checkpoint(i), Err(ProjectionError::Failed)); assert!(archive.index_construction_hashes() > old);
            let state = (archive.index_construction_hashes(), archive.memory());
            assert_eq!(archive.append_perfect(&fixture(i).raw, seed), Err(ProjectionError::Failed));
            assert_eq!((archive.index_construction_hashes(), archive.memory()), state); stopped = true; break;
        }
        assert!(stopped);
    }
}

#[test]
fn raw_perfect_authentic_source_false_index_is_rejected_by_own_state_replay() {
    let ctx = context(RawIndexProfile::Perfect { max_keys: 2, failure_bits: 1 }); let mut forged = RawLogArchive::new(ctx, Mapper).unwrap();
    for position in 0..2 {
        forged.append_with(&fixture(position).raw, |index, mut event, work| {
            if event.key == oracle::key(b"hot") { event.key = oracle::key(b"fabricated"); }
            index.append_perfect(event, &mut seed, work)
        }).unwrap();
    }
    let cp = forged.checkpoint(2).unwrap(); let proof = forged.prove_latest(2, b"hot").unwrap().0;
    assert_eq!(verify_raw_latest(ctx, cp, b"hot", &proof), Some(None)); // self-consistent, unaudited lie
    assert_eq!(cp.source_root, oracle::source(&(0..2).map(fixture).collect::<Vec<_>>()));
    let mut audit = RawStreamingPerfectAudit::new(ctx, Mapper).unwrap();
    audit.advance(&fixture(0).raw, &forged.perfect_transcript(1).unwrap().0, forged.checkpoint(1).unwrap()).unwrap();
    assert_eq!(audit.advance(&fixture(1).raw, &forged.perfect_transcript(2).unwrap().0, cp),
        Err(ProjectionError::PerfectAudit(PerfectAuditError::CheckpointMismatch)));
    assert_eq!(audit.checkpoint(), Err(ProjectionError::Failed));
}

#[test]
fn raw_perfect_detached_record_changes_and_synthetic_dense_birth_wire_are_checked() {
    let ctx = context(RawIndexProfile::Perfect { max_keys: 2, failure_bits: 32 }); let mut archive = RawLogArchive::new(ctx, Mapper).unwrap();
    for r in 0..17 { archive.append_perfect(&fixture(r).raw, seed).unwrap(); }
    let cp = archive.checkpoint(17).unwrap(); let history = archive.prove_history(17, b"hot").unwrap().0;
    let latest = archive.prove_latest(17, b"hot").unwrap().0; assert!(history.records.len() > 2);
    for change in 0..6 {
        let mut bad = history.clone();
        match change {
            0 => bad.records[0].position += 1, 1 => bad.records[0].ordinal += 1, 2 => bad.records[0].leaf_input[0] ^= 1,
            3 => { bad.records.pop(); }, 4 => bad.records.push(bad.records[0].clone()), _ => bad.records.reverse(),
        }
        let RawWireMessage::History(decoded) = round_trip(RawWireMessage::History(bad)) else { unreachable!() };
        assert!(verify_raw_history(ctx, cp, b"hot", &decoded).is_none());
    }
    for change in 0..4 {
        let mut bad = latest.clone();
        match change { 0 => bad.record.as_mut().unwrap().position += 1, 1 => bad.record.as_mut().unwrap().ordinal += 1,
            2 => bad.record.as_mut().unwrap().leaf_input[0] ^= 1, _ => bad.record = None }
        let RawWireMessage::Latest(decoded) = round_trip(RawWireMessage::Latest(bad)) else { unreachable!() };
        assert!(verify_raw_latest(ctx, cp, b"hot", &decoded).is_none());
    }
    for wrong in [context(RawIndexProfile::Perfect { max_keys: 3, failure_bits: 32 }), context(RawIndexProfile::Perfect { max_keys: 2, failure_bits: 33 }),
        context(RawIndexProfile::Persistent)] {
        assert!(verify_raw_history(wrong, cp, b"hot", &history).is_none()); assert!(verify_raw_latest(wrong, cp, b"hot", &latest).is_none());
    }
    // Raw incidence keys are separated by the marker, so remote Dense births
    // are not expected in honest raw label queries. Still preserve every field
    // of this syntactically expressible variant, and reject the synthetic root.
    let mut bad = history.clone(); let RawIndexHistoryProof::Perfect(proof) = &mut bad.index else { unreachable!() };
    let claim = proof.roots.iter_mut().find_map(|p| match p { PerfectQueryProof::Group { claim, .. } => Some(claim), _ => None }).unwrap();
    claim.certificate = PerfectGroupCertificate::Remote { birth: PerfectBirth::Dense { children: [[31; 32], [32; 32]],
        last_path: vec![SharedStep { label: SharedLabel::SingleKey([33; 32]), sibling: [34; 32] }] },
        path: vec![SharedStep { label: SharedLabel::Indexed([35; 32]), sibling: [36; 32] }] };
    let RawWireMessage::History(decoded) = round_trip(RawWireMessage::History(bad)) else { unreachable!() };
    assert!(verify_raw_history(ctx, cp, b"hot", &decoded).is_none());
}
