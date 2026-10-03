use super::*;
use crate::*;
use crate::raw_test_oracle as oracle;
use crate::set_chain_oracle as chain_oracle;
use oracle::{Mapper, fixture, context, IndexOracle};
use std::collections::BTreeSet;
use ats_grouped_catalog_research::verify_source_inclusion;
fn seed(i: Interval, t: usize) -> Option<Hash> { Some(chain_oracle::seed(i, t)) }
fn round_trip(m: RawWireMessage) -> RawWireMessage {
    let bytes = encode_raw_message(&m).unwrap(); let decoded = decode_raw_message(&bytes).unwrap();
    assert_eq!(m, decoded); assert_eq!(encode_raw_message(&decoded).unwrap(), bytes); decoded
}

#[test]
fn raw_capped_original_byte_oracles_typed_proofs_costs_and_late_replay() {
    let fixtures: Vec<_> = (0..33).map(fixture).collect();
    let labels: &[&[u8]] = &[b"hot", b"a", b"", &[255, 0], b"z\x07", b"missing"];
    let (mut boundaries, mut events, mut queries, mut suffixes, mut sources, mut extensions) = (0, 0, 0, 0, 0, 0);
    let mut forms = BTreeSet::new(); let mut doubles = 0; let mut plain_steps = 0; let mut full_steps = 0;
    for failure_bits in [1, 128, 65535] {
        let ctx = context(RawIndexProfile::CappedChain { failure_bits }); let expected = IndexOracle::new(ctx, &fixtures, false);
        let IndexOracle::Capped(f) = &expected else { unreachable!() };
        let schedule = SetChainSchedule::new(f.context.chain(), failure_bits).unwrap();
        let mut p = RawLogArchive::new(ctx, Mapper).unwrap(); let mut a = RawStreamingCappedAudit::new(ctx, Mapper).unwrap();
        assert_eq!(p.setup_work(), a.setup_work()); assert_eq!(p.setup_work().index_profile_hashes, 2);
        assert_eq!(p.capped_transcript(0).unwrap(), (vec![], RawTranscriptWork::default()));
        let mut cps = vec![p.checkpoint(0).unwrap()]; let mut transcripts = Vec::new(); let mut saved = Vec::new();
        assert_eq!(cps[0].index, expected.checkpoint(0)); assert_eq!(a.checkpoint().unwrap(), cps[0]); boundaries += 1;
        for (position, fixture) in fixtures.iter().enumerate() {
            let start = p.event_len(); let before = p.capped_construction_work().unwrap().0; let ab = a.capped_construction_work().0;
            let w = p.append_capped(&fixture.raw, seed).unwrap(); let cp = p.checkpoint(position + 1).unwrap();
            assert_eq!((w.events, w.mapper_output_labels, w.distinct_labels), (fixture.labels.len() + 1, fixture.duplicates, fixture.labels.len()));
            assert_eq!(w.source_leaf_hash_bytes, 2 * (fixture.raw.len() + 1)); assert_eq!(w.label_bytes, fixture.label_bytes);
            assert_eq!(w.retained_record_bytes, fixture.raw.len());
            let after = p.capped_construction_work().unwrap().0;
            assert_eq!(w.index_hashes, after.hashes() - before.hashes());
            assert_eq!(w.capped.hashed_bytes, after.hashed_bytes() - before.hashed_bytes());
            assert_eq!(w.capped.sha256_compressions, after.sha256_compressions() - before.sha256_compressions());
            assert_eq!(w.capped.service_bound, (start + 1..=cp.index.count).map(|t|
                schedule.prepare_step_limit(t) as u128 + 920 * u128::from(f.distinct[t].ilog2())).sum::<u128>());
            assert!(w.capped.service_steps as u128 <= w.capped.service_bound);
            assert_eq!(w.capped.event_checks, 3 * w.events); assert!(w.capped.captures <= w.events); assert!(w.capped.saves <= w.events);
            assert_eq!(w.capped.classifications, (start + 1..=cp.index.count).map(|t| t.trailing_zeros() as usize).sum::<usize>());
            assert_eq!(w.compact_service_steps + w.perfect_service_steps + w.set_chain_service_steps + w.persistent_branch_reads, 0);
            let (ts, tw) = p.capped_transcript(position + 1).unwrap(); assert_eq!(ts.len(), w.events);
            let RawWireMessage::CappedTranscript(decoded) = round_trip(RawWireMessage::CappedTranscript(ts.clone())) else { unreachable!() };
            let mut candidates = 0;
            for (offset, entry) in decoded.iter().enumerate() {
                let t = start + offset + 1; assert_eq!(entry.checkpoint, expected.checkpoint(t)); events += 1;
                // Literal release windows and source-derived D_e; no controller's classifications.
                let mut releases = Vec::new();
                for h in 1..=t.ilog2() {
                    let mass = 1 << h; let delay = if h == 1 { 1 } else { 3 * mass / 4 };
                    if let Some(end) = t.checked_sub(delay) { if end >= mass && end % mass == 0 {
                        candidates += 1;
                        if mass <= f.distinct[end] {
                            let i = Interval { start: end - mass, height: h };
                            releases.push(SetChainSeed { interval: i, seed: f.tree.find(i).set.as_ref().unwrap().root().seed });
                        }
                    } }
                }
                assert_eq!(entry.disclosures, releases); doubles += usize::from(releases.len() == 2);
            }
            assert_eq!(tw.seed_reads, ts.iter().map(|t| t.disclosures.len()).sum::<usize>());
            assert_eq!(tw.height_visits, 0); assert_eq!(tw.checkpoint_rehashes, w.events);
            assert_eq!(tw.geometry_intervals, candidates); assert_eq!(tw.metadata_reads, 3 * w.events + 3 * candidates + 2 * tw.seed_reads);
            assert_eq!(tw.hashed_bytes, w.events as u128 * (b"ats-capped-chain/endpoint/v1\0".len() + 144) as u128);
            assert_eq!(tw.sha256_compressions, 3 * w.events as u128);
            assert_eq!(tw.allocations, 1 + ts.iter().filter(|t| !t.disclosures.is_empty()).count());
            assert_eq!(tw.capacity_bytes, ts.capacity() * std::mem::size_of::<CappedScheduledAppend>()
                + ts.iter().map(|t| t.disclosures.capacity() * std::mem::size_of::<SetChainSeed>()).sum::<usize>());
            assert_eq!(p.index_construction_hashes(), after.hashes()); // Extraction does not mutate construction work.
            let (actual, aw) = a.advance(&fixture.raw, &decoded, cp).unwrap(); assert_eq!(actual, cp);
            let aa = a.capped_construction_work().0;
            assert_eq!(aw.projection.source_leaf_hash_bytes + aw.source.leaf_hash_bytes, w.source_leaf_hash_bytes);
            assert_eq!(aw.projection.events, w.events); assert_eq!(aw.disclosures, tw.seed_reads);
            assert_eq!(aw.index.index_hashes, aa.hashes() - ab.hashes());
            assert_eq!(aw.index.capped.hashed_bytes, aa.hashed_bytes() - ab.hashed_bytes());
            assert_eq!(aw.index.capped.sha256_compressions, aa.sha256_compressions() - ab.sha256_compressions());
            assert_eq!(aw.index.capped.service_bound, (start + 1..=cp.index.count).map(|t| 196 * u128::from(f.distinct[t].ilog2())).sum::<u128>());
            assert!(aw.index.capped.service_steps as u128 <= aw.index.capped.service_bound);
            assert_eq!(aw.index.capped.event_checks, 2 * w.events); assert_eq!(aw.index.capped.leaf_run_allocations, w.events);
            assert_eq!(cp.source_root, oracle::source(&fixtures[..=position])); assert_eq!(cp.digest(), oracle::checkpoint_digest(cp));
            assert_eq!(cp.index, expected.checkpoint(cp.index.count)); cps.push(cp); transcripts.push(ts); boundaries += 1;
            if [1, 4, 8, 16, 32].contains(&position) { saved.push((position + 1, p.prove_history(position + 1, b"hot").unwrap().0, p.prove_latest(position + 1, b"a").unwrap().0)); }
            let m = p.memory(); let am = a.memory(); assert_eq!(m.record_payloads, fixtures[..=position].iter().map(|f| f.raw.len()).sum::<usize>());
            assert_eq!(am.source_peaks, (position + 1).count_ones() as usize);
            assert_eq!((am.index.audit.publication.records, am.index.audit.publication.tails, am.index.audit.live_runs), (0, 0, 0));
            assert_eq!(am.index.audit.heads.capture.keys, f.distinct[cp.index.count]);
            assert!(am.index.control.queued_mass < 8 * f.distinct[cp.index.count]); assert!(am.index.control.job_mass < 2 * f.distinct[cp.index.count]);
        }
        let mut late = RawStreamingCappedAudit::new(ctx, Mapper).unwrap();
        for count in 0..=fixtures.len() {
            let cp = cps[count]; assert_eq!(p.checkpoint(count).unwrap(), cp);
            if count > 0 { let ts = p.capped_transcript(count).unwrap().0; assert_eq!(ts, transcripts[count - 1]); late.advance(&fixtures[count - 1].raw, &ts, cp).unwrap(); }
            for &label in labels {
                let answer = oracle::history(&fixtures[..count], label); let (history, hw) = p.prove_history(count, label).unwrap();
                let RawIndexHistoryProof::CappedChain(proof) = &history.index else { unreachable!() };
                assert_eq!(proof.values, f.values(cp.index.count, &oracle::key(label))); assert_eq!(proof.query, f.query(cp.index.count, &oracle::key(label)));
                forms.insert(match &proof.query.claim { CappedClaim::Recent(_) => 0,
                    CappedClaim::Snapshot { head: HeadSnapshotProof::Empty, .. } => 1,
                    CappedClaim::Snapshot { head: HeadSnapshotProof::Present(_), .. } => 2,
                    CappedClaim::Snapshot { head: HeadSnapshotProof::Absent { .. }, .. } => 3 });
                let RawWireMessage::History(history) = round_trip(RawWireMessage::History(history)) else { unreachable!() };
                assert_eq!(verify_raw_history(ctx, cp, label, &history), Some(answer.as_slice())); assert_eq!(hw.metadata_lookups, answer.len());
                assert_eq!(hw.returned_bytes, answer.iter().map(|r| r.leaf_input.len()).sum::<usize>());
                let (latest, lw) = p.prove_latest(count, label).unwrap(); let RawWireMessage::Latest(latest) = round_trip(RawWireMessage::Latest(latest)) else { unreachable!() };
                assert_eq!(verify_raw_latest(ctx, cp, label, &latest), Some(answer.last()));
                let RawIndexQueryWork::CappedChain(w) = lw.index else { unreachable!() }; assert_eq!(w.lookup.output_records, 0);
                plain_steps += w.plain_steps; full_steps += w.full_steps; queries += 1;
                for start in [0, count / 2, count, count + 1] {
                    let absent = start <= count && answer.last().is_none_or(|r| r.position < start);
                    assert_eq!(verify_raw_suffix_absence(ctx, cp, label, start, &latest), absent);
                    assert_eq!(p.prove_suffix_absence(count, label, start).is_ok(), absent); suffixes += 1;
                }
            }
            for position in 0..count { let proof = p.prove_source(count, position).unwrap();
                assert!(verify_source_inclusion(&cp.source(), position, &oracle::raw_leaf(&fixtures[position].raw), &proof.hashes)); sources += 1; }
            for new in BTreeSet::from([count, (count + fixtures.len()) / 2, fixtures.len()]) {
                let proof = p.prove_extension(count, new).unwrap();
                let RawIndexExtensionProof::CappedChain(ext) = &proof.index else { unreachable!() };
                assert_eq!(*ext, f.extension(cp.index.count, cps[new].index.count));
                let RawWireMessage::Extension(proof) = round_trip(RawWireMessage::Extension(proof)) else { unreachable!() };
                assert!(verify_raw_extension(ctx, cp, cps[new], &proof)); extensions += 1;
            }
        }
        assert_eq!(late.capped_construction_work(), a.capped_construction_work()); assert_eq!(late.memory(), a.memory());
        for (count, history, latest) in saved { assert_eq!(p.prove_history(count, b"hot").unwrap().0, history); assert_eq!(p.prove_latest(count, b"a").unwrap().0, latest); }
    }
    assert_eq!(forms, BTreeSet::from([0, 1, 2, 3])); assert!(doubles > 0); assert!(plain_steps > 0 && full_steps > 0);
    assert_eq!((boundaries, events, queries, suffixes, sources, extensions), (102, 585, 612, 2448, 1683, 297));
    eprintln!("raw capped: boundaries={boundaries} events={events} history/latest={queries} suffixes={suffixes} sources={sources} extensions={extensions} double_disclosures={doubles} plain_steps={plain_steps} full_steps={full_steps}");
}
#[test]
fn raw_capped_replay_rejects_source_profile_and_zero_one_two_disclosure_mutations() {
    let fixtures: Vec<_> = (0..17).map(fixture).collect(); let ctx = context(RawIndexProfile::CappedChain { failure_bits: 1 });
    let mut archive = RawLogArchive::new(ctx, Mapper).unwrap(); let mut cps = Vec::new(); let mut transcripts = Vec::new();
    for f in &fixtures { archive.append_capped(&f.raw, seed).unwrap(); cps.push(archive.checkpoint(archive.len()).unwrap()); transcripts.push(archive.capped_transcript(archive.len()).unwrap().0); }
    let (record, offset) = transcripts.iter().enumerate().find_map(|(r, ts)| ts.iter().position(|e| e.disclosures.len() == 2).map(|i| (r, i))).unwrap();
    let target = transcripts[record][offset].disclosures[0].interval;
    let source: Vec<_> = fixtures.iter().enumerate().flat_map(|(i, f)| oracle::events(ctx, i, f)).collect();
    let keys: BTreeSet<_> = source[target.start..target.end().unwrap()].iter().map(|e| e.key).collect();
    let mut seeds = [None, None];
    for t in 100..4096 {
        let s = chain_oracle::seed(target, t); let mut job = PackedSetJob::new(keys.iter().copied().collect(), s, PackedSetMode::Root).unwrap();
        job.advance_graph(usize::MAX).unwrap(); seeds[usize::from(job.is_cyclic())].get_or_insert(s);
        if seeds.iter().all(Option::is_some) { break; }
    }
    let alternate = seeds[0].unwrap(); let cyclic = seeds[1].unwrap();
    for mode in 0..17 {
        let at = if mode == 10 { 0 } else { record }; let mut audit = RawStreamingCappedAudit::new(ctx, Mapper).unwrap(); let mut rejected = false;
        for r in 0..fixtures.len() {
            let mut cp = cps[r]; let mut ts = transcripts[r].clone(); let mut raw = fixtures[r].raw.clone();
            if r == at { match mode {
                0 => { ts.pop(); }, 1 => ts.push(ts[0].clone()), 2 => ts[offset].checkpoint.count += 1,
                3 => cp.index.count += 1, 4 => cp.source_count += 1, 5 => cp.source_root[0] ^= 1,
                6 => cp.context.profile = RawIndexProfile::CappedChain { failure_bits: 2 }, 7 => ts[offset].checkpoint.root[0] ^= 1,
                8 => { ts[offset].disclosures.pop(); }, 9 => ts[offset].disclosures[0].interval.start += 1 << target.height,
                10 => ts[0].disclosures = transcripts[record][offset].disclosures.clone(),
                11 => ts[offset].disclosures.swap(0, 1), 12 => ts[offset].disclosures[0].seed = cyclic,
                13 => ts[offset].disclosures[0].seed = alternate,
                14 => { let s = ts[offset].disclosures[0]; ts[offset].disclosures.push(s); },
                15 => ts.swap(0, 1), _ => { *raw.last_mut().unwrap() ^= 1; },
            } }
            if audit.advance(&raw, &ts, cp).is_err() {
                assert!(r >= at && r <= at + 1, "mode={mode} rejected={r} injected={at}"); rejected = true;
                let state = (audit.capped_construction_work(), audit.memory()); assert_eq!(audit.checkpoint(), Err(ProjectionError::Failed));
                assert_eq!(audit.advance(&fixtures[r].raw, &transcripts[r], cps[r]), Err(ProjectionError::Failed));
                assert_eq!((audit.capped_construction_work(), audit.memory()), state); break;
            }
        }
        assert!(rejected, "mutation={mode}");
    }
    // Replay accepts a different successful seed when the independently rebuilt
    // roots and every claimed checkpoint also change consistently.
    let mut producer = RawLogArchive::new(ctx, Mapper).unwrap(); let mut audit = RawStreamingCappedAudit::new(ctx, Mapper).unwrap(); let mut changed = false;
    for (r, f) in fixtures.iter().enumerate() {
        producer.append_capped(&f.raw, |i, a| if i == target { Some(alternate) } else { seed(i, a) }).unwrap();
        let cp = producer.checkpoint(r + 1).unwrap(); audit.advance(&f.raw, &producer.capped_transcript(r + 1).unwrap().0, cp).unwrap(); changed |= cp != cps[r];
        assert_eq!(verify_raw_history(ctx, cp, b"hot", &producer.prove_history(r + 1, b"hot").unwrap().0), Some(oracle::history(&fixtures[..=r], b"hot").as_slice()));
    }
    assert!(changed);
}

#[test]
fn raw_capped_interfaces_and_partial_record_failures_do_not_publish_or_resume() {
    let ctx = context(RawIndexProfile::CappedChain { failure_bits: 1 }); let bad = context(RawIndexProfile::CappedChain { failure_bits: 0 });
    assert!(RawLogArchive::new(bad, Mapper).is_err()); assert!(RawStreamingCappedAudit::new(bad, Mapper).is_err());
    assert_eq!(RawAuditReplica::new(ctx, Mapper).err(), Some(ProjectionError::IndexProfileMismatch));
    for profile in oracle::profiles().into_iter().chain([RawIndexProfile::Perfect { max_keys: 4, failure_bits: 1 }, RawIndexProfile::SetChain { failure_bits: 1 }]) {
        let old = context(profile); let mut archive = RawLogArchive::new(old, Mapper).unwrap(); let cp = archive.checkpoint(0).unwrap();
        assert_eq!(archive.append_capped(&fixture(0).raw, |_, _| panic!()), Err(ProjectionError::IndexProfileMismatch));
        assert_eq!(archive.capped_transcript(0), Err(ProjectionError::IndexProfileMismatch)); assert_eq!(archive.checkpoint(0).unwrap(), cp);
        assert!(RawStreamingCappedAudit::new(old, Mapper).is_err());
    }
    let mut archive = RawLogArchive::new(ctx, Mapper).unwrap(); let cp = archive.checkpoint(0).unwrap();
    assert_eq!(archive.append(&fixture(0).raw, |_| panic!()), Err(ProjectionError::IndexProfileMismatch));
    assert_eq!(archive.append_perfect(&fixture(0).raw, |_, _| panic!()), Err(ProjectionError::IndexProfileMismatch));
    assert_eq!(archive.transcript(0), Err(ProjectionError::IndexProfileMismatch)); assert_eq!(archive.perfect_transcript(0), Err(ProjectionError::IndexProfileMismatch));
    assert_eq!(archive.append_capped(&[255], seed), Err(ProjectionError::Mapping(MappingError::UnsupportedRecord)));
    assert_eq!(archive.checkpoint(0).unwrap(), cp); archive.append_capped(&fixture(0).raw, seed).unwrap();
    let mut audit = RawStreamingCappedAudit::new(ctx, Mapper).unwrap();
    assert!(audit.advance(&[255], &archive.capped_transcript(1).unwrap().0, archive.checkpoint(1).unwrap()).is_err());
    assert_eq!(audit.checkpoint(), Err(ProjectionError::Failed));
    for panic in [false, true] {
        let mut archive = RawLogArchive::new(ctx, Mapper).unwrap();
        // The first closed pair contains only marker Events and is Plain.
        // [2,4) is the first FullSet; its request occurs inside raw record 2.
        for r in 0..2 { archive.append_capped(&fixture(r).raw, seed).unwrap(); }
        let cp = archive.checkpoint(2).unwrap(); let proof = archive.prove_history(2, b"missing").unwrap().0;
        let old = archive.index_construction_hashes();
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| archive.append_capped(&fixture(2).raw, |_, _| {
            if panic { panic!("raw capped sampler interruption"); } None
        })));
        assert!(!matches!(result, Ok(Ok(_)))); assert_eq!(result.is_err(), panic);
        assert_eq!(archive.checkpoint(2), Err(ProjectionError::Failed));
        assert_eq!(archive.checkpoint(0), Err(ProjectionError::Failed));
        assert!(archive.prove_history(2, b"hot").is_err()); assert!(archive.prove_latest(2, b"hot").is_err());
        assert!(archive.prove_source(2, 0).is_err()); assert!(archive.prove_extension(0, 2).is_err());
        assert!(archive.capped_transcript(2).is_err()); assert!(archive.index_construction_hashes() > old);
        assert_eq!(verify_raw_history(ctx, cp, b"missing", &proof), Some(&[][..]));
        let state = (archive.capped_construction_work(), archive.memory());
        assert_eq!(archive.append_capped(&fixture(2).raw, seed), Err(ProjectionError::Failed)); assert_eq!((archive.capped_construction_work(), archive.memory()), state);
    }
}

#[test]
fn raw_capped_authentic_source_can_hide_labels_until_independent_semantic_replay() {
    let ctx = context(RawIndexProfile::CappedChain { failure_bits: 1 }); let mut forged = RawLogArchive::new(ctx, Mapper).unwrap();
    for position in 0..2 { forged.append_with(&fixture(position).raw, |index, mut event, work| {
        if event.key == oracle::key(b"hot") { event.key = oracle::key(b"fabricated"); } index.append_capped(event, &mut seed, work)
    }).unwrap(); }
    let cp = forged.checkpoint(2).unwrap(); let proof = forged.prove_latest(2, b"hot").unwrap().0;
    assert_eq!(verify_raw_latest(ctx, cp, b"hot", &proof), Some(None)); // unaudited, self-consistent omission
    assert_eq!(cp.source_root, oracle::source(&(0..2).map(fixture).collect::<Vec<_>>()));
    let mut audit = RawStreamingCappedAudit::new(ctx, Mapper).unwrap();
    audit.advance(&fixture(0).raw, &forged.capped_transcript(1).unwrap().0, forged.checkpoint(1).unwrap()).unwrap();
    assert!(audit.advance(&fixture(1).raw, &forged.capped_transcript(2).unwrap().0, cp).is_err()); assert_eq!(audit.checkpoint(), Err(ProjectionError::Failed));
}

fn answer_head(p: &mut CappedQueryProof) -> &mut SetChainLeaf {
    match &mut p.claim {
        CappedClaim::Recent(g) => &mut g.anchor.as_mut().unwrap().leaf,
        CappedClaim::Snapshot { head: HeadSnapshotProof::Present(h), .. } => &mut h.head,
        _ => panic!("present fixture"),
    }
}
#[test]
fn raw_capped_detached_endpoint_snapshot_record_and_extension_mutations_reject() {
    let ctx = context(RawIndexProfile::CappedChain { failure_bits: 128 }); let mut p = RawLogArchive::new(ctx, Mapper).unwrap();
    for r in 0..33 { p.append_capped(&fixture(r).raw, seed).unwrap(); }
    let cp = p.checkpoint(33).unwrap(); let history = p.prove_history(33, b"hot").unwrap().0;
    let latest = p.prove_latest(33, b"z\x07").unwrap().0; let mut rejected = 0;
    for change in 0..19 {
        let mut bad = history.clone(); let RawIndexHistoryProof::CappedChain(h) = &mut bad.index else { unreachable!() };
        match change {
            0 => bad.records[0].position += 1, 1 => bad.records[0].ordinal += 1, 2 => bad.records[0].leaf_input[0] ^= 1,
            3 => { bad.records.pop(); }, 4 => bad.records.push(bad.records[0].clone()), 5 => bad.records.reverse(),
            6 => h.values[0].record[0] ^= 1, 7 => h.values[0].position += 1, 8 => { h.values.pop(); },
            9 => answer_head(&mut h.query).chain[0] ^= 1, 10 => answer_head(&mut h.query).count += 1,
            11 => h.query.endpoint.chronology.root[0] ^= 1, 12 => h.query.endpoint.chronology.count += 1,
            13 => h.query.endpoint.distinct += 1, 14 => h.query.endpoint.stage_start += 1, 15 => h.query.endpoint.stage_distinct += 1,
            16 => h.query.endpoint.snapshot.cut += 1, 17 => h.query.endpoint.snapshot.distinct += 1,
            _ => h.query.endpoint.snapshot.hash[0] ^= 1,
        }
        let RawWireMessage::History(bad) = round_trip(RawWireMessage::History(bad)) else { unreachable!() };
        assert!(verify_raw_history(ctx, cp, b"hot", &bad).is_none(), "history={change}"); rejected += 1;
    }
    for change in 0..6 {
        let mut bad = latest.clone(); match change {
            0 => bad.record.as_mut().unwrap().position += 1, 1 => bad.record.as_mut().unwrap().ordinal += 1,
            2 => bad.record.as_mut().unwrap().leaf_input[0] ^= 1, 3 => bad.record = None,
            _ => { let RawIndexLatestProof::CappedChain(q) = &mut bad.index else { unreachable!() };
                if change == 4 { answer_head(q).event.key[0] ^= 1; } else { q.claim = CappedClaim::Recent(CappedGapProof { prefix: [0; 32], anchor: None, later: vec![] }); }
            }
        }
        let RawWireMessage::Latest(bad) = round_trip(RawWireMessage::Latest(bad)) else { unreachable!() };
        assert!(verify_raw_latest(ctx, cp, b"z\x07", &bad).is_none()); rejected += 1;
    }
    let old = p.checkpoint(3).unwrap(); let ext = p.prove_extension(3, 33).unwrap();
    for change in 0..9 { let mut bad = ext.clone(); let RawIndexExtensionProof::CappedChain(e) = &mut bad.index else { unreachable!() };
        match change {
            0 => bad.source[0][0] ^= 1, 1 => e.chronology.old_roots[0][0] ^= 1, 2 => e.chronology.suffix_roots[0][0] ^= 1,
            3 => { e.chronology.merge_branches.pop(); }, 4 => e.old.snapshot.hash[0] ^= 1, 5 => e.new.snapshot.hash[0] ^= 1,
            6 => e.old.stage_distinct += 1, 7 => e.new.distinct += 1,
            _ => { let branch = &mut e.chronology.merge_branches[0]; *branch = match branch {
                CappedBranch::FullSet(_) => CappedBranch::Plain,
                CappedBranch::Plain => CappedBranch::FullSet(PackedSetRoot { distinct: 2, seed: [0; 32], hash: [0; 32] }),
            }; }
        }
        let RawWireMessage::Extension(bad) = round_trip(RawWireMessage::Extension(bad)) else { unreachable!() };
        assert!(!verify_raw_extension(ctx, old, cp, &bad)); rejected += 1;
    }
    for profile in [RawIndexProfile::Persistent, RawIndexProfile::SetChain { failure_bits: 128 }, RawIndexProfile::CappedChain { failure_bits: 1 }] {
        assert!(verify_raw_history(context(profile), cp, b"hot", &history).is_none()); assert!(verify_raw_latest(context(profile), cp, b"z\x07", &latest).is_none());
    }
    assert_eq!(rejected, 34); eprintln!("raw capped detached: decoded semantic mutations={rejected} wrong_profiles=3");
}
