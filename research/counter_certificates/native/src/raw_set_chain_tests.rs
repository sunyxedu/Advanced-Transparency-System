use super::*;
use crate::*;
use crate::raw_test_oracle as oracle;
use crate::set_chain_oracle as chain_oracle;
use oracle::{Mapper, fixture, context, IndexOracle};
use std::collections::BTreeSet;
use ats_grouped_catalog_research::verify_source_inclusion;

fn seed(interval: Interval, attempt: usize) -> Option<Hash> { Some(chain_oracle::seed(interval, attempt)) }
fn round_trip(message: RawWireMessage) -> RawWireMessage {
    let bytes = encode_raw_message(&message).unwrap(); let result = decode_raw_message(&bytes).unwrap();
    assert_eq!(result, message); assert_eq!(encode_raw_message(&result).unwrap(), bytes); result
}
fn forms(gap: &SetGapProof, seen: &mut BTreeSet<usize>) {
    fn exclusion(proof: &SetChainExclusion, seen: &mut BTreeSet<usize>) {
        seen.insert(match proof { SetChainExclusion::Leaf(_) => 0, SetChainExclusion::Branch { owner: None, .. } => 1,
            SetChainExclusion::Branch { owner: Some(_), .. } => 2 });
    }
    seen.insert(if gap.anchor.is_some() { 4 } else { 3 });
    if let Some(anchor) = &gap.anchor { for step in &anchor.path { match &step.sibling {
        SetGapSibling::Earlier(_) => { seen.insert(5); }
        SetGapSibling::Later(p) => { seen.insert(6); exclusion(p, seen); }
    } } }
    for p in &gap.later { exclusion(p, seen); }
}

#[test]
fn raw_set_chain_original_records_wire_and_live_late_audits_match_literal_source_oracles() {
    let fixtures: Vec<_> = (0..33).map(fixture).collect();
    let labels: &[&[u8]] = &[b"hot", b"a", b"", &[255, 0], b"z\x07", b"missing"];
    let (mut boundaries, mut events, mut queries, mut suffixes, mut inclusions, mut extensions) = (0, 0, 0, 0, 0, 0);
    let mut seen = BTreeSet::new(); let mut doubles = 0;
    for failure_bits in [1, 128, 65535] {
        let ctx = context(RawIndexProfile::SetChain { failure_bits }); let expected = IndexOracle::new(ctx, &fixtures, false);
        let IndexOracle::SetChain { bound, leaves } = &expected else { unreachable!() };
        let schedule = SetChainSchedule::new(SetChainContext::new(oracle::binding(ctx)), failure_bits).unwrap();
        assert_eq!(schedule.context().binding(), *bound);
        let mut archive = RawLogArchive::new(ctx, Mapper).unwrap(); let mut audit = RawStreamingSetChainAudit::new(ctx, Mapper).unwrap();
        assert_eq!(archive.setup_work(), audit.setup_work()); assert_eq!(archive.setup_work().hashes(), 6);
        assert_eq!(archive.set_chain_transcript(0).unwrap(), (vec![], RawTranscriptWork::default()));
        let mut cps = vec![archive.checkpoint(0).unwrap()]; let mut transcripts = Vec::new(); let mut saved = Vec::new();
        assert_eq!(cps[0].index, expected.checkpoint(0)); assert_eq!(audit.checkpoint().unwrap(), cps[0]); boundaries += 1;
        for (position, f) in fixtures.iter().enumerate() {
            let start = archive.event_len(); let old_hashes = archive.index_construction_hashes(); let old_audit = audit.index_construction_hashes();
            let work = archive.append_set_chain(&f.raw, seed).unwrap(); let cp = archive.checkpoint(position + 1).unwrap();
            assert_eq!((work.events, work.mapper_output_labels, work.distinct_labels), (f.labels.len() + 1, f.duplicates, f.labels.len()));
            assert_eq!(work.label_bytes, f.label_bytes); assert_eq!(work.source_leaf_hash_bytes, 2 * (f.raw.len() + 1));
            assert_eq!(work.retained_record_bytes, f.raw.len()); assert_eq!(work.index_hashes, archive.index_construction_hashes() - old_hashes);
            let limit: u128 = (start + 1..=cp.index.count).map(|n| schedule.producer_step_limit(n)).sum();
            assert_eq!(work.set_chain_service_bound, limit); assert!(work.set_chain_service_steps as u128 <= limit);
            assert_eq!(work.set_chain_event_checks, 3 * work.events);
            assert_eq!(work.compact_service_steps + work.perfect_service_steps + work.persistent_branch_reads, 0);
            let (transcript, tw) = archive.set_chain_transcript(position + 1).unwrap(); assert_eq!(transcript.len(), work.events);
            assert_eq!(tw.height_visits + tw.checkpoint_rehashes, 0); assert_eq!(tw.seed_reads, transcript.iter().map(|e| e.disclosures.len()).sum());
            let RawWireMessage::SetChainTranscript(decoded) = round_trip(RawWireMessage::SetChainTranscript(transcript.clone())) else { unreachable!() };
            for (offset, entry) in decoded.iter().enumerate() {
                let tick = start + offset + 1; assert_eq!(entry.checkpoint, expected.checkpoint(tick)); events += 1;
                // Literal release geometry, independent of production bit dispatch.
                let mut releases = Vec::new();
                for height in 1..=tick.ilog2() {
                    let size = 1 << height; let delay = if height == 1 { 1 } else { 3 * size / 4 };
                    if let Some(end) = tick.checked_sub(delay) { if end >= size && end % size == 0 {
                        let interval = Interval { start: end - size, height }; let node = chain_oracle::Node::build(*bound, leaves, interval);
                        releases.push(SetChainSeed { interval, seed: node.set.unwrap().root().seed });
                    } }
                }
                assert_eq!(entry.disclosures, releases); doubles += usize::from(releases.len() == 2);
            }
            let (actual, aw) = audit.advance(&f.raw, &decoded, cp).unwrap(); assert_eq!(actual, cp);
            assert_eq!(aw.projection.source_leaf_hash_bytes + aw.source.leaf_hash_bytes, work.source_leaf_hash_bytes);
            assert_eq!(aw.projection.events, work.events); assert_eq!(aw.disclosures, tw.seed_reads);
            assert_eq!(aw.index.index_hashes, audit.index_construction_hashes() - old_audit);
            assert_eq!(aw.index.set_chain_service_bound, (start + 1..=cp.index.count).map(|n| schedule.audit_step_limit(n)).sum::<u128>());
            assert!(aw.index.set_chain_service_steps as u128 <= aw.index.set_chain_service_bound);
            assert_eq!(aw.source_run_allocations, work.events); assert_eq!(aw.index.set_chain_event_checks, 2 * work.events);
            assert_eq!(cp.source_root, oracle::source(&fixtures[..=position])); assert_eq!(cp.digest(), oracle::checkpoint_digest(cp));
            assert_eq!(cp.index, expected.checkpoint(cp.index.count)); cps.push(cp); transcripts.push(transcript); boundaries += 1;
            if [1, 4, 8, 16, 32].contains(&position) {
                saved.push((position + 1, archive.prove_history(position + 1, b"hot").unwrap().0, archive.prove_latest(position + 1, b"a").unwrap().0));
            }
            let m = archive.memory(); let a = audit.memory(); assert_eq!(m.record_payloads, fixtures[..=position].iter().map(|f| f.raw.len()).sum::<usize>());
            assert_eq!(a.source_peaks, (position + 1).count_ones() as usize);
            assert_eq!((a.index.audit.publication.records, a.index.audit.publication.tails, a.index.audit.live_runs), (0, 0, 0));
            assert!(a.index.control.pending_jobs <= a.index.control.height_rows);
        }
        let mut late = RawStreamingSetChainAudit::new(ctx, Mapper).unwrap();
        for count in 0..=fixtures.len() {
            let cp = cps[count]; assert_eq!(archive.checkpoint(count).unwrap(), cp);
            if count > 0 { let t = archive.set_chain_transcript(count).unwrap().0; assert_eq!(t, transcripts[count - 1]);
                late.advance(&fixtures[count - 1].raw, &t, cp).unwrap(); }
            for &label in labels {
                let answer = oracle::history(&fixtures[..count], label); let (history, hw) = archive.prove_history(count, label).unwrap();
                let RawIndexHistoryProof::SetChain(p) = &history.index else { unreachable!() }; forms(&p.gap, &mut seen);
                let values: Vec<_> = leaves[..cp.index.count].iter().filter(|leaf| leaf.event.key == oracle::key(label))
                    .map(|leaf| Occurrence { position: leaf.position, record: leaf.event.record }).collect(); assert_eq!(p.values, values);
                let RawWireMessage::History(history) = round_trip(RawWireMessage::History(history)) else { unreachable!() };
                assert_eq!(verify_raw_history(ctx, cp, label, &history), Some(answer.as_slice()));
                assert_eq!(hw.metadata_lookups, answer.len()); assert_eq!(hw.returned_bytes, answer.iter().map(|r| r.leaf_input.len()).sum::<usize>());
                let (latest, lw) = archive.prove_latest(count, label).unwrap();
                let RawWireMessage::Latest(latest) = round_trip(RawWireMessage::Latest(latest)) else { unreachable!() };
                assert_eq!(verify_raw_latest(ctx, cp, label, &latest), Some(answer.last()));
                let RawIndexQueryWork::SetChain(lw) = lw.index else { unreachable!() }; assert_eq!(lw.output_records, 0); queries += 1;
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
        assert_eq!(late.set_chain_construction_work(), audit.set_chain_construction_work()); assert_eq!(late.memory(), audit.memory());
        for (count, history, latest) in saved {
            assert_eq!(archive.prove_history(count, b"hot").unwrap().0, history); assert_eq!(archive.prove_latest(count, b"a").unwrap().0, latest);
        }
    }
    assert_eq!(seen, BTreeSet::from([0, 1, 2, 3, 4, 5, 6])); assert!(doubles > 0);
    assert_eq!((boundaries, events, queries, suffixes, inclusions, extensions), (102, 585, 612, 2448, 1683, 297));
    println!("raw set-chain: boundaries={boundaries}, events={events}, history/latest={queries}, suffixes={suffixes}, source={inclusions}, extensions={extensions}, double_disclosures={doubles}");
}

#[test]
fn raw_set_chain_replay_rejects_source_profile_and_zero_one_two_disclosure_mutations() {
    let fixtures: Vec<_> = (0..17).map(fixture).collect(); let ctx = context(RawIndexProfile::SetChain { failure_bits: 1 });
    let mut archive = RawLogArchive::new(ctx, Mapper).unwrap(); let mut cps = Vec::new(); let mut transcripts = Vec::new();
    for f in &fixtures { archive.append_set_chain(&f.raw, seed).unwrap(); cps.push(archive.checkpoint(archive.len()).unwrap()); transcripts.push(archive.set_chain_transcript(archive.len()).unwrap().0); }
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
        let at = if mode == 10 { 0 } else { record }; let mut audit = RawStreamingSetChainAudit::new(ctx, Mapper).unwrap(); let mut rejected = false;
        for r in 0..fixtures.len() {
            let mut cp = cps[r]; let mut ts = transcripts[r].clone(); let mut raw = fixtures[r].raw.clone();
            if r == at { match mode {
                0 => { ts.pop(); }, 1 => ts.push(ts[0].clone()), 2 => ts[offset].checkpoint.count += 1,
                3 => cp.index.count += 1, 4 => cp.source_count += 1, 5 => cp.source_root[0] ^= 1,
                6 => cp.context.profile = RawIndexProfile::SetChain { failure_bits: 2 }, 7 => ts[offset].checkpoint.root[0] ^= 1,
                8 => { ts[offset].disclosures.pop(); }, 9 => ts[offset].disclosures[0].interval.start += 1 << target.height,
                10 => ts[0].disclosures = transcripts[record][offset].disclosures.clone(),
                11 => ts[offset].disclosures.swap(0, 1), 12 => ts[offset].disclosures[0].seed = cyclic,
                13 => ts[offset].disclosures[0].seed = alternate,
                14 => { let s = ts[offset].disclosures[0]; ts[offset].disclosures.push(s); },
                15 => ts.swap(0, 1), _ => { *raw.last_mut().unwrap() ^= 1; },
            } }
            if audit.advance(&raw, &ts, cp).is_err() {
                assert!(r >= at && r <= at + 1, "mode={mode} rejected={r} injected={at}"); rejected = true;
                let state = (audit.set_chain_construction_work(), audit.memory()); assert_eq!(audit.checkpoint(), Err(ProjectionError::Failed));
                assert_eq!(audit.advance(&fixtures[r].raw, &transcripts[r], cps[r]), Err(ProjectionError::Failed));
                assert_eq!((audit.set_chain_construction_work(), audit.memory()), state); break;
            }
        }
        assert!(rejected, "mutation={mode}");
    }
    // Replay accepts a different successful seed when the independently rebuilt
    // roots and every claimed checkpoint also change consistently.
    let mut producer = RawLogArchive::new(ctx, Mapper).unwrap(); let mut audit = RawStreamingSetChainAudit::new(ctx, Mapper).unwrap(); let mut changed = false;
    for (r, f) in fixtures.iter().enumerate() {
        producer.append_set_chain(&f.raw, |i, a| if i == target { Some(alternate) } else { seed(i, a) }).unwrap();
        let cp = producer.checkpoint(r + 1).unwrap(); audit.advance(&f.raw, &producer.set_chain_transcript(r + 1).unwrap().0, cp).unwrap(); changed |= cp != cps[r];
        assert_eq!(verify_raw_history(ctx, cp, b"hot", &producer.prove_history(r + 1, b"hot").unwrap().0), Some(oracle::history(&fixtures[..=r], b"hot").as_slice()));
    }
    assert!(changed);
}

#[test]
fn raw_set_chain_interfaces_and_partial_record_failures_do_not_publish_or_resume() {
    let ctx = context(RawIndexProfile::SetChain { failure_bits: 1 }); let bad = context(RawIndexProfile::SetChain { failure_bits: 0 });
    assert!(RawLogArchive::new(bad, Mapper).is_err()); assert!(RawStreamingSetChainAudit::new(bad, Mapper).is_err());
    assert_eq!(RawAuditReplica::new(ctx, Mapper).err(), Some(ProjectionError::IndexProfileMismatch));
    for profile in oracle::profiles().into_iter().chain([RawIndexProfile::Perfect { max_keys: 4, failure_bits: 1 }]) {
        let old = context(profile); let mut archive = RawLogArchive::new(old, Mapper).unwrap(); let cp = archive.checkpoint(0).unwrap();
        assert_eq!(archive.append_set_chain(&fixture(0).raw, |_, _| panic!()), Err(ProjectionError::IndexProfileMismatch));
        assert_eq!(archive.set_chain_transcript(0), Err(ProjectionError::IndexProfileMismatch)); assert_eq!(archive.checkpoint(0).unwrap(), cp);
        assert!(RawStreamingSetChainAudit::new(old, Mapper).is_err());
    }
    let mut archive = RawLogArchive::new(ctx, Mapper).unwrap(); let cp = archive.checkpoint(0).unwrap();
    assert_eq!(archive.append(&fixture(0).raw, |_| panic!()), Err(ProjectionError::IndexProfileMismatch));
    assert_eq!(archive.append_perfect(&fixture(0).raw, |_, _| panic!()), Err(ProjectionError::IndexProfileMismatch));
    assert_eq!(archive.transcript(0), Err(ProjectionError::IndexProfileMismatch)); assert_eq!(archive.perfect_transcript(0), Err(ProjectionError::IndexProfileMismatch));
    assert_eq!(archive.append_set_chain(&[255], seed), Err(ProjectionError::Mapping(MappingError::UnsupportedRecord)));
    assert_eq!(archive.checkpoint(0).unwrap(), cp); archive.append_set_chain(&fixture(0).raw, seed).unwrap();
    let mut audit = RawStreamingSetChainAudit::new(ctx, Mapper).unwrap();
    assert!(audit.advance(&[255], &archive.set_chain_transcript(1).unwrap().0, archive.checkpoint(1).unwrap()).is_err());
    assert_eq!(audit.checkpoint(), Err(ProjectionError::Failed));
    for panic in [false, true] {
        let mut archive = RawLogArchive::new(ctx, Mapper).unwrap(); archive.append_set_chain(&fixture(0).raw, seed).unwrap();
        let cp = archive.checkpoint(1).unwrap(); let proof = archive.prove_history(1, b"missing").unwrap().0;
        let old = archive.index_construction_hashes();
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| archive.append_set_chain(&fixture(1).raw, |_, _| {
            if panic { panic!("raw set-chain sampler interruption"); } None
        })));
        assert!(!matches!(result, Ok(Ok(_)))); assert_eq!(result.is_err(), panic);
        assert_eq!(archive.checkpoint(1), Err(ProjectionError::Failed)); assert!(archive.index_construction_hashes() > old);
        assert_eq!(verify_raw_history(ctx, cp, b"missing", &proof), Some(&[][..]));
        let state = (archive.set_chain_construction_work(), archive.memory());
        assert_eq!(archive.append_set_chain(&fixture(1).raw, seed), Err(ProjectionError::Failed)); assert_eq!((archive.set_chain_construction_work(), archive.memory()), state);
    }
}

#[test]
fn raw_set_chain_authentic_source_can_hide_labels_until_independent_semantic_replay() {
    let ctx = context(RawIndexProfile::SetChain { failure_bits: 1 }); let mut forged = RawLogArchive::new(ctx, Mapper).unwrap();
    for position in 0..2 { forged.append_with(&fixture(position).raw, |index, mut event, work| {
        if event.key == oracle::key(b"hot") { event.key = oracle::key(b"fabricated"); } index.append_set_chain(event, &mut seed, work)
    }).unwrap(); }
    let cp = forged.checkpoint(2).unwrap(); let proof = forged.prove_latest(2, b"hot").unwrap().0;
    assert_eq!(verify_raw_latest(ctx, cp, b"hot", &proof), Some(None)); // unaudited, self-consistent omission
    assert_eq!(cp.source_root, oracle::source(&(0..2).map(fixture).collect::<Vec<_>>()));
    let mut audit = RawStreamingSetChainAudit::new(ctx, Mapper).unwrap();
    audit.advance(&fixture(0).raw, &forged.set_chain_transcript(1).unwrap().0, forged.checkpoint(1).unwrap()).unwrap();
    assert!(audit.advance(&fixture(1).raw, &forged.set_chain_transcript(2).unwrap().0, cp).is_err()); assert_eq!(audit.checkpoint(), Err(ProjectionError::Failed));
}

#[test]
fn raw_set_chain_detached_record_chain_and_extension_mutations_reject_after_wire_roundtrip() {
    let ctx = context(RawIndexProfile::SetChain { failure_bits: 128 }); let mut archive = RawLogArchive::new(ctx, Mapper).unwrap();
    for r in 0..17 { archive.append_set_chain(&fixture(r).raw, seed).unwrap(); }
    let cp = archive.checkpoint(17).unwrap(); let history = archive.prove_history(17, b"hot").unwrap().0; let latest = archive.prove_latest(17, b"hot").unwrap().0;
    for change in 0..11 {
        let mut bad = history.clone(); let RawIndexHistoryProof::SetChain(p) = &mut bad.index else { unreachable!() };
        match change {
            0 => bad.records[0].position += 1, 1 => bad.records[0].ordinal += 1, 2 => bad.records[0].leaf_input[0] ^= 1,
            3 => { bad.records.pop(); }, 4 => bad.records.push(bad.records[0].clone()), 5 => bad.records.reverse(),
            6 => p.values[0].record[0] ^= 1, 7 => p.values[0].position += 1, 8 => { p.values.pop(); },
            9 => p.gap.anchor.as_mut().unwrap().leaf.chain[0] ^= 1, _ => p.gap.anchor.as_mut().unwrap().leaf.count += 1,
        }
        let RawWireMessage::History(decoded) = round_trip(RawWireMessage::History(bad)) else { unreachable!() };
        assert!(verify_raw_history(ctx, cp, b"hot", &decoded).is_none(), "history mutation={change}");
    }
    for change in 0..5 {
        let mut bad = latest.clone(); match change {
            0 => bad.record.as_mut().unwrap().position += 1, 1 => bad.record.as_mut().unwrap().ordinal += 1,
            2 => bad.record.as_mut().unwrap().leaf_input[0] ^= 1, 3 => bad.record = None,
            _ => { let RawIndexLatestProof::SetChain(gap) = &mut bad.index else { unreachable!() }; gap.anchor = None; }
        }
        let RawWireMessage::Latest(decoded) = round_trip(RawWireMessage::Latest(bad)) else { unreachable!() }; assert!(verify_raw_latest(ctx, cp, b"hot", &decoded).is_none());
    }
    let old = archive.checkpoint(3).unwrap(); let extension = archive.prove_extension(3, 17).unwrap();
    for change in 0..4 { let mut bad = extension.clone(); let RawIndexExtensionProof::SetChain(p) = &mut bad.index else { unreachable!() };
        match change { 0 => bad.source[0][0] ^= 1, 1 => p.old_roots[0][0] ^= 1, 2 => p.suffix_roots[0][0] ^= 1, _ => { p.merge_sets.pop(); } }
        let RawWireMessage::Extension(decoded) = round_trip(RawWireMessage::Extension(bad)) else { unreachable!() }; assert!(!verify_raw_extension(ctx, old, cp, &decoded));
    }
    for profile in [RawIndexProfile::Persistent, RawIndexProfile::SetChain { failure_bits: 1 }, RawIndexProfile::Perfect { max_keys: 4, failure_bits: 128 }] {
        assert!(verify_raw_history(context(profile), cp, b"hot", &history).is_none()); assert!(verify_raw_latest(context(profile), cp, b"hot", &latest).is_none());
    }
}
