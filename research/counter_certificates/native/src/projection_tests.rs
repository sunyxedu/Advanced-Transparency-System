use super::*;
use std::collections::BTreeSet;
use ats_grouped_catalog_research::verify_source_inclusion;

#[derive(Clone, Copy)]
struct Mapper;
impl ProjectionMapper for Mapper {
    fn id(&self) -> Hash { [73; 32] }
    fn labels(&self, input: &[u8]) -> Result<Vec<Vec<u8>>, MappingError> {
        let (&count, mut remaining) = input.split_first().ok_or(MappingError::MalformedRecord)?;
        if count == 255 { return Err(MappingError::UnsupportedRecord); }
        let mut labels = Vec::new();
        for _ in 0..count {
            let (&length, tail) = remaining.split_first().ok_or(MappingError::MalformedRecord)?;
            if tail.len() < length as usize { return Err(MappingError::MalformedRecord); }
            labels.push(tail[..length as usize].to_vec());
            remaining = &tail[length as usize..];
        }
        Ok(labels)
    }
}
fn context(base_height: u32) -> ProjectionContext {
    ProjectionContext { source_id: [91; 32], source_format: [27; 32], mapper_id: Mapper.id(), base_height }
}
fn seed(interval: Interval, collide: bool) -> BucketSeed {
    if collide { return BucketSeed { coefficients: [0; 4], offset: 0 }; }
    let mut bytes = [0u8; 80];
    for part in 0..5 {
        let hash = Sha256::digest(format!("projection/{}/{}/{part}", interval.start, interval.height).as_bytes());
        bytes[16 * part..16 * (part + 1)].copy_from_slice(&hash[..16]);
    }
    BucketSeed::decode(bytes)
}
struct Fixture { raw: Vec<u8>, labels: BTreeSet<Vec<u8>> }
fn fixture(position: usize) -> Fixture {
    let labels = match position % 7 {
        0 => vec![],
        1 => vec![b"hot".to_vec(); 5],
        2 => vec![b"a".to_vec(), b"hot".to_vec(), b"a".to_vec()],
        3 => vec![vec![], vec![0xff, 0], b"hot".to_vec()],
        4 => (0..24u8).map(|i| vec![b'z', i]).collect(),
        5 => vec![b"a".to_vec(); 9],
        _ => vec![b"hot".to_vec(), vec![0xff, 0]],
    };
    let mut raw = vec![labels.len() as u8];
    for label in &labels { raw.push(label.len() as u8); raw.extend(label); }
    // Same raw source record can recur. The source position still differs.
    raw.extend([0, 255, (position % 14) as u8, 0]);
    Fixture { raw, labels: labels.into_iter().collect() }
}
fn source_root(raw: &[Fixture]) -> Hash {
    if raw.is_empty() { return Sha256::digest([]).into(); }
    if raw.len() == 1 {
        let mut input = vec![0]; input.extend(&raw[0].raw);
        return Sha256::digest(input).into();
    }
    let split = 1usize << (raw.len() - 1).ilog2();
    let mut input = vec![1];
    input.extend(source_root(&raw[..split]));
    input.extend(source_root(&raw[split..]));
    Sha256::digest(input).into()
}
// Separate codec oracle: literal byte encodings, not the adapter's preparation
// routine or projected_event helper. Fixtures carry their independently known
// label sets; expected answers do not call the production mapper.
fn oracle_key(label: &[u8]) -> Hash {
    let mut bytes = b"ats-counter/projection-key/v1\0".to_vec();
    bytes.extend(Mapper.id()); bytes.extend((label.len() as u64).to_be_bytes()); bytes.extend(label);
    Sha256::digest(bytes).into()
}
fn oracle_events(ctx: ProjectionContext, position: usize, fixture: &Fixture) -> Vec<Event> {
    let mut keys: Vec<_> = fixture.labels.iter().map(|label| oracle_key(label)).collect();
    keys.sort_unstable();
    let marker: Hash = Sha256::digest(b"ats-counter/projection-record-key/v1\0").into();
    std::iter::once((0, marker, keys.len())).chain(keys.iter().enumerate().map(|(ordinal, &key)| (1, key, ordinal)))
        .map(|(tag, key, auxiliary)| {
            let mut bytes = b"ats-counter/projection-event/v1\0".to_vec();
            bytes.extend(ctx.index_context().unwrap().binding()); bytes.push(tag); bytes.extend(key);
            bytes.extend((position as u64).to_be_bytes()); bytes.extend((auxiliary as u64).to_be_bytes());
            let mut raw = vec![0]; raw.extend(&fixture.raw); bytes.extend(Sha256::digest(raw));
            Event { key, record: Sha256::digest(bytes).into() }
        }).collect()
}

#[test]
fn raw_projection_matches_independent_source_and_original_prefix_oracles() {
    for base in [0, 2, 5] {
        for collide in [false, true] {
            let ctx = context(base);
            let mut archive = ProjectionArchive::new(ctx, Mapper).unwrap();
            let fixtures: Vec<_> = (0..65).map(fixture).collect();
            let mut checkpoints = vec![archive.checkpoint(0).unwrap()];
            let mut transcripts = vec![archive.transcript(0).unwrap()];
            let mut index_memories = vec![archive.index.memory()];
            let mut all_events = Vec::new();
            let mut released = 0;
            let mut bytes = 0;
            for (position, fixture) in fixtures.iter().enumerate() {
                let work = archive.append(&fixture.raw, |interval| seed(interval, collide)).unwrap();
                all_events.extend(oracle_events(ctx, position, fixture));
                bytes += fixture.raw.len();
                assert_eq!(work.source_leaf_hash_bytes, 2 * (fixture.raw.len() + 1));
                assert_eq!(work.distinct_labels, fixture.labels.len());
                assert_eq!(work.events, 1 + fixture.labels.len());
                assert_eq!(work.storage.items, work.events + 2);
                assert_eq!(work.source_retained_nodes, 1 + (position + 1).trailing_zeros() as usize);
                assert_eq!(work.source_root_fold_hashes, (position + 1).count_ones() as usize - 1);
                assert!(work.event_steps as u128 <= work.event_steps_bound);
                assert!(work.index_hashes <= work.events + work.event_steps + 3 * work.event_height_visits + work.events);
                let cp = archive.checkpoint(position + 1).unwrap();
                assert_eq!(cp.index.count, all_events.len());
                assert_eq!(cp.source_root, source_root(&fixtures[..=position]));
                assert_eq!(archive.memory().record_payloads, bytes);
                checkpoints.push(cp);
                index_memories.push(archive.index.memory());
                let transcript = archive.transcript(position + 1).unwrap();
                assert_eq!(transcript.len(), work.events);
                released += transcript.iter().map(|event| event.seeds.len()).sum::<usize>();
                assert!(released < cp.index.count);
                transcripts.push(transcript);
            }
            let mut replay = ProjectionReplay::new(ctx, Mapper).unwrap();
            let mut replica = ProjectionAuditReplica::new(ctx, Mapper).unwrap();
            assert_eq!(replay.checkpoint().unwrap(), checkpoints[0]);
            assert_eq!(replica.checkpoint().unwrap(), checkpoints[0]);
            for count in 0..=fixtures.len() {
                assert_eq!(archive.checkpoint(count).unwrap(), checkpoints[count]);
                assert_eq!(archive.transcript(count).unwrap(), transcripts[count]);
                if count != 0 {
                    assert_eq!(replay.advance(&fixtures[count - 1].raw, &transcripts[count], checkpoints[count]).unwrap(), checkpoints[count]);
                    let (computed, audit) = replica.advance(&fixtures[count - 1].raw, &transcripts[count], checkpoints[count]).unwrap();
                    assert_eq!(computed, checkpoints[count]);
                    assert_eq!(audit.events, transcripts[count].len());
                    assert_eq!(audit.source_leaf_hash_bytes, 2 * (fixtures[count - 1].raw.len() + 1));
                    assert_eq!(audit.retained_record_bytes, 0);
                    assert_eq!(audit.storage, SegmentWork::default());
                    let height = computed.index.count.ilog2() as usize + 1;
                    assert!(audit.event_steps as u128 <= audit.event_steps_bound);
                    assert!(audit.event_steps_bound <= audit.events as u128 * (((2 * crate::INTERVAL_STEP_FACTOR) as u128) << base) * height as u128);
                    assert!(audit.seed_transcript_height_visits <= audit.events * (height - 1));
                    assert_eq!(audit.seed_transcript_reads, transcripts[count].iter().map(|entry| entry.seeds.len()).sum());
                    assert_eq!(replica.index_memory(), index_memories[count]);
                    for &position in &[0, count / 2, count - 1] {
                        let proof = archive.prove_source(count, position).unwrap();
                        assert!(verify_source_inclusion(&checkpoints[count].source(), position,
                            &source_leaf_digest(&fixtures[position].raw), &proof.hashes));
                    }
                }
                for label in [b"hot".as_slice(), b"a", b"", &[0xff, 0], &[b'z', 13], b"missing"] {
                    let expected: Vec<_> = fixtures[..count].iter().enumerate().filter(|(_, fixture)| fixture.labels.contains(label)).collect();
                    let (proof, work) = archive.prove_history(count, label).unwrap();
                    let actual = verify_projection_history(ctx, checkpoints[count], label, &proof).unwrap();
                    assert_eq!(actual.len(), expected.len());
                    assert_eq!(work.metadata_lookups, expected.len());
                    assert!(work.extraction_directory_bits <= 256);
                    assert!(work.index.searched_position_entries <= checkpoints[count].index.count);
                    for (raw, &(position, fixture)) in actual.iter().zip(&expected) {
                        assert_eq!(raw.position, position); assert_eq!(raw.leaf_input, fixture.raw);
                    }
                    let (latest, _) = archive.prove_latest(count, label).unwrap();
                    let verified = verify_projection_latest(ctx, checkpoints[count], label, &latest).unwrap();
                    assert_eq!(verified.map(|raw| (raw.position, &raw.leaf_input)), expected.last().map(|&(position, fixture)| (position, &fixture.raw)));
                    for start in [0, count / 2, count, count + 1] {
                        let absent = start <= count && expected.last().is_none_or(|&(position, _)| position < start);
                        assert_eq!(verify_projection_suffix_absence(ctx, checkpoints[count], label, start, &latest), absent);
                        assert_eq!(archive.prove_suffix_absence(count, label, start).is_ok(), absent);
                    }
                }
                for old in [0, count / 2, count] {
                    let proof = archive.prove_extension(old, count).unwrap();
                    assert!(verify_projection_extension(ctx, checkpoints[old], checkpoints[count], &proof));
                    let mut extra = proof.clone(); extra.source.push([0; 32]);
                    assert!(!verify_projection_extension(ctx, checkpoints[old], checkpoints[count], &extra));
                }
                // Every mapped event at selected original boundaries, including
                // marker events for zero-label source records, has the exact codec.
                if [1, 7, 17, 65].contains(&count) {
                    let index = checkpoints[count].index;
                    for position in 0..index.count {
                        let proof = archive.index.prove_source(index.count, position).unwrap();
                        assert_eq!(crate::verify_scheduled_source(ctx.index_context().unwrap(), index, position, &proof), Some(all_events[position]));
                    }
                }
            }
        }
    }
}

#[test]
fn raw_history_latest_and_source_thresholds_reject_splicing_and_omission() {
    let ctx = context(2);
    let mut archive = ProjectionArchive::new(ctx, Mapper).unwrap();
    for i in 0..29 { archive.append(&fixture(i).raw, |interval| seed(interval, false)).unwrap(); }
    let cp = archive.checkpoint(22).unwrap();
    let (history, _) = archive.prove_history(22, b"hot").unwrap();
    assert!(history.records.len() > 2);
    let mut variants = Vec::new();
    let mut bad = history.clone(); bad.records.remove(0); variants.push(bad);
    let mut bad = history.clone(); bad.records.push(history.records[0].clone()); variants.push(bad);
    let mut bad = history.clone(); bad.records.reverse(); variants.push(bad);
    let mut bad = history.clone(); bad.records[0].leaf_input.push(71); variants.push(bad);
    let mut bad = history.clone(); bad.records[0].position += 1; variants.push(bad);
    let mut bad = history.clone(); bad.records[0].position = cp.source_count; variants.push(bad);
    let mut bad = history.clone(); bad.records[0].ordinal += 1; variants.push(bad);
    for bad in &variants { assert!(verify_projection_history(ctx, cp, b"hot", bad).is_none()); }
    assert!(verify_projection_history(ctx, cp, b"a", &history).is_none());
    for wrong in [ProjectionContext { source_id: [0; 32], ..ctx }, ProjectionContext { source_format: [0; 32], ..ctx },
        ProjectionContext { mapper_id: [0; 32], ..ctx }, ProjectionContext { base_height: 3, ..ctx }] {
        assert!(verify_projection_history(wrong, cp, b"hot", &history).is_none());
        let mut forged = cp; forged.context = wrong;
        assert!(verify_projection_history(wrong, forged, b"hot", &history).is_none());
        assert_ne!(cp.digest(), forged.digest());
    }
    let (latest, _) = archive.prove_latest(22, b"hot").unwrap();
    let last_source = latest.record.as_ref().unwrap().position;
    let last_event = latest.events.latest.as_ref().unwrap().position;
    assert!(last_event > cp.source_count);
    assert!(verify_projection_suffix_absence(ctx, cp, b"hot", last_source + 1, &latest));
    assert!(!verify_projection_suffix_absence(ctx, cp, b"hot", last_source, &latest));
    let mut bad = latest.clone(); bad.record = Some(history.records[0].clone());
    assert!(verify_projection_latest(ctx, cp, b"hot", &bad).is_none());
    let mut bad = latest.clone(); bad.record = None;
    assert!(verify_projection_latest(ctx, cp, b"hot", &bad).is_none());
    let mut bad = latest.clone(); bad.events.latest = None;
    assert!(verify_projection_latest(ctx, cp, b"hot", &bad).is_none());
    let equal = archive.prove_extension(22, 22).unwrap();
    let mut enlarged = cp; enlarged.index = archive.checkpoint(23).unwrap().index;
    assert!(!verify_projection_extension(ctx, cp, enlarged, &equal));
    let extension = archive.prove_extension(7, 22).unwrap();
    let mut wrong_source = cp; wrong_source.source_root[0] ^= 1;
    assert!(!verify_projection_extension(ctx, archive.checkpoint(7).unwrap(), wrong_source, &extension));
    let mut bad = extension; bad.index.suffix_roots.push([0; 32]);
    assert!(!verify_projection_extension(ctx, archive.checkpoint(7).unwrap(), cp, &bad));
    assert!(archive.prove_extension(22, 7).is_err());
    assert!(archive.checkpoint(30).is_err());
}

#[test]
fn replay_binds_raw_mapping_source_roots_and_exact_event_transcripts() {
    let ctx = context(5); // All intervals here bind release seeds immediately.
    let mut archive = ProjectionArchive::new(ctx, Mapper).unwrap();
    let raw = fixture(4).raw; // Many labels; one raw record, 25 mapped events.
    archive.append(&raw, |interval| seed(interval, false)).unwrap();
    let cp = archive.checkpoint(1).unwrap();
    let transcript = archive.transcript(1).unwrap();
    let mut variants = Vec::new();
    let mut short = transcript.clone(); short.pop(); variants.push((raw.clone(), short, cp));
    let mut extra = transcript.clone(); extra.push(transcript[0].clone()); variants.push((raw.clone(), extra, cp));
    let mut reordered = transcript.clone(); reordered.swap(0, 1); variants.push((raw.clone(), reordered, cp));
    let mut seed_changed = transcript.clone(); seed_changed.iter_mut().find(|entry| !entry.seeds.is_empty()).unwrap().seeds[0].offset ^= 1;
    variants.push((raw.clone(), seed_changed, cp));
    let mut root_changed = transcript.clone(); root_changed[0].checkpoint.root[0] ^= 1;
    variants.push((raw.clone(), root_changed, cp));
    let mut bytes_changed = raw.clone(); bytes_changed.push(1); variants.push((bytes_changed, transcript.clone(), cp));
    let mut root_changed = cp; root_changed.source_root[0] ^= 1; variants.push((raw.clone(), transcript.clone(), root_changed));
    let mut count_changed = cp; count_changed.source_count += 1; variants.push((raw.clone(), transcript.clone(), count_changed));
    let mut partial = cp; partial.index = transcript[0].checkpoint; variants.push((raw.clone(), transcript[..1].to_vec(), partial));
    variants.push((fixture(0).raw, transcript.clone(), cp));
    variants.push((vec![], transcript.clone(), cp));
    for (input, transcript, claimed) in variants {
        let mut replay = ProjectionReplay::new(ctx, Mapper).unwrap();
        assert!(replay.advance(&input, &transcript, claimed).is_err());
        assert_eq!(replay.checkpoint(), Err(ProjectionError::Failed));
        assert_eq!(replay.advance(&raw, &[], cp), Err(ProjectionError::Failed));
        let mut replica = ProjectionAuditReplica::new(ctx, Mapper).unwrap();
        assert!(replica.advance(&input, &transcript, claimed).is_err());
        assert_eq!(replica.checkpoint(), Err(ProjectionError::Failed));
        assert_eq!(replica.advance(&raw, &[], cp), Err(ProjectionError::Failed));
    }
    // Proof checking alone cannot bind an arbitrary source root to the index.
    // The explicit semantic-audit premise is observable, not hidden by the API.
    let (proof, _) = archive.prove_history(1, &[b'z', 3]).unwrap();
    assert!(verify_projection_history(ctx, root_changed, &[b'z', 3], &proof).is_some());
    let mut replay = ProjectionReplay::new(ctx, Mapper).unwrap();
    assert_eq!(replay.advance(&raw, &transcript, root_changed), Err(ProjectionError::CheckpointMismatch));
    let mut replay = ProjectionReplay::new(ctx, Mapper).unwrap();
    assert_eq!(replay.advance(&raw, &transcript, cp).unwrap(), cp);
    // Honest-looking empty proof under a tampered source tuple is not a cert.
    assert_ne!(cp.digest(), root_changed.digest());
}

#[test]
fn delayed_audit_replica_keeps_actual_pending_seeds_and_rejects_at_the_ready_boundary() {
    let ctx = context(0);
    let mut archive = ProjectionArchive::new(ctx, Mapper).unwrap();
    let mut reference = ProjectionReplay::new(ctx, Mapper).unwrap();
    let mut replica = ProjectionAuditReplica::new(ctx, Mapper).unwrap();
    for count in 1..=8 {
        let raw = [0, count as u8]; // One marker and no label events.
        archive.append(&raw, |interval| seed(interval, false)).unwrap();
        let cp = archive.checkpoint(count).unwrap();
        let mut transcript = archive.transcript(count).unwrap();
        if count == 7 {
            assert_eq!(transcript.len(), 1);
            assert_eq!(transcript[0].seeds.len(), 1);
            transcript[0].seeds[0].offset ^= 1; // [0,4) enters the cover at 8.
        }
        if count < 8 {
            assert_eq!(reference.advance(&raw, &transcript, cp).unwrap(), cp);
            assert_eq!(replica.advance(&raw, &transcript, cp).unwrap().0, cp);
        } else {
            assert!(reference.advance(&raw, &transcript, cp).is_err());
            assert!(replica.advance(&raw, &transcript, cp).is_err());
            assert_eq!(replica.checkpoint(), Err(ProjectionError::Failed));
        }
    }
}

#[test]
fn invalid_mapping_is_recoverable_but_interrupted_raw_append_poisoned() {
    let ctx = context(5);
    assert!(matches!(ProjectionArchive::new(ProjectionContext { mapper_id: [0; 32], ..ctx }, Mapper), Err(ProjectionError::MapperMismatch)));
    assert!(ProjectionArchive::new(ProjectionContext { base_height: usize::BITS, ..ctx }, Mapper).is_err());
    let mut archive = ProjectionArchive::new(ctx, Mapper).unwrap();
    let empty = archive.checkpoint(0).unwrap();
    assert_eq!(archive.append(&[], |interval| seed(interval, false)), Err(ProjectionError::Mapping(MappingError::MalformedRecord)));
    assert_eq!(archive.append(&[255], |interval| seed(interval, false)), Err(ProjectionError::Mapping(MappingError::UnsupportedRecord)));
    assert_eq!(archive.checkpoint(0).unwrap(), empty);
    archive.append(&fixture(0).raw, |interval| seed(interval, false)).unwrap();
    let panic = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        archive.append(&fixture(4).raw, |_| panic!("simulated interruption after raw-boundary mutation began")).unwrap();
    }));
    assert!(panic.is_err());
    assert_eq!(archive.checkpoint(0), Err(ProjectionError::Failed));
    assert_eq!(archive.checkpoint(1), Err(ProjectionError::Failed));
    assert_eq!(archive.append(&fixture(0).raw, |interval| seed(interval, false)), Err(ProjectionError::Failed));
    assert!(archive.prove_history(1, b"hot").is_err());
    assert!(archive.prove_latest(1, b"hot").is_err());
    assert!(archive.prove_source(1, 0).is_err());
    assert!(archive.prove_extension(0, 1).is_err());
    assert!(archive.transcript(1).is_err());
}
