use super::*;
use crate::{MappingError, verify_raw_history};
use crate::raw_test_oracle as oracle;

fn profiles() -> [RawIndexProfile; 4] {
    [oracle::profiles()[1], oracle::profiles()[2], oracle::profiles()[3],
        RawIndexProfile::Compact { density: 3, max_keys: 4, base_height: 2 }]
}
fn seed(interval: Interval) -> BucketSeed { crate::compact_oracle::seed(interval, false) }

#[test]
fn streaming_compact_raw_matches_original_source_oracles_and_separate_work() {
    let fixtures: Vec<_> = (0..145).map(oracle::fixture).collect(); let mut checked = 0;
    for profile in profiles() { for zero in [false, true] {
        let ctx = oracle::context(profile); let reference = oracle::IndexOracle::new(ctx, &fixtures, zero);
        let mut server = RawLogArchive::new(ctx, oracle::Mapper).unwrap();
        let mut full = RawAuditReplica::new(ctx, oracle::Mapper).unwrap();
        let mut stream = RawStreamingCompactAudit::new(ctx, oracle::Mapper).unwrap();
        assert_eq!(stream.setup_work(), server.setup_work()); assert_eq!(stream.setup_work().hashes(), 9);
        assert_eq!(stream.checkpoint().unwrap(), server.checkpoint(0).unwrap());
        let (mut full_steps, mut current_steps) = (0, 0);
        for (position, fixture) in fixtures.iter().enumerate() {
            let count = position + 1;
            let producer = server.append(&fixture.raw, |interval| crate::compact_oracle::seed(interval, zero)).unwrap();
            let cp = server.checkpoint(count).unwrap(); let transcript = server.transcript(count).unwrap().0;
            assert_eq!(full.advance(&fixture.raw, &transcript, cp).unwrap().0, cp);
            let before = stream.index_construction_hashes();
            let (actual, work) = stream.advance(&fixture.raw, &transcript, cp).unwrap();
            assert_eq!(actual, cp); assert_eq!(stream.checkpoint().unwrap(), cp);
            assert_eq!(actual.index, reference.checkpoint(cp.index.count));
            assert_eq!(actual.source_root, oracle::source(&fixtures[..count])); checked += 1;
            assert_eq!(stream.index_construction_hashes() - before, work.index_hashes);
            assert!(work.compact_service_steps as u128 <= work.compact_service_bound);
            assert_eq!(work.compact_service_bound, producer.compact_service_bound);
            full_steps += producer.compact_service_steps; current_steps += work.compact_service_steps;
            assert!(current_steps <= full_steps);
            assert_eq!(work.source_run_allocations, producer.events);
            assert_eq!(work.seed_reads, transcript.iter().map(|entry| entry.seeds.len()).sum());
            let p = work.projection;
            assert_eq!((p.mapper_output_labels, p.label_bytes, p.distinct_labels),
                (fixture.duplicates, fixture.label_bytes, fixture.labels.len()));
            assert_eq!((p.label_hash_bytes, p.event_hash_bytes, p.key_comparisons, p.events),
                (producer.label_hash_bytes, producer.event_hash_bytes, producer.key_comparisons, producer.events));
            assert_eq!(p.source_leaf_hash_bytes, fixture.raw.len() + 1);
            assert_eq!(p.source_leaf_hash_bytes + work.source.leaf_hash_bytes, producer.source_leaf_hash_bytes);
            assert_eq!((work.source.parent_hashes, work.source.root_fold_hashes),
                (producer.source_parent_hashes, producer.source_root_fold_hashes));
            assert_eq!((p.index_hashes, p.retained_record_bytes, p.storage), (0, 0, SegmentWork::default()));
            let memory = stream.memory();
            assert_eq!((memory.source_levels, memory.source_peaks), (count.ilog2() as usize + 1, count.count_ones() as usize));
            assert_eq!(work.source.levels_visited, memory.source_levels);
            assert!(memory.index.pending_jobs <= memory.index.heights);
            assert!(memory.index.queued_runs <= 4 * memory.index.heights);
        }
    } }
    assert_eq!(checked, 1160);
}

#[test]
fn streaming_compact_raw_rejects_false_indexes_and_poisoned_transitions() {
    let fixtures: Vec<_> = (0..3).map(oracle::fixture).collect(); let mut checked = 0;
    for profile in profiles() {
        let ctx = oracle::context(profile); let mut server = RawLogArchive::new(ctx, oracle::Mapper).unwrap();
        for f in &fixtures { server.append(&f.raw, seed).unwrap(); }
        for mutation in 0..13 {
            let mut audit = RawStreamingCompactAudit::new(ctx, oracle::Mapper).unwrap();
            for (i, f) in fixtures[..2].iter().enumerate() {
                audit.advance(&f.raw, &server.transcript(i + 1).unwrap().0, server.checkpoint(i + 1).unwrap()).unwrap();
            }
            let mut input = fixtures[2].raw.clone(); let mut transcript = server.transcript(3).unwrap().0;
            let mut cp = server.checkpoint(3).unwrap();
            match mutation {
                0 => *input.last_mut().unwrap() ^= 1, 1 => transcript[0].checkpoint.root[0] ^= 1,
                2 => cp.index.root[0] ^= 1, 3 => cp.source_root[0] ^= 1, 4 => transcript[0].checkpoint.count += 1,
                5 => { transcript.pop(); }, 6 => transcript.push(transcript[0].clone()),
                7 => transcript[0].seeds.push(BucketSeed::decode([0; 80])), 8 => cp.source_count += 1,
                9 => cp.index.count += 1, 10 => cp.context.mapper_id[0] ^= 1, 11 => input = vec![255],
                _ => cp.context.profile = RawIndexProfile::Persistent,
            }
            assert!(audit.advance(&input, &transcript, cp).is_err(), "profile {profile:?}, mutation {mutation}");
            assert_eq!(audit.checkpoint(), Err(ProjectionError::Failed));
            assert_eq!(audit.advance(&fixtures[2].raw, &server.transcript(3).unwrap().0, server.checkpoint(3).unwrap()), Err(ProjectionError::Failed));
            checked += 1;
        }
        struct Wrong;
        impl ProjectionMapper for Wrong {
            fn id(&self) -> Hash { oracle::Mapper.id() }
            fn labels(&self, input: &[u8]) -> Result<Vec<Vec<u8>>, MappingError> {
                Ok(oracle::Mapper.labels(input)?.into_iter().map(|key| if key == b"hot" { b"rogue".to_vec() } else { key }).collect())
            }
        }
        let mut dishonest = RawLogArchive::new(ctx, Wrong).unwrap();
        let mut audit = RawStreamingCompactAudit::new(ctx, oracle::Mapper).unwrap();
        for (i, f) in fixtures[..2].iter().enumerate() {
            dishonest.append(&f.raw, seed).unwrap(); let cp = dishonest.checkpoint(i + 1).unwrap();
            let result = audit.advance(&f.raw, &dishonest.transcript(i + 1).unwrap().0, cp);
            if i == 0 { assert!(result.is_ok()); } else { assert!(result.is_err()); }
        }
        let cp = dishonest.checkpoint(2).unwrap(); assert_eq!(cp.source_root, oracle::source(&fixtures[..2]));
        assert!(verify_raw_history(ctx, cp, b"hot", &dishonest.prove_history(2, b"hot").unwrap().0).unwrap().is_empty());
        assert_eq!(audit.checkpoint(), Err(ProjectionError::Failed));
        let mut wrong = ctx; wrong.mapper_id[0] ^= 1;
        assert_eq!(RawStreamingCompactAudit::new(wrong, oracle::Mapper).err(), Some(ProjectionError::MapperMismatch));
        struct Panics;
        impl ProjectionMapper for Panics {
            fn id(&self) -> Hash { oracle::Mapper.id() }
            fn labels(&self, _: &[u8]) -> Result<Vec<Vec<u8>>, MappingError> { panic!("fixture interruption") }
        }
        let mut interrupted = RawStreamingCompactAudit::new(ctx, Panics).unwrap();
        assert!(std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| interrupted.advance(&fixtures[0].raw,
            &server.transcript(1).unwrap().0, server.checkpoint(1).unwrap()))).is_err());
        assert_eq!(interrupted.checkpoint(), Err(ProjectionError::Failed));
        let mut overflow = RawStreamingCompactAudit::new(ctx, oracle::Mapper).unwrap(); overflow.current.source_count = usize::MAX;
        assert_eq!(overflow.advance(&[], &[], cp), Err(ProjectionError::SizeOverflow)); assert_eq!(overflow.checkpoint(), Err(ProjectionError::Failed));
    }
    assert_eq!(checked, 52);
    assert_eq!(RawStreamingCompactAudit::new(oracle::context(RawIndexProfile::Persistent), oracle::Mapper).err(), Some(ArchiveError::InvalidInterval.into()));
}

#[test]
fn streaming_compact_raw_consumes_exact_seeds_and_checks_the_first_affected_ready_root() {
    let ctx = oracle::context(profiles()[0]); let target = Interval { start: 0, height: 7 };
    let release = 193; let ready = 256; let fixtures: Vec<_> = (0..65).map(oracle::fixture).collect();
    let mut archive = RawLogArchive::new(ctx, oracle::Mapper).unwrap(); let mut selected = None;
    for (i, f) in fixtures.iter().enumerate() {
        let mut intervals = Vec::new(); archive.append(&f.raw, |interval| { intervals.push(interval); seed(interval) }).unwrap();
        let entries = archive.transcript(i + 1).unwrap().0; let mut supplied = intervals.iter();
        for (j, entry) in entries.iter().enumerate() { for k in 0..entry.seeds.len() {
            if supplied.next() == Some(&target) { assert_eq!(entry.checkpoint.count, release); selected = Some((i, j, k)); }
        } }
        assert!(supplied.next().is_none());
    }
    let (at_record, at_event, at_seed) = selected.unwrap();
    assert!(archive.checkpoint(at_record + 1).unwrap().index.count < ready);
    for missing in [true, false] {
        let mut audit = RawStreamingCompactAudit::new(ctx, oracle::Mapper).unwrap();
        for (i, f) in fixtures[..at_record].iter().enumerate() {
            audit.advance(&f.raw, &archive.transcript(i + 1).unwrap().0, archive.checkpoint(i + 1).unwrap()).unwrap();
        }
        let mut transcript = archive.transcript(at_record + 1).unwrap().0;
        if missing { transcript[at_event].seeds.remove(at_seed); } else { transcript[at_event].seeds.push(seed(target)); }
        assert_eq!(audit.advance(&fixtures[at_record].raw, &transcript, archive.checkpoint(at_record + 1).unwrap()),
            Err(ProjectionError::Replay(ReplayError::SeedTranscriptMismatch)));
        assert_eq!(audit.checkpoint(), Err(ProjectionError::Failed));
    }
    let mut audit = RawStreamingCompactAudit::new(ctx, oracle::Mapper).unwrap(); let mut delayed = 0; let mut rejected = false;
    for (i, f) in fixtures.iter().enumerate() {
        let mut transcript = archive.transcript(i + 1).unwrap().0;
        if i == at_record { transcript[at_event].seeds[at_seed].offset ^= 1; }
        let claimed = archive.checkpoint(i + 1).unwrap(); let result = audit.advance(&f.raw, &transcript, claimed);
        if claimed.index.count < ready {
            assert_eq!(result.unwrap().0, claimed); if i >= at_record { delayed += 1; }
        } else {
            assert!(transcript.iter().any(|entry| entry.checkpoint.count == ready));
            assert_eq!(result, Err(ProjectionError::Replay(ReplayError::IndexRootMismatch)));
            assert_eq!(audit.index.checkpoint().unwrap().count, ready); rejected = true; break;
        }
    }
    assert!(delayed > 0 && rejected); assert_eq!(audit.checkpoint(), Err(ProjectionError::Failed));
}
