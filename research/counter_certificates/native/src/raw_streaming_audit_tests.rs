use super::*;
use crate::{PersistentHistoryArchive, MappingError, verify_raw_history};
use crate::raw_test_oracle as oracle;
use std::collections::BTreeSet;

#[test]
fn streaming_baseline_matches_source_only_roots_hashes_and_maximum_radix_depth() {
    let bound = [122; 32]; let mut roots = 0; let mut maximum_depth = 0;
    for pattern in 0..4 {
        let events: Vec<_> = (0..258usize).map(|i| {
            let key = match pattern {
                0 => Sha256::digest(i.to_be_bytes()).into(), 1 => [0; 32],
                2 => Sha256::digest((i % 17).to_be_bytes()).into(),
                _ => { let mut k = [0; 32]; if (1..=256).contains(&i) { k[(i-1)/8] = 1 << (7-(i-1)%8); } k },
            };
            Event { key, record: Sha256::digest((i + 781).to_be_bytes()).into() }
        }).collect();
        let reference = oracle::IndexOracle::Persistent { bound, events: events.clone() };
        let mut full = PersistentHistoryArchive::new(bound); let mut current = StreamingPersistentArchive::new(bound);
        assert_eq!(current.checkpoint().unwrap(), reference.checkpoint(0)); assert_eq!(current.index_hashes(), 6); roots += 1;
        let mut keys = BTreeSet::new(); let mut branch_hashes = 0; let mut hot_map = None;
        for (i, &event) in events.iter().enumerate() {
            let before = current.index_hashes(); let old = full.append(event).unwrap(); let step = current.append(event).unwrap();
            let count = i + 1; let new = keys.insert(event.key); let mem = current.memory();
            assert_eq!(current.checkpoint().unwrap(), reference.checkpoint(count));
            assert_eq!(current.checkpoint().unwrap(), full.checkpoint(count).unwrap()); roots += 1;
            assert_eq!(step.events, 1); assert_eq!(step.map.new_leaves, usize::from(new));
            assert_eq!(step.map.new_branches, usize::from(new && keys.len() > 1));
            assert_eq!(step.map.storage.items, step.map.new_leaves + step.map.new_branches);
            assert_eq!(step.map.rehashed_branches, old.map.copied_branches);
            assert_eq!(step.map.branch_reads, old.map.branch_reads); assert_eq!(step.map.key_bytes_scanned, old.map.key_bytes_scanned);
            assert_eq!(step.hashes(), old.hashes()); assert_eq!(current.index_hashes() - before, step.hashes());
            assert_eq!(current.index_hashes(), full.index_hashes());
            branch_hashes += step.map.rehashed_branches;
            assert_eq!(current.index_hashes(), 6 + 8 * count + keys.len() + branch_hashes - count.count_ones() as usize);
            assert_eq!((mem.map.leaf_nodes, mem.map.branch_nodes), (keys.len(), keys.len() - 1));
            assert_eq!((mem.chronology_levels, mem.chronology_peaks), (count.ilog2() as usize + 1, count.count_ones() as usize));
            assert_eq!(step.chronology_parents, count.trailing_zeros() as usize);
            maximum_depth = maximum_depth.max(step.map.branch_reads);
            if pattern == 1 {
                if let Some(prior) = hot_map { assert_eq!(mem.map, prior); } else { hot_map = Some(mem.map); }
            }
        }
    }
    assert_eq!((roots, maximum_depth), (1036, 256));
}

#[test]
fn streaming_raw_replay_matches_every_original_source_boundary_and_projection_work() {
    let ctx = oracle::context(RawIndexProfile::Persistent); let fixtures: Vec<_> = (0..145).map(oracle::fixture).collect();
    let reference = oracle::IndexOracle::new(ctx, &fixtures, false);
    let mut server = RawLogArchive::new(ctx, oracle::Mapper).unwrap(); let mut full = RawAuditReplica::new(ctx, oracle::Mapper).unwrap();
    let mut stream = RawStreamingPersistentAudit::new(ctx, oracle::Mapper).unwrap();
    assert_eq!(stream.setup_work(), server.setup_work()); assert_eq!(stream.setup_work().hashes(), 9);
    assert_eq!(stream.checkpoint().unwrap(), server.checkpoint(0).unwrap());
    let mut branch_hashes = 0; let mut keys = BTreeSet::new(); let mut checked = 0;
    for (position, fixture) in fixtures.iter().enumerate() {
        let count = position + 1; let producer = server.append(&fixture.raw, |_| panic!("no seeds")).unwrap();
        let cp = server.checkpoint(count).unwrap(); let transcript = server.transcript(count).unwrap().0;
        assert_eq!(full.advance(&fixture.raw, &transcript, cp).unwrap().0, cp);
        for event in oracle::events(ctx, position, fixture) { keys.insert(event.key); }
        let before = stream.index_construction_hashes(); let (actual, work) = stream.advance(&fixture.raw, &transcript, cp).unwrap();
        assert_eq!(actual, cp); assert_eq!(stream.checkpoint().unwrap(), cp);
        assert_eq!(actual.index, reference.checkpoint(cp.index.count)); assert_eq!(actual.source_root, oracle::source(&fixtures[..count])); checked += 1;
        assert_eq!(stream.index_construction_hashes(), server.index_construction_hashes());
        assert_eq!(work.index.hashes(), producer.index_hashes); assert_eq!(stream.index_construction_hashes() - before, work.index.hashes());
        assert_eq!(work.index.events, producer.events); assert_eq!(work.index.map.rehashed_branches, producer.persistent_copied_branches);
        assert_eq!(work.index.map.branch_reads, producer.persistent_branch_reads); assert_eq!(work.index.map.key_bytes_scanned, producer.persistent_key_bytes);
        let p = work.projection;
        assert_eq!((p.mapper_output_labels, p.label_bytes, p.distinct_labels), (fixture.duplicates, fixture.label_bytes, fixture.labels.len()));
        assert_eq!((p.label_hash_bytes, p.event_hash_bytes, p.key_comparisons), (producer.label_hash_bytes, producer.event_hash_bytes, producer.key_comparisons));
        assert_eq!(p.source_leaf_hash_bytes, fixture.raw.len() + 1);
        assert_eq!(p.source_leaf_hash_bytes + work.source.leaf_hash_bytes, producer.source_leaf_hash_bytes);
        assert_eq!((work.source.parent_hashes, work.source.root_fold_hashes), (producer.source_parent_hashes, producer.source_root_fold_hashes));
        assert_eq!((p.index_hashes, p.retained_record_bytes, p.storage), (0, 0, SegmentWork::default()));
        let mem = stream.memory(); assert_eq!((mem.index.map.leaf_nodes, mem.index.map.branch_nodes), (keys.len(), keys.len() - 1));
        assert_eq!((mem.source_levels, mem.source_peaks), (count.ilog2() as usize + 1, count.count_ones() as usize));
        assert_eq!(work.source.levels_visited, mem.source_levels);
        branch_hashes += work.index.map.rehashed_branches;
        assert_eq!(stream.index_construction_hashes(), 6 + 8 * cp.index.count + keys.len() + branch_hashes - cp.index.count.count_ones() as usize);
    }
    assert_eq!(checked, 145);
    assert!(stream.memory().heap_bytes() < full.memory().heap_bytes());
}

#[test]
fn streaming_raw_hot_state_grows_only_at_frontier_boundaries() {
    #[derive(Clone, Copy)] struct Hot;
    impl ProjectionMapper for Hot {
        fn id(&self) -> Hash { [73; 32] }
        fn labels(&self, _: &[u8]) -> Result<Vec<Vec<u8>>, MappingError> { Ok(vec![b"hot".to_vec()]) }
    }
    let ctx = oracle::context(RawIndexProfile::Persistent); let mut server = RawLogArchive::new(ctx, Hot).unwrap();
    let mut stream = RawStreamingPersistentAudit::new(ctx, Hot).unwrap(); let mut map = None; let mut parents = 0;
    for position in 0..4099usize {
        let input = position.to_be_bytes(); server.append(&input, |_| panic!()).unwrap(); let cp = server.checkpoint(position + 1).unwrap();
        let (actual, work) = stream.advance(&input, &server.transcript(position + 1).unwrap().0, cp).unwrap(); assert_eq!(actual, cp);
        let mem = stream.memory(); assert_eq!((mem.index.map.leaf_nodes, mem.index.map.branch_nodes), (2, 1));
        if let Some(prior) = map { assert_eq!(mem.index.map, prior); } else { map = Some(mem.index.map); }
        assert_eq!(work.index.map.new_leaves, if position == 0 { 2 } else { 0 });
        assert_eq!(work.index.map.new_branches, usize::from(position == 0));
        assert_eq!(work.source.root_fold_hashes, (position + 1).count_ones() as usize - 1);
        assert!(mem.source_levels <= 13 && mem.index.chronology_levels <= 14);
        parents += work.source.parent_hashes;
    }
    assert_eq!(parents, 4099 - 4099usize.count_ones() as usize);
    assert_eq!(stream.index_construction_hashes(), server.index_construction_hashes());
}

#[test]
fn streaming_raw_rejects_false_indexes_and_poisoned_or_malformed_transitions() {
    let ctx = oracle::context(RawIndexProfile::Persistent); let fixtures: Vec<_> = (0..3).map(oracle::fixture).collect();
    let mut server = RawLogArchive::new(ctx, oracle::Mapper).unwrap();
    for f in &fixtures { server.append(&f.raw, |_| panic!()).unwrap(); }
    for mutation in 0..12 {
        let mut audit = RawStreamingPersistentAudit::new(ctx, oracle::Mapper).unwrap();
        for (i, f) in fixtures[..2].iter().enumerate() { audit.advance(&f.raw, &server.transcript(i + 1).unwrap().0, server.checkpoint(i + 1).unwrap()).unwrap(); }
        let mut input = fixtures[2].raw.clone(); let mut transcript = server.transcript(3).unwrap().0; let mut cp = server.checkpoint(3).unwrap();
        match mutation {
            0 => *input.last_mut().unwrap() ^= 1, 1 => transcript[0].checkpoint.root[0] ^= 1,
            2 => cp.index.root[0] ^= 1, 3 => cp.source_root[0] ^= 1, 4 => transcript[0].checkpoint.count += 1,
            5 => { transcript.pop(); }, 6 => transcript.push(transcript[0].clone()),
            7 => transcript[0].seeds.push(BucketSeed::decode([0; 80])), 8 => cp.source_count += 1,
            9 => cp.index.count += 1, 10 => cp.context.mapper_id[0] ^= 1, _ => input = vec![255],
        }
        assert!(audit.advance(&input, &transcript, cp).is_err(), "mutation {mutation}");
        assert_eq!(audit.checkpoint(), Err(ProjectionError::Failed));
        assert_eq!(audit.advance(&fixtures[2].raw, &server.transcript(3).unwrap().0, server.checkpoint(3).unwrap()), Err(ProjectionError::Failed));
    }
    struct Wrong;
    impl ProjectionMapper for Wrong {
        fn id(&self) -> Hash { oracle::Mapper.id() }
        fn labels(&self, input: &[u8]) -> Result<Vec<Vec<u8>>, MappingError> {
            Ok(oracle::Mapper.labels(input)?.into_iter().map(|key| if key == b"hot" { b"rogue".to_vec() } else { key }).collect())
        }
    }
    let mut dishonest = RawLogArchive::new(ctx, Wrong).unwrap(); let mut audit = RawStreamingPersistentAudit::new(ctx, oracle::Mapper).unwrap();
    for (i, f) in fixtures[..2].iter().enumerate() {
        dishonest.append(&f.raw, |_| panic!()).unwrap(); let cp = dishonest.checkpoint(i + 1).unwrap();
        let result = audit.advance(&f.raw, &dishonest.transcript(i + 1).unwrap().0, cp);
        if i == 0 { assert!(result.is_ok()); } else { assert!(result.is_err()); }
    }
    let cp = dishonest.checkpoint(2).unwrap(); assert_eq!(cp.source_root, server.checkpoint(2).unwrap().source_root);
    assert!(verify_raw_history(ctx, cp, b"hot", &dishonest.prove_history(2, b"hot").unwrap().0).unwrap().is_empty());
    assert_eq!(audit.checkpoint(), Err(ProjectionError::Failed));
    for profile in oracle::profiles().into_iter().skip(1) {
        assert_eq!(RawStreamingPersistentAudit::new(oracle::context(profile), oracle::Mapper).err(), Some(ArchiveError::InvalidInterval.into()));
    }
    let mut wrong = ctx; wrong.mapper_id[0] ^= 1;
    assert_eq!(RawStreamingPersistentAudit::new(wrong, oracle::Mapper).err(), Some(ProjectionError::MapperMismatch));
    struct Panics;
    impl ProjectionMapper for Panics {
        fn id(&self) -> Hash { oracle::Mapper.id() }
        fn labels(&self, _: &[u8]) -> Result<Vec<Vec<u8>>, MappingError> { panic!("fixture interruption") }
    }
    let mut interrupted = RawStreamingPersistentAudit::new(ctx, Panics).unwrap();
    assert!(std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| interrupted.advance(&fixtures[0].raw, &server.transcript(1).unwrap().0, server.checkpoint(1).unwrap()))).is_err());
    assert_eq!(interrupted.checkpoint(), Err(ProjectionError::Failed));
    let mut overflow = RawStreamingPersistentAudit::new(ctx, oracle::Mapper).unwrap(); overflow.current.source_count = usize::MAX;
    assert_eq!(overflow.advance(&[], &[], cp), Err(ProjectionError::SizeOverflow)); assert_eq!(overflow.checkpoint(), Err(ProjectionError::Failed));
}
