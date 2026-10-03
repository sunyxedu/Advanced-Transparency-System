use super::*;
use crate::set_chain_folds::tests::{leaf_cover, literal_checkpoint, literal_empty, root};

fn work_hashes(work: SetFoldWork) {
    let frames = [(work.empty_hashes, b"ats-counter/peak-empty/v1\0".len() + 32),
        (work.fold_hashes, b"ats-counter/peak-fold/v1\0".len() + 112),
        (work.wrapper_hashes, b"ats-counter/checkpoint/v2\0".len() + 72)];
    assert_eq!(work.hashes(), frames.iter().map(|&(n, _)| n).sum());
    assert_eq!(work.hashed_bytes(), frames.iter().map(|&(n, b)| n as u128 * b as u128).sum::<u128>());
    assert_eq!(work.sha256_compressions(), frames.iter().map(|&(n, b)| n as u128 * (b + 9).div_ceil(64) as u128).sum::<u128>());
}

#[test]
fn both_publication_modes_match_full_folds_with_linear_persistent_records() {
    let context = SetChainContext::new([67; 32]);
    let mut archive = SetFoldPublisher::new(context, SetFoldMode::Historical);
    let mut audit = SetFoldPublisher::new(context, SetFoldMode::Current);
    let mut saved = Vec::new(); let mut cuts = 0; let mut moved = 0; let mut addresses = Vec::new();
    let genesis = literal_checkpoint(context.binding(), 0, &[]).0;
    assert_eq!(archive.current(), Ok(genesis)); assert_eq!(audit.current(), Ok(genesis));
    assert_eq!(archive.prefix_before(0, 0), Ok((literal_empty(context.binding()), SetFoldQueryWork::default())));
    for count in 1usize..=4097 {
        let old_work = archive.work(); let old_records = archive.memory().records;
        let previous: Vec<_> = archive.active.iter().map(|e| e.interval).collect();
        let expected = leaf_cover(0, count, count);
        let shared = previous.iter().zip(&expected).take_while(|(a, b)| a == b).count();
        let cut = expected[shared].start; assert_eq!(publication_start(count), Some(cut));
        let mut lookups = Vec::new();
        let cp = archive.advance(count, |i| { lookups.push(i); Some(root(i)) }).unwrap();
        let audit_cp = audit.advance(count, |i| Some(root(i))).unwrap();
        assert_eq!(lookups, expected[shared..]); assert_eq!(audit_cp, cp);
        assert_eq!(archive.active.iter().map(|e| e.interval).collect::<Vec<_>>(), expected);
        assert_eq!(audit.active.iter().map(|e| e.interval).collect::<Vec<_>>(), expected);
        let (literal, folds) = literal_checkpoint(context.binding(), count, &expected); assert_eq!(literal, cp);
        let work = archive.work(); let current_work = audit.work();
        assert_eq!(work.added - old_work.added, expected.len() - shared);
        assert_eq!(work.removed - old_work.removed, previous.len() - shared);
        assert_eq!(work.active_inspections - old_work.active_inspections, previous.len() - shared + usize::from(shared > 0));
        assert!(work.added - old_work.added <= 3 * (count.trailing_zeros() as usize + 1));
        assert!(work.added <= 3 * (2 * count - count.count_ones() as usize));
        assert_eq!(work.added - work.removed, expected.len());
        assert_eq!((work.root_lookups, work.fold_hashes, work.wrapper_hashes, work.updates), (work.added, work.added, count + 1, count));
        assert_eq!(work.records.items, work.added); assert_eq!(work.tails.items, count);
        assert_eq!(current_work, SetFoldWork { records: SegmentWork::default(), tails: SegmentWork::default(), ..work });
        assert_eq!(current_work.records, SegmentWork::default()); assert_eq!(current_work.tails, SegmentWork::default());
        assert_eq!(archive.mode(), SetFoldMode::Historical); assert_eq!(audit.mode(), SetFoldMode::Current);
        assert_eq!(audit.checkpoint(count - 1), Err(SetFoldError::NoHistory));
        assert_eq!(audit.prefix_before(count, count), Err(SetFoldError::NoHistory));
        let memory = archive.memory(); let small = audit.memory();
        assert_eq!((memory.records, memory.tails), (work.added, count)); assert_eq!((small.records, small.tails, small.historical_heap_bytes), (0, 0, 0));
        assert_eq!(small.active_heap_bytes, memory.active_heap_bytes);
        assert_eq!(memory.active_heap_bytes, memory.active_capacity * size_of::<ActiveFold>());
        assert!(memory.active_entries <= 3 * (count.ilog2() as usize + 1));
        assert!(memory.active_capacity <= 6 * (count.ilog2() as usize + 1));
        assert_eq!(memory.header_bytes, size_of::<SetFoldPublisher>());
        let history = archive.history.as_ref().unwrap();
        assert_eq!(memory.historical_heap_bytes, history.records.heap_bytes() + history.tails.heap_bytes());
        for i in old_records..history.records.len() { addresses.push(history.records.get(i).unwrap() as *const FoldRecord as usize); }
        if work.records.block_allocations != old_work.records.block_allocations || count == 4097 {
            for (i, &address) in addresses.iter().enumerate() { assert_eq!(history.records.get(i).unwrap() as *const FoldRecord as usize, address); }
        }
        let record_moves = work.records.descriptor_items_at_growth - old_work.records.descriptor_items_at_growth;
        let tail_moves = work.tails.descriptor_items_at_growth - old_work.tails.descriptor_items_at_growth;
        let active_moves = work.active_items_at_growth - old_work.active_items_at_growth;
        assert!(record_moves + tail_moves + active_moves <= 8 * (count.ilog2() as usize + 1)); moved += record_moves + tail_moves + active_moves;
        if count <= 257 || count.is_power_of_two() || count % 127 == 0 {
            for index in 0..=expected.len() {
                let start = expected.get(index).map_or(count, |i| i.start);
                let (prefix, query_work) = archive.prefix_before(count, start).unwrap();
                assert_eq!(prefix, folds[index]); assert_eq!(query_work.suffix_records, expected.len() - index);
                assert_eq!(query_work.record_reads, expected.len() - index + usize::from(index > 0));
                let proof = SetFoldSuffix { prefix, roots: expected[index..].iter().copied().map(root).collect() };
                assert!(verify_set_chain_fold_suffix(context, cp, start, &proof)); cuts += 1;
                if count % 127 == 0 || count.is_power_of_two() { saved.push((count, start, cp, proof, query_work)); }
            }
        }
        work_hashes(work); work_hashes(current_work);
    }
    assert_eq!((archive.work().added, archive.work().removed, archive.work().active_inspections), (10227, 10213, 14298));
    assert_eq!(size_of::<FoldRecord>(), 56); assert_eq!(size_of::<Tail>(), 40);
    for (count, start, cp, proof, work) in &saved {
        assert_eq!(archive.checkpoint(*count), Ok(*cp)); assert_eq!(archive.prefix_before(*count, *start), Ok((proof.prefix, *work)));
        assert!(verify_set_chain_fold_suffix(context, *cp, *start, proof));
    }
    assert!(cuts > 2500 && saved.len() > 400); assert!(moved < 128);
    eprintln!("set-fold publication: ticks=4097 records=10227 pops=10213 inspections=14298 cuts={cuts} old={} directory_items_moved={moved}", saved.len());
}

#[test]
fn failed_future_publication_keeps_old_tails_but_disables_current_use() {
    let context = SetChainContext::new([71; 32]); let mut failures = 0;
    for mode in [SetFoldMode::Historical, SetFoldMode::Current] { for failure in 0..4 {
        let mut publisher = SetFoldPublisher::new(context, mode);
        for count in 1..16 { publisher.advance(count, |i| Some(root(i))).unwrap(); }
        let old = publisher.current().unwrap(); let before = publisher.work();
        assert_eq!(publisher.advance(17, |_| panic!("invalid count called root")), Err(SetFoldError::OutsideHistory));
        assert_eq!(publisher.current(), Ok(old)); assert_eq!(publisher.work(), before);
        let saved = (mode == SetFoldMode::Historical).then(|| publisher.prefix_before(15, 14).unwrap());
        let mut calls = 0;
        match failure {
            0 | 1 => {
                assert_eq!(publisher.advance(16, |i| { calls += 1; if calls == failure + 1 { None } else { Some(root(i)) } }), Err(SetFoldError::MissingRoot));
            }
            2 => {
                assert!(std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    publisher.advance(16, |_| panic!("fixture root callback unwind")).ok();
                })).is_err());
            }
            _ => {
                publisher.work.root_lookups = usize::MAX;
                assert_eq!(publisher.advance(16, |_| panic!("overflow called root")), Err(SetFoldError::SizeOverflow));
            }
        }
        assert_eq!(publisher.current(), Err(SetFoldError::Failed)); assert_eq!(publisher.checkpoint(15), Ok(old));
        assert_eq!(publisher.checkpoint(16), Err(SetFoldError::OutsideHistory));
        assert_eq!(publisher.advance(16, |_| None), Err(SetFoldError::Failed));
        if let Some(saved) = saved { assert_eq!(publisher.prefix_before(15, 14), Ok(saved)); }
        failures += 1;
    } }
    let mut publisher = SetFoldPublisher::new(context, SetFoldMode::Historical);
    for count in 1..=32 { publisher.advance(count, |i| Some(root(i))).unwrap(); }
    for count in 0..=32 {
        let cover = leaf_cover(0, count, count);
        for start in 0..=count {
            let boundary = start == count || cover.iter().any(|i| i.start == start);
            assert_eq!(publisher.prefix_before(count, start).is_ok(), boundary);
        }
    }
    assert_eq!(publisher.prefix_before(33, 0), Err(SetFoldError::OutsideHistory));
    assert_eq!(publisher.prefix_before(32, 33), Err(SetFoldError::OutsideHistory));
    let tail_id = publisher.history.as_ref().unwrap().tails.get(31).unwrap().record.unwrap();
    let record = publisher.history.as_mut().unwrap().records.get_mut(tail_id.get() - 1).unwrap();
    record.previous = Some(tail_id);
    assert_eq!(publisher.prefix_before(32, 31), Err(SetFoldError::Invariant));
    assert_eq!(failures, 8);
}

#[test]
fn source_interval_roots_compose_under_original_checkpoints() {
    use crate::{Event, set_chain_oracle as oracle};
    let log = [73; 32]; let context = SetChainContext::new(log);
    let source: Vec<_> = (0..129).map(|i| Event { key: oracle::hash(&[b"fold-key", &[i % 7]]), record: oracle::hash(&[b"fold-record", &[i]]) }).collect();
    let leaves = oracle::leaves(log, &source); let mut publisher = SetFoldPublisher::new(context, SetFoldMode::Historical);
    let mut nodes = std::collections::BTreeMap::new(); let mut saved = Vec::new();
    for count in 1..=129 {
        let cp = publisher.advance(count, |interval| {
            let node = oracle::Node::build(context.binding(), &leaves, interval);
            nodes.insert((interval.start, interval.height), node.root); Some(node.root)
        }).unwrap();
        let cover = leaf_cover(0, count, count); let roots: Vec<_> = cover.iter().map(|i| nodes[&(i.start, i.height)]).collect();
        assert_eq!(set_chain_checkpoint(context, count, &roots), Some(cp));
        for position in [0, count / 2, count - 1] {
            let anchor = set_chain_anchor_interval(count, position).unwrap();
            let (prefix, work) = publisher.prefix_before(count, anchor.start).unwrap();
            let start = cover.iter().position(|i| *i == anchor).unwrap();
            let proof = SetFoldSuffix { prefix, roots: roots[start..].to_vec() };
            assert!(verify_set_chain_fold_suffix(context, cp, anchor.start, &proof));
            saved.push((cp, anchor.start, proof, work));
        }
    }
    for (cp, start, proof, work) in saved {
        assert_eq!(publisher.prefix_before(cp.count, start), Ok((proof.prefix, work)));
        assert!(verify_set_chain_fold_suffix(context, cp, start, &proof));
    }
}
