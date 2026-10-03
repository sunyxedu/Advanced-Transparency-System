use super::*;
use crate::*;
use crate::set_chain_oracle as oracle;
use std::collections::BTreeMap;

fn key(value: usize) -> Hash { let mut h = [0; 32]; h[24..].copy_from_slice(&(value as u64).to_be_bytes()); h }
fn event(position: usize, value: usize) -> Event {
    Event { key: key(value), record: oracle::hash(&[b"capture-source", &(position as u64).to_be_bytes()]) }
}
fn live_order<T: Copy>(capture: &HeadCapture<T>) -> Vec<(Hash, T)> {
    let mut at = capture.first; let mut result = Vec::new();
    while let Some(id) = index(at) {
        assert!(result.len() < capture.len()); let r = capture.rows[id]; result.push((r.key, r.value)); at = r.next;
    }
    assert_eq!(result.len(), capture.len()); result
}
fn expected_heap<T>(n: usize) -> usize {
    if n == 0 { return 0; }
    let blocks = (usize::BITS - n.leading_zeros()) as usize;
    ((n + 1).next_power_of_two() - 1) * size_of::<T>() + blocks.next_power_of_two() * size_of::<Vec<T>>()
}
fn check_memory<T: Copy>(capture: &HeadCapture<T>) {
    let m = capture.memory(); let w = capture.work();
    assert_eq!(m.row_heap_bytes, expected_heap::<Row<T>>(m.keys));
    assert_eq!(m.branch_heap_bytes, expected_heap::<Branch>(m.branches));
    assert_eq!(m.saved_heap_bytes, expected_heap::<SavedSlot<T>>(m.saved_slots));
    assert_eq!(m.heap_bytes(), m.row_heap_bytes + m.branch_heap_bytes + m.saved_heap_bytes);
    assert_eq!(m.branches, m.keys.saturating_sub(1)); assert!(m.saved_live <= m.saved_slots && m.saved_slots <= m.keys);
    assert_eq!(m.saved_slots, w.peak_saved); assert_eq!(w.saves, w.saved_consumed + m.saved_live);
    assert_eq!(w.saved_storage.items + w.save_reuses, w.saves);
    assert_eq!((w.row_storage, w.branch_storage, w.saved_storage),
        (capture.rows.work(), capture.branches.work(), capture.saved.work()));
    let live = capture.saved.iter().filter(|slot| matches!(slot, SavedSlot::Live(_))).count();
    assert_eq!(live, m.saved_live);
    for b in capture.branches.iter() { for child in b.children {
        if child & 1 == 0 { assert!(b.bit < capture.branches[child / 2].bit); }
    } }
}

// Recursive sorted-row oracle, independent of streaming carries and capture.
fn literal_root(context: SetChainContext, cut: usize, rows: &[SetChainLeaf]) -> HeadSnapshotRoot {
    fn tree(binding: Hash, rows: &[SetChainLeaf]) -> Hash {
        match rows.len() {
            0 => oracle::hash(&[b"ats-head-snapshot/empty/v1\0", &binding]),
            1 => oracle::leaf_hash(binding, rows[0]),
            n => {
                let mut take = 1; while 2 * take < n { take *= 2; }
                oracle::hash(&[b"ats-head-snapshot/node/v1\0", &binding, &tree(binding, &rows[..take]), &tree(binding, &rows[take..])])
            }
        }
    }
    HeadSnapshotRoot { cut, distinct: rows.len(), hash: oracle::hash(&[b"ats-head-snapshot/root/v1\0",
        &context.binding(), &(cut as u64).to_be_bytes(), &(rows.len() as u64).to_be_bytes(), &tree(context.binding(), rows)]) }
}

#[derive(Default)]
struct Totals { streams: usize, events: usize, snapshots: usize, rows: usize, queries: usize, retained: usize }
fn run_stream(events: &[Event], totals: &mut Totals, small: bool) {
    let log = [169; 32]; let context = SetChainContext::new(log); let canonical = oracle::leaves(log, events);
    let mut positions = HeadCapture::<usize>::new(); let mut auditor = HeadCapture::<SetChainLeaf>::new();
    let mut source = Vec::<SetChainLeaf>::new();
    let mut store = HeadSnapshotStore::new(context); store.begin(0, 0).unwrap(); store.finish().unwrap();
    let mut current = HeadSnapshotBuilder::new(context, 0, 0, HeadSnapshotMode::Root).unwrap().finish().unwrap().0.root();
    assert_eq!(Some(current), store.root(0));
    assert_eq!(positions.begin(0), Ok(0)); assert_eq!(auditor.begin(0), Ok(0));
    let mut builder: Option<HeadSnapshotBuilder> = None;
    let mut next = 1; let mut cut = 0; let mut frozen = Vec::<SetChainLeaf>::new(); let mut expected = BTreeMap::new();
    let mut saved = Vec::new(); let mut completed_rows = 0; let mut completed = 0;
    for (position, &event) in events.iter().enumerate() {
        let before = positions.work(); let mut new_head = None;
        let (id, at) = positions.upsert_with(event.key, |old| {
            new_head = SetChainLeaf::next(context, position, event, old.map(|p| source[p].summary()));
            new_head.map(|_| position)
        }).unwrap();
        let (audit_id, audit_head) = auditor.upsert_with(event.key, |old|
            SetChainLeaf::next(context, position, event, old.map(SetChainLeaf::summary))).unwrap();
        assert_eq!(id, audit_id); assert_eq!(at, position);
        let head = new_head.unwrap(); assert_eq!(head, canonical[position]); assert_eq!(head, audit_head);
        source.push(head); expected.insert(event.key, head);
        let p = positions.advance_one().unwrap(); let a = auditor.advance_one().unwrap(); let mut finished = false;
        match (p, a) {
            (Some(p), Some(a)) => {
                assert_eq!((p.key, p.cut, p.distinct, p.rank, p.finished), (a.key, a.cut, a.distinct, a.rank, a.finished));
                assert_eq!(source[p.value], a.value); assert_eq!(a.value, frozen[a.rank]);
                assert_eq!(a.key, a.value.event.key); assert!(a.value.position < cut);
                let before = store.work().build;
                store.push(source[p.value]).unwrap(); builder.as_mut().unwrap().push(a.value).unwrap();
                totals.rows += 1;
                if p.finished {
                    let index = store.finish().unwrap(); let root = builder.take().unwrap().finish().unwrap().0.root();
                    assert_eq!(Some(root), store.root(index)); assert_eq!(root, literal_root(context, cut, &frozen));
                    current = root; finished = true; totals.snapshots += 1; completed += 1; completed_rows += frozen.len();
                    if small || index <= 16 || index.is_power_of_two() {
                        let mut keys = vec![key(0), key(999_999)];
                        keys.extend([frozen[0].event.key, frozen[frozen.len() / 2].event.key, frozen.last().unwrap().event.key]);
                        keys.sort(); keys.dedup();
                        for q in keys {
                            let proof = store.query(index, &q, |p| source.get(p).copied()).unwrap();
                            assert_eq!(verify_head_snapshot(context, root, &q, &proof.0), Some(frozen.iter().find(|v| v.event.key == q).copied()));
                            saved.push((index, q, proof)); totals.queries += 1;
                        }
                    }
                    let delta = store.work().build.hashes.branches - before.hashes.branches;
                    assert!(delta <= p.distinct.ilog2() as usize);
                }
            }
            (None, None) => assert_eq!(position, 0),
            _ => panic!("producer/auditor capture phases diverged"),
        }
        let count = position + 1;
        if count == next {
            assert!(count == 1 || finished);
            cut = count; frozen = expected.values().copied().collect(); next = count + frozen.len();
            let before_memory = positions.memory();
            assert_eq!(positions.begin(cut), Ok(frozen.len())); assert_eq!(auditor.begin(cut), Ok(frozen.len()));
            assert_eq!(positions.memory(), before_memory);
            store.begin(cut, frozen.len()).unwrap();
            builder = Some(HeadSnapshotBuilder::new(context, cut, frozen.len(), HeadSnapshotMode::Root).unwrap());
        } else { assert!(!finished); }
        assert_eq!(positions.work(), auditor.work());
        let after = positions.work(); assert!(after.saves - before.saves <= 1); assert!(after.captures - before.captures <= 1);
        assert!(after.search_branches - before.search_branches <= 256);
        assert!(after.insertion_branches - before.insertion_branches <= 256);
        assert!(after.predecessor_branches - before.predecessor_branches <= 256);
        assert!(after.differing_bytes - before.differing_bytes <= 32);
        assert!(after.peak_saved <= positions.len()); assert!(after.captures <= count && completed_rows <= count);
        assert_eq!(after.captures, store.work().build.rows);
        assert_eq!(store.len(), completed + 1); assert!(current.cut <= count);
        if small || count.is_power_of_two() || count == events.len() {
            let actual: Vec<_> = live_order(&positions).into_iter().map(|(key, p)| (key, source[p])).collect();
            assert_eq!(actual, expected.iter().map(|(&k, &v)| (k, v)).collect::<Vec<_>>());
            assert_eq!(live_order(&auditor), actual); check_memory(&positions); check_memory(&auditor);
        }
        totals.events += 1;
    }
    for (index, q, proof) in saved {
        assert_eq!(store.query(index, &q, |p| source.get(p).copied()).unwrap(), proof); totals.retained += 1;
    }
    totals.streams += 1;
}

#[test]
fn exhaustive_first_write_capture_composes_positions_and_current_only_snapshot_roots() {
    let mut totals = Totals::default();
    for length in 0..=6u32 { for encoded in 0..3usize.pow(length) {
        let mut code = encoded; let events: Vec<_> = (0..length as usize).map(|i| {
            let e = event(i, [40, 10, 70][code % 3]); code /= 3; e
        }).collect(); run_stream(&events, &mut totals, true);
    } }
    assert_eq!((totals.streams, totals.events), (1093, 6015));
    assert_eq!(totals.queries, totals.retained);
    eprintln!("head capture small: streams={} appends={} completed_snapshots={} rows={} queries={} retained={}",
        totals.streams, totals.events, totals.snapshots, totals.rows, totals.queries, totals.retained);
}

#[test]
fn large_generic_streams_keep_live_capture_state_in_distinct_keys_and_retain_original_queries() {
    let mut totals = Totals::default();
    for n in [0, 1, 2, 37, 257, 4099, 65539] { for pattern in 0..7 {
        if n == 65539 && pattern != 0 && pattern != 1 { continue; }
        let events: Vec<_> = (0..n).map(|i| event(i, match pattern {
            0 => i + 1, 1 => 7, 2 => if i % 2 == 0 { 0 } else { i / 2 + 1 },
            3 => i % 37, 4 => if i < n * 3 / 4 { 0 } else { i + 1 },
            5 => 256 - i % 257, _ => if i % 257 == 0 { i + 1 } else { 0 },
        })).collect(); run_stream(&events, &mut totals, false);
    } }
    assert_eq!(totals.streams, 44); assert_eq!(totals.queries, totals.retained);
    eprintln!("head capture large: streams={} appends={} completed_snapshots={} rows={} queries={} retained={}",
        totals.streams, totals.events, totals.snapshots, totals.rows, totals.queries, totals.retained);
}

#[test]
fn simultaneous_old_head_and_successor_changes_reuse_one_save_and_all_radix_bits_are_bounded() {
    let mut c = HeadCapture::new();
    for (k, v) in [(40, 0), (10, 1), (70, 2)] { c.upsert_with(key(k), |_| Some(v)).unwrap(); }
    assert_eq!(c.begin(3), Ok(3));
    c.upsert_with(key(40), |_| Some(3)).unwrap(); c.upsert_with(key(50), |_| Some(4)).unwrap();
    assert_eq!(c.work().saves, 1); c.upsert_with(key(5), |_| Some(5)).unwrap();
    let first = c.advance_one().unwrap().unwrap(); assert_eq!((first.key, first.value), (key(10), 1));
    c.upsert_with(key(20), |_| Some(6)).unwrap(); assert_eq!(c.work().saves, 1);
    let second = c.advance_one().unwrap().unwrap(); assert_eq!((second.key, second.value), (key(40), 0));
    c.upsert_with(key(70), |_| Some(7)).unwrap();
    let third = c.advance_one().unwrap().unwrap(); assert_eq!((third.key, third.value), (key(70), 2)); assert!(third.finished);
    assert_eq!((c.work().saves, c.work().save_reuses, c.work().peak_saved), (2, 1, 1)); check_memory(&c);
    assert!(c.advance_one().unwrap().is_none());

    let mut c = HeadCapture::new(); let mut keys = vec![[0; 32]];
    for at in 0..256 { let mut q = [0; 32]; q[at / 8] = 1 << (7 - at % 8); keys.push(q); }
    keys.reverse(); let mut expected = BTreeMap::new();
    let mut maximum = 0;
    for position in 0..keys.len() * 3 {
        let q = keys[position % keys.len()]; let before = c.work();
        let old = expected.get(&q).copied(); c.upsert_with(q, |got| { assert_eq!(got, old); Some(position) }).unwrap(); expected.insert(q, position);
        let after = c.work(); maximum = maximum.max(after.search_branches - before.search_branches);
        assert!(after.search_branches - before.search_branches <= 256);
        assert!(after.insertion_branches - before.insertion_branches <= 256);
        assert!(after.predecessor_branches - before.predecessor_branches <= 256);
        assert_eq!(live_order(&c), expected.iter().map(|(&k, &v)| (k, v)).collect::<Vec<_>>());
    }
    assert_eq!(maximum, 256); assert_eq!(c.get(&[0; 32]).unwrap().1.branches, 256);
    assert!(c.get(&[255; 32]).unwrap().0.is_none());
    assert_eq!(c.begin(771), Ok(257)); let mut captured = Vec::new();
    while let Some(row) = c.advance_one().unwrap() { captured.push((row.key, row.value)); }
    assert_eq!(captured, expected.into_iter().collect::<Vec<_>>()); check_memory(&c);
    assert!(leaf_ref(usize::MAX).is_err() && branch_ref(usize::MAX).is_err() && link(usize::MAX).is_err());
    eprintln!("head capture targeted: dual_change_save=1 save_reuse=1 deep_keys=257 updates=771 maximum_radix_branches=256 overflow_rejections=3");
}

#[test]
fn callback_failure_unwind_invalid_stages_and_broken_retention_fail_closed() {
    let mut c = HeadCapture::<usize>::new();
    assert_eq!(c.begin(1), Err(HeadCaptureError::InvalidCut)); assert_eq!(c.begin(0), Ok(0));
    assert_eq!(c.begin(0), Err(HeadCaptureError::InvalidCut)); assert_eq!(c.advance_one(), Ok(None));
    c.upsert_with(key(1), |_| Some(0)).unwrap(); assert_eq!(c.begin(0), Err(HeadCaptureError::InvalidCut)); c.begin(1).unwrap();
    let work = c.work(); assert_eq!(c.begin(2), Err(HeadCaptureError::Incomplete)); assert_eq!(c.work(), work);
    let old = c.advance_one().unwrap().unwrap(); assert!(old.finished);
    assert_eq!(c.upsert_with(key(1), |_| None), Err(HeadCaptureError::InvalidValue));
    assert_eq!(c.get(&key(1)), Err(HeadCaptureError::Failed)); assert_eq!(c.begin(2), Err(HeadCaptureError::Failed));
    assert_eq!(c.advance_one(), Err(HeadCaptureError::Failed)); assert_eq!(c.upsert_with(key(2), |_| Some(1)), Err(HeadCaptureError::Failed));
    let mut c = HeadCapture::<usize>::new(); c.upsert_with(key(1), |_| Some(0)).unwrap();
    let panic = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _ = c.upsert_with(key(2), |_| -> Option<usize> { panic!("intentional capture callback unwind"); });
    }));
    assert!(panic.is_err()); assert_eq!(c.get(&key(1)), Err(HeadCaptureError::Failed));
    // Missing a first-write save either exposes the post-cut value or follows
    // a post-cut row. Independent source/capture invariants catch both cases.
    for head_change in [false, true] {
        let mut c = HeadCapture::new(); c.upsert_with(key(10), |_| Some(0)).unwrap(); c.upsert_with(key(30), |_| Some(1)).unwrap(); c.begin(2).unwrap();
        if head_change { c.upsert_with(key(10), |_| Some(2)).unwrap(); } else { c.upsert_with(key(20), |_| Some(2)).unwrap(); }
        c.rows[0].saved = None; c.saved_live = 0; // Deliberately corrupt the private retention state.
        let first = c.advance_one().unwrap().unwrap();
        if head_change { assert!(first.value >= first.cut); }
        else { assert_eq!(c.advance_one(), Err(HeadCaptureError::Invariant)); }
    }
    eprintln!("head capture failure checks: invalid_or_poisoned_calls=9 callback_unwind=1 broken_retention_counterexamples=2");
}
