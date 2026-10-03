use super::*;
use crate::{Event, set_chain_oracle as oracle};
use std::collections::BTreeMap;

fn key(label: usize) -> Hash { let mut k = [0; 32]; k[24..].copy_from_slice(&(label as u64).to_be_bytes()); k }
fn source(n: usize, pattern: usize) -> Vec<Event> {
    (0..n).map(|i| Event { key: key(2 + 2 * match pattern {
        0 => i, 1 => 0, 2 => i % 3, 3 => i % 37,
        4 => if i % 2 == 0 { 0 } else { i / 2 + 1 },
        5 => if i < n * 3 / 4 { 0 } else { i },
        _ => if i % 257 == 0 { i + 1 } else { 0 },
    }), record: oracle::hash(&[b"position-snapshot", &(i as u64).to_be_bytes()]) }).collect()
}
fn expected_heap<T>(n: usize) -> usize {
    if n == 0 { return 0; }
    let blocks = (usize::BITS - n.leading_zeros()) as usize;
    ((n + 1).next_power_of_two() - 1) * size_of::<T>() + blocks.next_power_of_two() * size_of::<Vec<T>>()
}
fn table(context: SetChainContext, cut: usize, heads: &[SetChainLeaf]) -> HeadSnapshot {
    let mut builder = HeadSnapshotBuilder::new(context, cut, heads.len(), HeadSnapshotMode::Table).unwrap();
    for &head in heads { builder.push(head).unwrap(); }
    let (HeadSnapshotProduct::Table(table), _) = builder.finish().unwrap() else { unreachable!() }; table
}

#[test]
fn carry_order_addressing_matches_literal_completed_branch_emission_and_native_extremes() {
    let mut forest = Vec::<Interval>::new(); let mut emitted = 0;
    for rank in 0..4099 {
        forest.push(Interval { start: rank, height: 0 });
        while forest.len() >= 2 {
            let n = forest.len(); let left = forest[n - 2]; let right = forest[n - 1];
            if left.height != right.height { break; }
            let parent = Interval { start: left.start, height: left.height + 1 };
            assert_eq!(parent.children(), Some((left, right)));
            assert_eq!(completed_node_offset(parent), Some(emitted)); emitted += 1;
            forest.truncate(n - 2); forest.push(parent);
        }
        assert_eq!(emitted, rank + 1 - (rank + 1).count_ones() as usize);
    }
    let mut native = 0;
    for height in 1..usize::BITS {
        let mass = 1usize << height;
        let last_start = (usize::MAX - mass) & !(mass - 1);
        for start in [0, last_start] {
            let interval = Interval { start, height }; let end = interval.end().unwrap();
            // Independent u128 formula: count every previously closed level,
            // then the earlier carries of this final row.
            let before = end as u128 - 1;
            let mut expected = (height - 1) as u128;
            let mut width = 2u128;
            while width <= before { expected += before / width; width *= 2; }
            assert_eq!(completed_node_offset(interval), usize::try_from(expected).ok());
            assert!(expected < end as u128); native += 1;
        }
    }
    for interval in [Interval { start: 0, height: 0 }, Interval { start: 1, height: 1 },
        Interval { start: usize::MAX - 1, height: 1 }, Interval { start: 0, height: usize::BITS }] {
        assert_eq!(completed_node_offset(interval), None);
    }
    eprintln!("snapshot position offsets: emitted={emitted} native={native} malformed=4");
}

#[test]
fn shared_position_pools_preserve_full_table_roots_proofs_and_exact_original_query_work() {
    let log = [157; 32]; let context = SetChainContext::new(log);
    let (mut snapshots, mut queries, mut retained) = (0, 0, 0);
    for pattern in 0..7 {
        let values = oracle::leaves(log, &source(1057, pattern));
        let mut store = HeadSnapshotStore::new(context); let mut saved = Vec::new();
        let mut expected_rows = 0; let mut expected_nodes = 0; let mut expected_branches = 0;
        let mut expected_folds = 0; let mut old_addresses = Vec::new();
        assert!(store.is_empty());
        for cut in [0usize, 1, 2, 3, 7, 8, 9, 15, 16, 17, 31, 32, 33, 63, 64, 65, 127, 128, 129, 257, 511, 1025] {
            let mut by_key = BTreeMap::new(); for &head in &values[..cut] { by_key.insert(head.event.key, head); }
            let heads: Vec<_> = by_key.into_values().collect(); let d = heads.len();
            let full = table(context, cut, &heads); let before_begin = store.memory();
            store.begin(cut, d).unwrap();
            assert_eq!(store.memory(), before_begin); // No allocations or retained rows at begin.
            for (rank, &head) in heads.iter().enumerate() {
                let before = store.work(); store.push(head).unwrap(); let after = store.work();
                assert_eq!(after.build.carries - before.build.carries, (rank + 1).trailing_zeros() as usize);
                assert_eq!(after.build.row_storage.items - before.build.row_storage.items, 1);
                assert!(after.build.row_storage.descriptor_items_at_growth - before.build.row_storage.descriptor_items_at_growth
                    <= (usize::BITS - store.rows.len().leading_zeros()) as usize);
                if rank + 1 < d { assert_eq!(store.finish(), Err(HeadSnapshotError::Incomplete)); }
            }
            let index = store.finish().unwrap(); assert_eq!(index + 1, store.len());
            assert_eq!(store.root(index), Some(full.root())); assert_eq!(store.root(index + 1), None);
            assert!(!store.is_empty()); snapshots += 1;
            expected_rows += d; expected_nodes += d - d.count_ones() as usize;
            expected_branches += d.saturating_sub(1); expected_folds += (d.count_ones() as usize).saturating_sub(1);
            let work = store.work(); let memory = store.memory();
            assert_eq!((work.starts, work.finishes, work.descriptors.items), (store.len(), store.len(), store.len()));
            assert_eq!(work.build.hashes, HeadSnapshotHashWork { global_leaves: expected_rows,
                branches: expected_branches, empty: 1, descriptors: store.len() });
            assert_eq!((work.build.rows, work.build.node_writes, work.build.carries, work.build.final_folds),
                (expected_rows, expected_nodes, expected_nodes, expected_folds));
            assert_eq!((work.build.row_storage, work.build.node_storage, work.descriptors),
                (store.rows.work(), store.nodes.work(), store.snapshots.work()));
            assert_eq!((memory.rows, memory.perfect_nodes, memory.pending_rows), (expected_rows, expected_nodes, 0));
            assert_eq!(memory.row_heap_bytes, expected_heap::<usize>(expected_rows));
            assert_eq!(memory.node_heap_bytes, expected_heap::<Hash>(expected_nodes));
            assert_eq!(memory.descriptor_heap_bytes, expected_heap::<Span>(store.len()));
            assert_eq!(memory.heap_bytes(), memory.row_heap_bytes + memory.node_heap_bytes
                + memory.descriptor_heap_bytes + memory.frontier_heap_bytes);
            assert!(memory.frontier_heap_bytes <= 2 * (d.max(1).ilog2() as usize + 1) * size_of::<(Interval, Hash)>());
            for &(at, address) in &old_addresses { assert_eq!((&store.rows[at] as *const usize) as usize, address); }
            if d > 0 { let at = store.rows.len() - 1; old_addresses.push((at, (&store.rows[at] as *const usize) as usize)); }
            let mut keys = vec![key(0), key(10000)];
            keys.extend(heads.iter().flat_map(|head| {
                let label = u64::from_be_bytes(head.event.key[24..].try_into().unwrap()) as usize;
                [key(label), key(label + 1)]
            }));
            for q in keys {
                let (expected, expected_work) = full.query(&q).unwrap(); let mut calls = 0;
                let (actual, work) = store.query(index, &q, |p| { calls += 1; values.get(p).copied() }).unwrap();
                assert_eq!(actual, expected); assert_eq!(work.source_reads, calls); assert_eq!(work.rows_read, calls);
                assert_eq!(HeadSnapshotQueryWork { source_reads: 0, ..work }, expected_work);
                let answer = verify_head_snapshot(context, full.root(), &q, &actual);
                assert_eq!(answer, Some(heads.iter().find(|h| h.event.key == q).copied())); queries += 1;
                if q == key(0) || q == key(2) || q == key(10000) { saved.push((index, q, actual, work)); }
            }
        }
        // Many later appends to the shared pools; prior descriptors and source
        // positions are used exactly as before, including their work counters.
        for (index, q, proof, work) in saved {
            assert_eq!(store.query(index, &q, |p| values.get(p).copied()).unwrap(), (proof, work)); retained += 1;
        }
    }
    assert_eq!(snapshots, 154);
    eprintln!("snapshot shared positions: snapshots={snapshots} queries={queries} retained={retained}");
}

#[test]
fn many_single_head_snapshots_allocate_shared_blocks_and_failed_writes_preserve_old_queries() {
    let log = [158; 32]; let context = SetChainContext::new(log);
    let values = oracle::leaves(log, &source(4099, 1));
    let mut store = HeadSnapshotStore::new(context); store.begin(0, 0).unwrap(); store.finish().unwrap();
    let mut unchanged_old = None;
    for cut in 1..=4099 {
        let before = store.work(); store.begin(cut, 1).unwrap(); store.push(values[cut - 1]).unwrap();
        let index = store.finish().unwrap(); assert_eq!(index, cut);
        let after = store.work(); assert_eq!(after.build.hashes.hashes() - before.build.hashes.hashes(), 2);
        assert_eq!(after.build.node_writes, 0);
        assert_eq!(after.build.frontier_growths, 1); // Frontier allocation reused across every stage.
        let result = store.query(index, &key(2), |p| values.get(p).copied()).unwrap();
        assert_eq!(verify_head_snapshot(context, store.root(index).unwrap(), &key(2), &result.0), Some(Some(values[cut - 1])));
        if cut == 1 { unchanged_old = Some(result); }
    }
    let memory = store.memory(); let work = store.work();
    assert_eq!((memory.snapshots, memory.rows, memory.perfect_nodes), (4100, 4099, 0));
    assert_eq!((work.build.row_storage.block_allocations, work.descriptors.block_allocations), (13, 13));
    assert_eq!(work.build.node_storage.block_allocations, 0);
    assert_eq!(store.query(1, &key(2), |p| values.get(p).copied()).unwrap(), unchanged_old.unwrap());
    let before = store.memory();
    for (cut, d) in [(4099, 1), (4100, 0), (4100, 3)] { assert!(store.begin(cut, d).is_err()); }
    assert_eq!(store.memory(), before);
    store.begin(4100, 1).unwrap();
    assert_eq!(store.begin(4101, 1), Err(HeadSnapshotError::Incomplete));
    let invalid = SetChainLeaf { position: 4100, ..values[0] };
    assert_eq!(store.push(invalid), Err(HeadSnapshotError::InvalidRow));
    assert_eq!(store.finish(), Err(HeadSnapshotError::Failed));
    assert_eq!(store.push(values[0]), Err(HeadSnapshotError::Failed));
    assert_eq!(store.begin(4101, 1), Err(HeadSnapshotError::Failed));
    assert!(store.root(4100).is_none());
    assert!(store.query(1, &key(2), |p| values.get(p).copied()).is_ok());
    eprintln!("snapshot hot shared pools: snapshots=4100 position_rows=4099 nodes=0 row_blocks=13 descriptor_blocks=13 frontier_growths=1 rejected_build_calls=8");
}

#[test]
fn source_resolution_failures_cannot_silently_turn_present_keys_into_verified_absence() {
    let log = [159; 32]; let context = SetChainContext::new(log);
    let values = oracle::leaves(log, &source(7, 0)); let mut store = HeadSnapshotStore::new(context);
    store.begin(7, 7).unwrap(); for &head in &values { store.push(head).unwrap(); } let index = store.finish().unwrap();
    let root = store.root(index).unwrap(); let q = values[3].event.key; let mut rejected = 0;
    assert_eq!(store.query(index + 1, &q, |_| None), Err(HeadSnapshotError::OutsideRows)); rejected += 1;
    for operation in 0..4 {
        assert_eq!(store.query(index, &q, |p| {
            let mut head = values[p]; match operation {
                0 => return None, 1 => head.position += 1, 2 => head.count = 0, _ => head.count = head.position + 2,
            }; Some(head)
        }), Err(HeadSnapshotError::Invariant)); rejected += 1;
    }
    for operation in 0..3 {
        let (p, _) = store.query(index, &q, |position| {
            let mut head = values[position]; match operation {
                0 => head.chain[0] ^= 1, 1 => head.event.record[0] ^= 1, _ => head.event.key = [255; 32],
            }; Some(head)
        }).unwrap();
        assert!(verify_head_snapshot(context, root, &q, &p).is_none()); rejected += 1;
    }
    let honest = store.query(index, &q, |p| values.get(p).copied()).unwrap();
    assert_eq!(verify_head_snapshot(context, root, &q, &honest.0), Some(Some(values[3])));
    store.begin(8, 7).unwrap(); store.push(values[1]).unwrap();
    assert_eq!(store.push(values[0]), Err(HeadSnapshotError::Order)); rejected += 1;
    assert_eq!(store.query(index, &q, |p| values.get(p).copied()).unwrap(), honest);
    eprintln!("snapshot source resolution: rejected_or_unverifiable={rejected} original_queries_preserved=2");
}
