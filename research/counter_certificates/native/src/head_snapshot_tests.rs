use super::*;
use std::collections::BTreeMap;
use crate::{SetChainArchive, set_chain_oracle as chain_oracle, verify_set_chain_gap_latest};

fn key(value: usize) -> Hash { let mut h = [0; 32]; h[24..].copy_from_slice(&(value as u64).to_be_bytes()); h }
fn events(n: usize, pattern: usize) -> Vec<Event> {
    (0..n).map(|i| {
        let label = match pattern { 0 => i, 1 => 0, 2 => if i % 2 == 0 { 0 } else { i / 2 + 1 },
            3 => i % 17, 4 => 256 - i % 257, _ => if i < 37 { i } else { 0 } };
        Event { key: key(2 * label + 2), record: chain_oracle::hash(&[b"snapshot-record", &(i as u64).to_be_bytes()]) }
    }).collect()
}
fn heads(values: &[SetChainLeaf]) -> Vec<SetChainLeaf> {
    let mut map = BTreeMap::new(); for &head in values { map.insert(head.event.key, head); } map.into_values().collect()
}
fn literal_node(binding: Hash, left: Hash, right: Hash) -> Hash {
    chain_oracle::hash(&[b"ats-head-snapshot/node/v1\0", &binding, &left, &right])
}
fn literal_split(length: usize) -> usize { let mut k = 1; while k * 2 < length { k *= 2; } k }
fn literal_tree(binding: Hash, values: &[SetChainLeaf]) -> Hash {
    match values.len() {
        0 => chain_oracle::hash(&[b"ats-head-snapshot/empty/v1\0", &binding]),
        1 => chain_oracle::leaf_hash(binding, values[0]),
        n => { let k = literal_split(n); literal_node(binding, literal_tree(binding, &values[..k]), literal_tree(binding, &values[k..])) }
    }
}
fn literal_root(binding: Hash, cut: usize, values: &[SetChainLeaf]) -> HeadSnapshotRoot {
    let tree = literal_tree(binding, values);
    HeadSnapshotRoot { cut, distinct: values.len(), hash: chain_oracle::hash(&[b"ats-head-snapshot/root/v1\0",
        &binding, &(cut as u64).to_be_bytes(), &(values.len() as u64).to_be_bytes(), &tree]) }
}
// Full recursive oracle trees are test-only. Reusing their independent hashes
// avoids rebuilding an entire oracle for every query of the same snapshot.
struct LiteralTree { hash: Hash, length: usize, children: Option<Box<[LiteralTree; 2]>> }
impl LiteralTree {
    fn new(binding: Hash, values: &[SetChainLeaf]) -> Self {
        let children = if values.len() < 2 { None } else {
            let k = literal_split(values.len());
            Some(Box::new([Self::new(binding, &values[..k]), Self::new(binding, &values[k..])]))
        };
        let hash = match &children { Some(c) => literal_node(binding, c[0].hash, c[1].hash), None => literal_tree(binding, values) };
        Self { hash, length: values.len(), children }
    }
    fn path(&self, rank: usize) -> Vec<Hash> {
        assert!(rank < self.length);
        let Some(c) = &self.children else { return Vec::new(); };
        let side = usize::from(rank >= c[0].length);
        let mut path = c[side].path(if side == 0 { rank } else { rank - c[0].length });
        path.push(c[1 - side].hash); path
    }
}
fn literal_proof(tree: &LiteralTree, values: &[SetChainLeaf], query: &Hash) -> HeadSnapshotProof {
    let opening = |rank| HeadSnapshotOpening { rank, head: values[rank], siblings: tree.path(rank) };
    if values.is_empty() { return HeadSnapshotProof::Empty; }
    if let Some(rank) = values.iter().position(|head| head.event.key == *query) { return HeadSnapshotProof::Present(opening(rank)); }
    HeadSnapshotProof::Absent {
        before: values.iter().rposition(|head| head.event.key < *query).map(opening),
        after: values.iter().position(|head| head.event.key > *query).map(opening),
    }
}
fn build(context: SetChainContext, cut: usize, values: &[SetChainLeaf], mode: HeadSnapshotMode)
    -> (HeadSnapshotProduct, HeadSnapshotBuildWork)
{
    let mut builder = HeadSnapshotBuilder::new(context, cut, values.len(), mode).unwrap();
    for &value in values { builder.push(value).unwrap(); }
    builder.finish().unwrap()
}
fn segment_capacity_bytes<T>(n: usize) -> usize {
    if n == 0 { return 0; }
    let blocks = (usize::BITS - n.leading_zeros()) as usize;
    ((n + 1).next_power_of_two() - 1) * size_of::<T>() + blocks.next_power_of_two() * size_of::<Vec<T>>()
}
fn independent_hash_bytes(work: HeadSnapshotHashWork) -> (u128, u128) {
    let lengths = [(work.global_leaves, b"ats-set-chain/leaf/v1\0".len() + 144),
        (work.branches, b"ats-head-snapshot/node/v1\0".len() + 96),
        (work.empty, b"ats-head-snapshot/empty/v1\0".len() + 32),
        (work.descriptors, b"ats-head-snapshot/root/v1\0".len() + 80)];
    lengths.into_iter().fold((0, 0), |(bytes, compressions), (n, len)| {
        (bytes + (n * len) as u128, compressions + (n * ((len + 9).next_multiple_of(64) / 64)) as u128)
    })
}

#[test]
fn sorted_snapshot_streaming_modes_match_literal_roots_queries_histories_and_costs() {
    let log = [73; 32]; let context = SetChainContext::new(log);
    let mut snapshots = 0; let mut queries = 0; let mut threshold_checks = 0; let mut retained = Vec::new();
    for pattern in 0..6 {
        let source = events(1057, pattern); let canonical = chain_oracle::leaves(log, &source);
        for cut in [0usize, 1, 2, 3, 4, 5, 7, 8, 9, 15, 16, 17, 31, 32, 33, 63, 64, 65, 127, 128, 129, 257, 511, 1025] {
            let rows = heads(&canonical[..cut]); let d = rows.len();
            let tree_oracle = LiteralTree::new(context.binding(), &rows);
            let mut table_builder = HeadSnapshotBuilder::new(context, cut, d, HeadSnapshotMode::Table).unwrap();
            let mut root_builder = HeadSnapshotBuilder::new(context, cut, d, HeadSnapshotMode::Root).unwrap();
            let mut last_carries = 0;
            for (rank, &head) in rows.iter().enumerate() {
                let before = table_builder.work(); table_builder.push(head).unwrap(); root_builder.push(head).unwrap();
                let after = table_builder.work(); last_carries = after.carries - before.carries;
                assert_eq!(last_carries, (rank + 1).trailing_zeros() as usize);
                assert_eq!(after.hashes.global_leaves, rank + 1);
                assert_eq!(after.hashes.branches, rank + 1 - (rank + 1).count_ones() as usize);
                assert_eq!(table_builder.len(), rank + 1); assert!(!table_builder.is_empty());
                let audit = root_builder.memory(); assert_eq!((audit.rows, audit.perfect_nodes, audit.row_heap_bytes, audit.node_heap_bytes), (0, 0, 0, 0));
                assert!(audit.frontier_heap_bytes <= 2 * (rank + 1).bit_length() * size_of::<(Interval, Hash)>());
            }
            let (table, tw) = table_builder.finish().unwrap(); let (root, rw) = root_builder.finish().unwrap();
            let HeadSnapshotProduct::Table(table) = table else { unreachable!() };
            assert_eq!(root.root(), table.root()); assert_eq!(table.root(), literal_root(context.binding(), cut, &rows));
            assert_eq!(tw.hashes, rw.hashes); assert_eq!(tw.rows, d);
            assert_eq!(tw.hashes, HeadSnapshotHashWork { global_leaves: d, branches: d.saturating_sub(1),
                empty: usize::from(d == 0), descriptors: 1 });
            assert_eq!(tw.carries, d - d.count_ones() as usize);
            assert_eq!(tw.final_folds, (d.count_ones() as usize).saturating_sub(1));
            assert!(last_carries + tw.final_folds <= d.max(1).ilog2() as usize);
            assert_eq!(tw.hashes.hashed_bytes(), independent_hash_bytes(tw.hashes).0);
            assert_eq!(tw.hashes.sha256_compressions(), independent_hash_bytes(tw.hashes).1);
            assert_eq!((tw.row_storage.items, tw.node_storage.items, tw.node_writes), (d, tw.carries, tw.carries));
            assert_eq!((rw.row_storage.items, rw.node_storage.items, rw.node_writes), (0, 0, 0));
            assert!(tw.frontier_items_at_growth <= 2 * (d + 1).bit_length());
            let memory = table.memory(); assert_eq!((memory.rows, memory.perfect_nodes), (d, tw.carries));
            assert_eq!(table.nodes.iter().count(), tw.carries);
            assert_eq!(memory.row_heap_bytes, segment_capacity_bytes::<SetChainLeaf>(d));
            assert_eq!(memory.node_heap_bytes, segment_capacity_bytes::<Option<Hash>>(tw.carries));
            assert_eq!(memory.heap_bytes(), memory.row_heap_bytes + memory.node_heap_bytes);
            let mut query_keys = vec![key(0), key(10000)];
            query_keys.extend(rows.iter().flat_map(|head| {
                let label = u64::from_be_bytes(head.event.key[24..].try_into().unwrap()) as usize;
                [head.event.key, key(label + 1)]
            }));
            let height = (d.max(1) - 1).bit_length();
            for query in query_keys {
                let (proof, pw) = table.query(&query).unwrap(); let expected = rows.iter().copied().find(|head| head.event.key == query);
                assert_eq!(proof, literal_proof(&tree_oracle, &rows, &query));
                let (answer, vw) = verify_head_snapshot_with_work(context, table.root(), &query, &proof);
                assert_eq!(answer, Some(expected)); assert_eq!(vw.allocations, 0); assert_eq!(vw.capacity_bytes, 0);
                assert!(pw.openings <= 2 && pw.path_steps <= 2 * height);
                assert!(pw.perfect_pieces <= 4 * height); assert!(pw.hashes.global_leaves <= 2 * pw.openings);
                assert!(pw.hashes.branches <= height * pw.openings);
                assert!(pw.key_bytes <= 32 * pw.key_comparisons && vw.key_bytes <= 32 * vw.key_comparisons);
                if d > 0 {
                    assert_eq!(vw.hashes.global_leaves, vw.openings); assert_eq!(vw.hashes.branches, vw.path_steps);
                    assert_eq!(vw.hashes.descriptors, vw.openings); assert_eq!(vw.hashes.empty, 0);
                } else { assert_eq!(vw.hashes.hashes(), 2); }
                assert_eq!(pw.hashes.hashed_bytes(), independent_hash_bytes(pw.hashes).0);
                assert_eq!(vw.hashes.sha256_compressions(), independent_hash_bytes(vw.hashes).1);
                let values: Vec<_> = canonical[..cut].iter().filter(|head| head.event.key == query)
                    .map(|head| Occurrence { position: head.position, record: head.event.record }).collect();
                assert!(verify_head_snapshot_history(context, table.root(), &query, &proof, &values));
                for start in [0, cut / 2, cut, cut + 1] {
                    let absent = start <= cut && values.iter().all(|value| value.position < start);
                    assert_eq!(verify_head_snapshot_suffix_absence(context, table.root(), &query, start, &proof), absent);
                    threshold_checks += 1;
                }
                if query == key(0) || query == key(2) { retained.push((table.root(), query, proof, values)); }
                queries += 1;
            }
            snapshots += 1;
        }
        // Future global heads differ but never rewrite the already authenticated heads.
        assert_eq!(&chain_oracle::leaves(log, &source[..1025]), &canonical[..1025]);
    }
    for (root, query, proof, values) in &retained { assert!(verify_head_snapshot_history(context, *root, query, proof, values)); }
    assert_eq!(snapshots, 144);
    assert_eq!((queries, threshold_checks, retained.len()), (12694, 50776, 262));
    eprintln!("head snapshots: snapshots={snapshots} queries={queries} thresholds={threshold_checks} retained={}", retained.len());
}

trait BitLength { fn bit_length(self) -> usize; }
impl BitLength for usize { fn bit_length(self) -> usize { (usize::BITS - self.leading_zeros()) as usize } }

#[test]
fn malformed_snapshots_neighbors_counts_paths_and_builder_failures_are_rejected() {
    let log = [74; 32]; let context = SetChainContext::new(log);
    let canonical = chain_oracle::leaves(log, &events(17, 0)); let rows = heads(&canonical);
    let (product, _) = build(context, 17, &rows, HeadSnapshotMode::Table);
    let HeadSnapshotProduct::Table(table) = product else { unreachable!() };
    let query = key(8); let (original, _) = table.query(&query).unwrap();
    let HeadSnapshotProof::Present(p) = &original else { unreachable!() };
    let mut rejected = 0;
    for variant in 0..12 {
        let mut changed = p.clone();
        match variant {
            0 => changed.rank += 1, 1 => changed.rank = usize::MAX, 2 => changed.head.position += 1,
            3 => changed.head.event.key[0] ^= 1, 4 => changed.head.event.record[0] ^= 1,
            5 => changed.head.chain[0] ^= 1, 6 => changed.head.count = 0, 7 => changed.head.count += 1,
            8 => { changed.siblings.pop(); }, 9 => changed.siblings.push([0; 32]),
            10 => changed.siblings[0][0] ^= 1, _ => changed.siblings.resize(usize::BITS as usize + 1, [0; 32]),
        }
        assert!(verify_head_snapshot(context, table.root(), &query, &HeadSnapshotProof::Present(changed)).is_none()); rejected += 1;
    }
    for root in [HeadSnapshotRoot { cut: 18, ..table.root() }, HeadSnapshotRoot { cut: 0, ..table.root() },
        HeadSnapshotRoot { distinct: 16, ..table.root() }, HeadSnapshotRoot { distinct: 18, ..table.root() },
        HeadSnapshotRoot { hash: [0; 32], ..table.root() }] {
        assert!(verify_head_snapshot(context, root, &query, &original).is_none()); rejected += 1;
    }
    assert!(verify_head_snapshot(SetChainContext::new([75; 32]), table.root(), &query, &original).is_none()); rejected += 1;
    let (absent, _) = table.query(&key(7)).unwrap();
    let HeadSnapshotProof::Absent { before: Some(before), after: Some(after) } = absent else { unreachable!() };
    for variant in 0..9 {
        let (mut b, mut a) = (Some(before.clone()), Some(after.clone()));
        match variant { 0 => b = None, 1 => a = None, 2 => { b = None; a = None; }, 3 => std::mem::swap(&mut b, &mut a),
            4 => b.as_mut().unwrap().rank = usize::MAX, 5 => a.as_mut().unwrap().rank += 1,
            6 => b.as_mut().unwrap().head.event.key = key(7), 7 => a.as_mut().unwrap().head.event.key = key(7),
            _ => a = b.clone() }
        assert!(verify_head_snapshot(context, table.root(), &key(7), &HeadSnapshotProof::Absent { before: b, after: a }).is_none()); rejected += 1;
    }
    for q in [key(0), key(1000)] {
        let (mut proof, _) = table.query(&q).unwrap();
        let HeadSnapshotProof::Absent { before, after } = &mut proof else { unreachable!() };
        before.as_mut().or(after.as_mut()).unwrap().rank ^= 1;
        assert!(verify_head_snapshot(context, table.root(), &q, &proof).is_none()); rejected += 1;
    }
    assert!(verify_head_snapshot(context, table.root(), &query, &HeadSnapshotProof::Empty).is_none()); rejected += 1;
    let (empty, _) = build(context, 0, &[], HeadSnapshotMode::Root);
    assert_eq!(verify_head_snapshot(context, empty.root(), &query, &HeadSnapshotProof::Empty), Some(None));
    assert!(verify_head_snapshot(context, HeadSnapshotRoot { cut: 1, ..empty.root() }, &query, &HeadSnapshotProof::Empty).is_none()); rejected += 1;
    for (cut, distinct) in [(0, 1), (1, 0), (2, 3), (usize::MAX - 1, usize::MAX)] {
        assert!(matches!(HeadSnapshotBuilder::new(context, cut, distinct, HeadSnapshotMode::Root), Err(HeadSnapshotError::InvalidShape))); rejected += 1;
    }
    for bad in [SetChainLeaf { count: 0, ..rows[0] }, SetChainLeaf { position: 17, ..rows[0] },
        SetChainLeaf { position: usize::MAX, ..rows[0] }, SetChainLeaf { count: usize::MAX, ..rows[0] }] {
        let mut b = HeadSnapshotBuilder::new(context, 17, 1, HeadSnapshotMode::Table).unwrap();
        assert_eq!(b.push(bad), Err(HeadSnapshotError::InvalidRow)); assert_eq!(b.work().hashes.hashes(), 0);
        assert_eq!(b.push(rows[0]), Err(HeadSnapshotError::Failed)); assert!(matches!(b.finish(), Err(HeadSnapshotError::Failed))); rejected += 1;
    }
    for second in [rows[1], rows[0]] {
        let mut b = HeadSnapshotBuilder::new(context, 17, 2, HeadSnapshotMode::Root).unwrap(); b.push(rows[1]).unwrap();
        assert_eq!(b.push(second), Err(HeadSnapshotError::Order)); assert_eq!(b.work().rows, 1);
        assert!(matches!(b.finish(), Err(HeadSnapshotError::Failed))); rejected += 1;
    }
    let mut b = HeadSnapshotBuilder::new(context, 17, 1, HeadSnapshotMode::Table).unwrap(); b.push(rows[0]).unwrap();
    assert_eq!(b.push(rows[1]), Err(HeadSnapshotError::InvalidRow)); assert!(matches!(b.finish(), Err(HeadSnapshotError::Failed))); rejected += 1;
    let mut b = HeadSnapshotBuilder::new(context, 17, 2, HeadSnapshotMode::Root).unwrap(); b.push(rows[0]).unwrap();
    assert!(matches!(b.finish(), Err(HeadSnapshotError::Incomplete))); rejected += 1;
    // Geometry at address-width limits allocates no source or proof arrays.
    for n in [1usize, 2, 3, 1usize << (usize::BITS - 1), usize::MAX - 1, usize::MAX] {
        for rank in [0, n / 2, n - 1] {
            let (depth, _) = path_shape(n, rank).unwrap(); assert!(depth <= usize::BITS);
        }
        assert!(path_shape(n, n).is_none());
    }
    // Address-limit algebra only, not a claim that this huge source was replayed.
    let extreme = SetChainLeaf { position: usize::MAX - 1, count: usize::MAX, ..rows[0] };
    let (large, _) = build(context, usize::MAX, &[extreme], HeadSnapshotMode::Table);
    let HeadSnapshotProduct::Table(large) = large else { unreachable!() };
    let (proof, _) = large.query(&extreme.event.key).unwrap();
    assert_eq!(verify_head_snapshot(context, large.root(), &extreme.event.key, &proof), Some(Some(extreme)));
    assert_eq!(rejected, 43);
    eprintln!("head snapshot rejections={rejected}");
}

#[test]
fn local_stage_payloads_authenticate_global_heads_without_resetting_global_histories() {
    let log = [76; 32]; let global = SetChainContext::new(log);
    let source = events(129, 3); let canonical = chain_oracle::leaves(log, &source);
    let mut checks = 0; let mut old = Vec::new();
    for base in [0usize, 1, 2, 7, 16, 37, 64] {
        let local_context = set_chain_stage_context(global, base);
        let stage_seed = chain_oracle::hash(&[b"ats-head-snapshot/stage/v1\0", &global.binding(), &(base as u64).to_be_bytes()]);
        assert_eq!(local_context.binding(), chain_oracle::binding(stage_seed));
        assert_ne!(local_context, set_chain_stage_context(global, base + 1));
        let mut archive = SetChainArchive::new(local_context, 128).unwrap();
        for at in base..base + 33 {
            let wrapped = set_chain_stage_event(global, canonical[at]).unwrap();
            assert_eq!(wrapped, Event { key: canonical[at].event.key, record: chain_oracle::leaf_hash(global.binding(), canonical[at]) });
            let appended = archive.append(wrapped, |interval, trial| Some(chain_oracle::seed(interval, trial))).unwrap();
            let (proof, _) = archive.latest(at - base + 1, &wrapped.key).unwrap();
            let local = verify_set_chain_gap_latest(local_context, appended.checkpoint, &wrapped.key, &proof).unwrap().unwrap();
            assert!(verify_set_chain_stage_head(global, base, local, canonical[at]));
            let values: Vec<_> = canonical[..=at].iter().filter(|head| head.event.key == wrapped.key)
                .map(|head| Occurrence { position: head.position, record: head.event.record }).collect();
            assert!(verify_set_chain_values(global, &wrapped.key, canonical[at], &values));
            assert!(canonical[at].count >= local.count);
            if base > 0 && canonical[at].count > local.count {
                assert!(!verify_set_chain_values(global, &wrapped.key, local, &values));
            }
            for mode in 0..5 {
                let mut head = canonical[at]; match mode { 0 => head.position += 1, 1 => head.count += 1,
                    2 => head.event.key[0] ^= 1, 3 => head.event.record[0] ^= 1, _ => head.chain[0] ^= 1 }
                assert!(!verify_set_chain_stage_head(global, base, local, head));
            }
            assert!(!verify_set_chain_stage_head(global, base + 1, local, canonical[at]));
            assert!(!verify_set_chain_stage_head(SetChainContext::new([77; 32]), base, local, canonical[at]));
            assert!(!verify_set_chain_stage_head(global, usize::MAX, local, canonical[at]));
            old.push((local_context, appended.checkpoint, base, wrapped.key, proof, canonical[at], values)); checks += 1;
        }
        for &(context, checkpoint, old_base, query, ref proof, _, _) in &old {
            if old_base != base { continue; }
            assert_eq!(archive.latest(checkpoint.count, &query).unwrap().0, *proof);
            assert!(verify_set_chain_gap_latest(context, checkpoint, &query, proof).is_some());
        }
    }
    for (local_context, checkpoint, base, query, proof, head, values) in &old {
        let local = verify_set_chain_gap_latest(*local_context, *checkpoint, query, proof).unwrap().unwrap();
        assert!(verify_set_chain_stage_head(global, *base, local, *head));
        assert!(verify_set_chain_values(global, query, *head, values));
    }
    assert_eq!(checks, 231);
    eprintln!("stage head bindings={checks} mutated_global_heads={} retained={}", checks * 5, old.len());
}

#[test]
fn well_formed_false_snapshots_require_independent_source_reconstruction() {
    let log = [78; 32]; let context = SetChainContext::new(log);
    let canonical = chain_oracle::leaves(log, &events(65, 3)); let correct = heads(&canonical);
    let genuine = literal_root(context.binding(), 65, &correct);
    // Omit a source key while preserving strict order and all remaining genuine heads.
    let omitted = correct[8]; let mut false_rows = correct.clone(); false_rows.remove(8);
    let (false_table, _) = build(context, 65, &false_rows, HeadSnapshotMode::Table);
    let HeadSnapshotProduct::Table(false_table) = false_table else { unreachable!() };
    let (absence, _) = false_table.query(&omitted.event.key).unwrap();
    assert_eq!(verify_head_snapshot(context, false_table.root(), &omitted.event.key, &absence), Some(None));
    assert_ne!(genuine, false_table.root());
    // Retain every key, but select an earlier genuine head for one key.
    let key = correct[0].event.key; let stale = canonical.iter().copied().find(|head| head.event.key == key).unwrap();
    assert!(stale.position < correct[0].position); let mut false_rows = correct.clone(); false_rows[0] = stale;
    let (stale_table, _) = build(context, 65, &false_rows, HeadSnapshotMode::Table);
    let HeadSnapshotProduct::Table(stale_table) = stale_table else { unreachable!() };
    let (present, _) = stale_table.query(&key).unwrap();
    let truncated = [Occurrence { position: stale.position, record: stale.event.record }];
    assert!(verify_head_snapshot_history(context, stale_table.root(), &key, &present, &truncated));
    assert_ne!(genuine, stale_table.root());
    // Neither false root is endorsed by the canonical source rebuild. This is
    // the explicit semantic boundary, not a bypass of any certified API.
    let (replay, _) = build(context, 65, &correct, HeadSnapshotMode::Root); assert_eq!(replay.root(), genuine);
}
