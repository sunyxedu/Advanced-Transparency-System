use super::*;
use crate::set_chain_oracle as oracle;
use std::collections::BTreeMap;

fn key(n: usize) -> Hash { let mut k = [0; 32]; k[24..].copy_from_slice(&(n as u64).to_be_bytes()); k }
fn event(i: usize, k: usize) -> Event { Event { key: key(k), record: oracle::hash(&[b"epoch-event", &(i as u64).to_be_bytes()]) } }
fn expected_heap<T>(n: usize) -> usize {
    if n == 0 { return 0; }
    let blocks = (usize::BITS - n.leading_zeros()) as usize;
    ((n + 1).next_power_of_two() - 1) * size_of::<T>() + blocks.next_power_of_two() * size_of::<Vec<T>>()
}
fn literal_snapshot(binding: Hash, cut: usize, heads: &BTreeMap<Hash, SetChainLeaf>) -> HeadSnapshotRoot {
    fn tree(binding: Hash, rows: &[SetChainLeaf]) -> Hash {
        if rows.is_empty() { return oracle::hash(&[b"ats-head-snapshot/empty/v1\0", &binding]); }
        if rows.len() == 1 { return oracle::leaf_hash(binding, rows[0]); }
        let mut left = 1; while 2 * left < rows.len() { left *= 2; }
        oracle::hash(&[b"ats-head-snapshot/node/v1\0", &binding, &tree(binding, &rows[..left]), &tree(binding, &rows[left..])])
    }
    let rows: Vec<_> = heads.values().copied().collect();
    HeadSnapshotRoot { cut, distinct: rows.len(), hash: oracle::hash(&[b"ats-head-snapshot/root/v1\0", &binding,
        &(cut as u64).to_be_bytes(), &(rows.len() as u64).to_be_bytes(), &tree(binding, &rows)]) }
}

struct SourceOracle { leaves: Vec<SetChainLeaf>, distinct: Vec<usize>, cuts: Vec<usize>, snapshots: Vec<HeadSnapshotRoot> }
impl SourceOracle {
    fn new(log: Hash, events: &[Event]) -> Self {
        let leaves = oracle::leaves(log, events); let mut heads = BTreeMap::new(); let mut distinct = vec![0];
        let mut cuts = Vec::new(); let mut snapshots = Vec::new(); let mut next = 0;
        for count in 0..=events.len() {
            if count > 0 { let v = leaves[count - 1]; heads.insert(v.event.key, v); distinct.push(heads.len()); }
            if count == next {
                cuts.push(count); snapshots.push(literal_snapshot(oracle::binding(log), count, &heads));
                next += heads.len().max(1);
            }
        }
        Self { leaves, distinct, cuts, snapshots }
    }
    fn frame(&self, count: usize) -> HeadEpochFrame {
        let stage = self.cuts.partition_point(|&cut| cut <= count) - 1; let index = stage.saturating_sub(1);
        HeadEpochFrame { count, distinct: self.distinct[count], stage_start: self.cuts[stage],
            stage_distinct: self.distinct[self.cuts[stage]], snapshot_index: index, snapshot: self.snapshots[index] }
    }
    fn latest(&self, count: usize, q: &Hash) -> Option<SetChainLeaf> { self.leaves[..count].iter().rev().find(|v| v.event.key == *q).copied() }
    fn values(&self, count: usize, q: &Hash) -> Vec<Occurrence> { self.leaves[..count].iter().filter(|v| v.event.key == *q)
        .map(|v| Occurrence { position: v.position, record: v.event.record }).collect() }
}

#[derive(Default)]
struct Totals { streams: usize, events: usize, frames: usize, queries: usize, histories: usize, old: usize, fast: usize, clipped: usize }
fn check_query(p: &HeadEpochProducer, o: &SourceOracle, count: usize, q: &Hash, old: bool, history: bool, totals: &mut Totals) {
    let frame = p.frame(count).unwrap(); let expected = o.latest(count, q);
    let (got, work) = p.lookup(count, q).unwrap(); assert_eq!(got, expected);
    assert!(work.directory.branches <= 256);
    let bound = count - frame.snapshot.cut;
    assert!(work.posting_search_width <= bound);
    assert!(work.posting_comparisons <= (usize::BITS - work.posting_search_width.leading_zeros()) as usize);
    assert_eq!(work.snapshot.hashes.hashes(), 0); assert_eq!(work.snapshot.allocations, 0);
    assert_eq!(work.output_records, 0); assert_eq!(work.allocations, 0);
    if work.current_head_fast_path { assert_eq!(work.posting_comparisons, 0); totals.fast += 1; }
    else if work.posting_search_width > 0 { totals.clipped += 1; }
    let proof = p.snapshot_query(count, q).unwrap();
    assert_eq!(verify_head_snapshot(p.context(), frame.snapshot, q, &proof.0), Some(o.latest(frame.snapshot.cut, q)));
    if history {
        let (values, history_work) = p.history(count, q).unwrap(); assert_eq!(values, o.values(count, q));
        assert_eq!(history_work.output_records, values.len());
        assert_eq!(history_work.source_reads, work.source_reads + values.len());
        assert_eq!(history_work.posting_reads, work.posting_reads + values.len());
        assert_eq!(history_work.posting_comparisons, work.posting_comparisons);
        if let Some(head) = expected { assert!(verify_set_chain_values(p.context(), q, head, &values)); }
        else { assert!(values.is_empty()); }
        totals.histories += 1;
    }
    totals.queries += 1; totals.old += usize::from(old);
}
fn check_state(p: &HeadEpochProducer, a: &HeadEpochAudit, expected: HeadEpochFrame) {
    assert_eq!(p.current().unwrap(), expected); assert_eq!(a.current().unwrap(), expected); assert_eq!(p.frame(expected.count).unwrap(), expected);
    let pw = p.work(); let aw = a.work();
    assert_eq!(pw.chain, aw.chain); assert_eq!(pw.capture, aw.capture);
    let mut normalized = pw.snapshots.build; normalized.row_storage = SegmentWork::default();
    normalized.node_storage = SegmentWork::default(); normalized.node_writes = 0;
    assert_eq!(normalized, aw.snapshots);
    assert_eq!((pw.hashes(), pw.hashed_bytes(), pw.sha256_compressions()), (aw.hashes(), aw.hashed_bytes(), aw.sha256_compressions()));
    assert_eq!(pw.chain.events, expected.count); assert_eq!(pw.chain.chain_hashes, expected.count);
    assert_eq!(pw.chain.new_key_hashes, expected.distinct);
    assert_eq!(pw.previous_source_reads, expected.count - expected.distinct);
    assert_eq!(pw.captured_source_reads, pw.capture.captures);
    assert_eq!(pw.source_key_comparisons, pw.previous_source_reads + pw.captured_source_reads);
    assert_eq!(pw.source_storage.items, expected.count); assert_eq!(pw.posting_storage.items, expected.count);
    assert!(pw.snapshots.build.rows <= expected.count); assert_eq!(aw.completed_snapshots, expected.snapshot_index + 1);
}
fn check_memory(p: &HeadEpochProducer, a: &HeadEpochAudit, o: &SourceOracle, count: usize) {
    let pm = p.memory(); let am = a.memory(); let d = o.distinct[count];
    assert_eq!((pm.source_events, pm.distinct, pm.capture.keys, am.capture.keys), (count, d, d, d));
    assert_eq!(pm.source_heap_bytes, expected_heap::<SourceRow>(count));
    let mut counts = BTreeMap::<Hash, usize>::new(); for v in &o.leaves[..count] { *counts.entry(v.event.key).or_default() += 1; }
    let posting_bytes = expected_heap::<Postings>(d) + counts.values().filter(|&&n| n > 1)
        .map(|&n| size_of::<Segments<usize>>() + expected_heap::<usize>(n - 1)).sum::<usize>();
    assert_eq!(pm.posting_heap_bytes, posting_bytes);
    assert_eq!(p.work().posting_tail_allocations, counts.values().filter(|&&n| n > 1).count());
    assert!(pm.capture.saved_slots <= d && am.capture.saved_slots <= d);
    assert_eq!((am.pending.rows, am.pending.perfect_nodes, am.pending.row_heap_bytes, am.pending.node_heap_bytes), (0, 0, 0, 0));
    assert!(am.pending.frontier_heap_bytes <= 2 * (d.max(1).ilog2() as usize + 1) * size_of::<(Interval, Hash)>());
    assert_eq!(size_of::<SourceRow>(), 96 + 3 * size_of::<usize>()); // One canonical source, two extra history metadata words.
}
fn run_stream(mut events: Vec<Event>, small: bool, totals: &mut Totals) {
    let original = events.len();
    events.extend((original..original + 17).map(|i| event(i, [0, 1, 2, 3][(i - original) % 4])));
    let log = [177; 32]; let context = SetChainContext::new(log); let o = SourceOracle::new(log, &events);
    let mut p = HeadEpochProducer::new(context).unwrap(); let mut a = HeadEpochAudit::new(context).unwrap();
    assert!(p.is_empty()); check_state(&p, &a, o.frame(0));
    let mut selected = vec![0, original, original.saturating_sub(1)];
    if small { selected.extend(0..=original); }
    else {
        let mut power = 1; while power <= original { selected.extend([power - 1, power, (power + 1).min(original)]); power *= 2; }
        selected.extend((0..=32).map(|i| original * i / 32));
    }
    selected.sort_unstable(); selected.dedup();
    let queries: &[usize] = if small { &[0, 1, 2, 999_999] } else { &[0, 1, 2, 3, 7, 36, 256, 999_999] };
    let mut saved = Vec::new();
    for count in 0..=events.len() {
        if count > 0 {
            let before = p.work(); let pa = p.append(events[count - 1]).unwrap(); let aa = a.append(events[count - 1]).unwrap();
            assert_eq!(pa, aa); assert_eq!(pa.leaf, o.leaves[count - 1]);
            check_state(&p, &a, o.frame(count));
            let after = p.work(); assert!(after.capture.saves - before.capture.saves <= 1);
            assert!(after.capture.captures - before.capture.captures <= 1);
            assert_eq!(p.leaf(count - 1), Some(o.leaves[count - 1])); assert!(p.leaf(count).is_none());
            totals.events += 1;
        }
        if count > original || selected.binary_search(&count).is_err() { continue; }
        let frame = p.frame(count).unwrap(); assert_eq!(frame, o.frame(count)); totals.frames += 1;
        check_memory(&p, &a, &o, count);
        for &label in queries {
            let q = key(label); check_query(&p, &o, count, &q, false, small || count == original, totals);
            saved.push((frame, q, p.snapshot_query(count, &q).unwrap()));
        }
    }
    assert_eq!(p.frame(events.len() + 1), Err(HeadEpochError::OutsideHistory));
    assert_eq!(p.lookup(events.len() + 1, &key(0)), Err(HeadEpochError::OutsideHistory));
    assert!(!p.is_empty()); assert_eq!(p.len(), events.len());
    for (frame, q, proof) in saved {
        assert_eq!(p.frame(frame.count).unwrap(), frame);
        assert_eq!(p.snapshot_query(frame.count, &q).unwrap(), proof);
        check_query(&p, &o, frame.count, &q, true, small || frame.count == original, totals);
    }
    totals.streams += 1;
}

#[test]
fn exhaustive_canonical_epoch_producer_and_current_auditor_match_original_source_queries() {
    let mut totals = Totals::default();
    for length in 0usize..=8 { for bits in 0..1usize << length {
        run_stream((0..length).map(|i| event(i, (bits >> i) & 1)).collect(), true, &mut totals);
    } }
    assert_eq!(totals.streams, 511); assert_eq!(totals.queries, 2 * totals.old);
    assert!(totals.fast > 0 && totals.clipped > 0);
    eprintln!("head epochs small: streams={} appends_with_future={} frames={} queries={} histories={} old={} fast={} clipped={}",
        totals.streams, totals.events, totals.frames, totals.queries, totals.histories, totals.old, totals.fast, totals.clipped);
}

#[test]
fn generic_epoch_streams_account_source_postings_snapshots_and_clipped_future_searches() {
    let mut totals = Totals::default();
    for n in [0, 1, 2, 37, 257, 4099] { for pattern in 0..7 {
        run_stream((0..n).map(|i| event(i, match pattern {
            0 => i, 1 => 7, 2 => if i % 2 == 0 { 0 } else { i / 2 + 1 }, 3 => i % 37,
            4 => if i < n * 3 / 4 { 0 } else { i }, 5 => 256 - i % 257,
            _ => if i % 257 == 0 { i + 1 } else { 0 },
        })).collect(), false, &mut totals);
    } }
    assert_eq!(totals.streams, 42); assert!(totals.fast > 0 && totals.clipped > 0);
    eprintln!("head epochs generic: streams={} appends_with_future={} frames={} queries={} histories={} old={} fast={} clipped={}",
        totals.streams, totals.events, totals.frames, totals.queries, totals.histories, totals.old, totals.fast, totals.clipped);
}

#[test]
fn hot_epoch_current_auditor_reuses_frontier_and_old_posting_searches_stay_constant() {
    let context = SetChainContext::new([178; 32]);
    let mut p = HeadEpochProducer::new(context).unwrap(); let mut a = HeadEpochAudit::new(context).unwrap();
    let mut after_two = None; let mut originals = Vec::new();
    for position in 0..65539 {
        let event = event(position, 7); let pa = p.append(event).unwrap(); let aa = a.append(event).unwrap(); assert_eq!(pa, aa);
        let count = position + 1;
        if count == 2 { after_two = Some(a.memory().heap_bytes()); }
        if count >= 2 {
            assert_eq!(a.memory().heap_bytes(), after_two.unwrap());
            assert_eq!(a.work().snapshots.frontier_growths, 1);
            assert_eq!(p.work().snapshots.build.frontier_growths, 1);
        }
        if [0usize, 1, 2, 37, 511, 4099, 65537].contains(&position) { originals.push((count, pa.leaf, pa.frame)); }
    }
    for (count, head, frame) in &originals {
        assert_eq!(p.frame(*count).unwrap(), *frame);
        let (answer, work) = p.lookup(*count, &key(7)).unwrap(); assert_eq!(answer, Some(*head));
        assert!(!work.current_head_fast_path); assert_eq!(work.posting_search_width, 1); assert_eq!(work.posting_comparisons, 1);
        let (history, history_work) = p.history(*count, &key(7)).unwrap(); assert_eq!(history.len(), *count);
        assert_eq!(history_work.posting_search_width, 1); assert!(verify_set_chain_values(context, &key(7), *head, &history));
    }
    assert_eq!(p.work().chain, a.work().chain);
    assert_eq!(p.work().snapshots.build.hashes, a.work().snapshots.hashes);
    assert_eq!(a.work().completed_snapshots, 65539);
    eprintln!("head epochs hot: appends=65539 old_clipped_queries={} search_width=1 comparisons=1 audit_heap_after_two={} frontier_growths=1",
        originals.len(), after_two.unwrap());
}

#[test]
fn reusable_root_builder_preserves_hashes_and_rejects_invalid_restart_requests() {
    let log = [179; 32]; let context = SetChainContext::new(log); let leaf = oracle::leaves(log, &[event(0, 1)])[0];
    let mut b = HeadSnapshotBuilder::new(context, 1, 1, HeadSnapshotMode::Root).unwrap(); b.push(leaf).unwrap();
    let before = b.memory(); let (root, work, mut next) = b.finish_root_and_restart(2, 1).unwrap();
    assert_eq!(root, literal_snapshot(context.binding(), 1, &BTreeMap::from([(leaf.event.key, leaf)])));
    assert_eq!(work.frontier_growths, 1); assert_eq!(next.work(), HeadSnapshotBuildWork::default());
    assert_eq!(next.memory().frontier_heap_bytes, before.frontier_heap_bytes);
    next.push(leaf).unwrap(); let (_, work, _) = next.finish_root_and_restart(3, 1).unwrap(); assert_eq!(work.frontier_growths, 0);
    for (mode, cut, distinct) in [(HeadSnapshotMode::Table, 2, 1), (HeadSnapshotMode::Root, 1, 1),
        (HeadSnapshotMode::Root, 0, 0), (HeadSnapshotMode::Root, 2, 0), (HeadSnapshotMode::Root, 2, 3)] {
        let mut b = HeadSnapshotBuilder::new(context, 1, 1, mode).unwrap(); b.push(leaf).unwrap();
        assert!(matches!(b.finish_root_and_restart(cut, distinct), Err(HeadSnapshotError::InvalidShape)));
    }
    assert!(matches!(HeadSnapshotBuilder::new(context, 1, 1, HeadSnapshotMode::Root).unwrap()
        .finish_root_and_restart(2, 1), Err(HeadSnapshotError::Incomplete)));
    eprintln!("head epoch root recycling: preserved_stages=2 rejected_restarts=6");
}
