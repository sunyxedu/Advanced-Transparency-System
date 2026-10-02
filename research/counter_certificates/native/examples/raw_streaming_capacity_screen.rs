//! Isolated requested-heap accounting for the current-only Persistent auditor.
//! Combined peak covers producer, full auditor, stream auditor and shared input.
use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use ats_counter_certificates_research::*;
#[path = "support/raw_query_fixture.rs"] mod fixture;
use fixture::*;

struct Accounting;
static LIVE: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);
static CALLS: AtomicUsize = AtomicUsize::new(0);
fn added(bytes: usize) { let now = LIVE.fetch_add(bytes, Relaxed) + bytes; PEAK.fetch_max(now, Relaxed); }
unsafe impl GlobalAlloc for Accounting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let p = unsafe { System.alloc(layout) };
        if !p.is_null() { added(layout.size()); CALLS.fetch_add(1, Relaxed); } p
    }
    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        let p = unsafe { System.alloc_zeroed(layout) };
        if !p.is_null() { added(layout.size()); CALLS.fetch_add(1, Relaxed); } p
    }
    unsafe fn dealloc(&self, p: *mut u8, layout: Layout) {
        unsafe { System.dealloc(p, layout) }; LIVE.fetch_sub(layout.size(), Relaxed);
    }
    unsafe fn realloc(&self, p: *mut u8, layout: Layout, size: usize) -> *mut u8 {
        let result = unsafe { System.realloc(p, layout, size) };
        if !result.is_null() {
            if size >= layout.size() { added(size - layout.size()); } else { LIVE.fetch_sub(layout.size() - size, Relaxed); }
            CALLS.fetch_add(1, Relaxed);
        } result
    }
}
#[global_allocator] static ALLOCATOR: Accounting = Accounting;

#[derive(Default)]
struct Ledger {
    bytes: usize, labels: usize, label_bytes: usize, raw_hash_bytes: usize,
    label_hash_bytes: usize, event_hash_bytes: usize, key_comparisons: usize,
    source_parents: usize, source_folds: usize, source_levels_visited: usize,
    index_hashes: usize, branches: usize, branch_reads: usize, key_bytes: usize,
    insertion_comparisons: usize, new_leaves: usize, new_branches: usize,
    maximum_path_capacity: usize, map_storage: SegmentWork,
    source_frontier_growth: usize, chronology_frontier_growth: usize,
    transcript_hashes: usize, transcript_heights: usize,
}
fn main() {
    let (name, profile, pattern, count) = arguments();
    assert_eq!(profile, RawIndexProfile::Persistent); assert_eq!(usize::BITS, 64);
    let initial = LIVE.load(Relaxed); let initial_calls = CALLS.load(Relaxed); PEAK.store(initial, Relaxed);
    let ctx = RawLogContext { source_id: [43; 32], source_format: [44; 32], mapper_id: Mapper.id(), profile };
    let mut producer = RawLogArchive::new(ctx, Mapper).unwrap();
    let mut full = RawAuditReplica::new(ctx, Mapper).unwrap();
    let mut stream = RawStreamingPersistentAudit::new(ctx, Mapper).unwrap();
    assert_eq!(producer.setup_work(), stream.setup_work()); assert_eq!(full.setup_work(), stream.setup_work());
    assert_eq!(stream.setup_work().hashes(), 9);
    let mut total = Ledger::default(); let mut seed_calls = 0;
    for position in 0..count {
        let input = raw(position, pattern);
        let work = producer.append(&input, |i| { seed_calls += 1; seed(i) }).unwrap();
        let cp = producer.checkpoint(position + 1).unwrap(); let (transcript, tw) = producer.transcript(position + 1).unwrap();
        let (full_cp, mut fw) = full.advance(&input, &transcript, cp).unwrap(); assert_eq!(full_cp, cp);
        assert_eq!((fw.seed_transcript_height_visits, fw.seed_transcript_reads), (tw.height_visits, tw.seed_reads));
        fw.seed_transcript_height_visits = 0; fw.seed_transcript_reads = 0;
        let mut expected = work; expected.retained_record_bytes = 0; expected.storage = SegmentWork::default(); assert_eq!(fw, expected);
        let (stream_cp, sw) = stream.advance(&input, &transcript, cp).unwrap(); assert_eq!(stream_cp, cp);
        assert_eq!(stream.index_construction_hashes(), producer.index_construction_hashes());
        assert_eq!(sw.index.hashes(), work.index_hashes); assert_eq!(sw.index.events, work.events);
        assert_eq!(sw.index.map.rehashed_branches, work.persistent_copied_branches);
        assert_eq!(sw.index.map.branch_reads, work.persistent_branch_reads);
        assert_eq!(sw.index.map.key_bytes_scanned, work.persistent_key_bytes);
        assert_eq!(sw.index.chronology_parents, work.persistent_chronology_parents);
        let p = sw.projection;
        assert_eq!((p.mapper_output_labels, p.label_bytes, p.distinct_labels), (work.mapper_output_labels, work.label_bytes, work.distinct_labels));
        assert_eq!((p.label_hash_bytes, p.event_hash_bytes, p.key_comparisons), (work.label_hash_bytes, work.event_hash_bytes, work.key_comparisons));
        assert_eq!(p.source_leaf_hash_bytes, input.len() + 1);
        assert_eq!(p.source_leaf_hash_bytes + sw.source.leaf_hash_bytes, work.source_leaf_hash_bytes);
        assert_eq!((sw.source.parent_hashes, sw.source.root_fold_hashes), (work.source_parent_hashes, work.source_root_fold_hashes));
        assert_eq!((p.index_hashes, p.retained_record_bytes, p.storage), (0, 0, SegmentWork::default()));
        assert_eq!(sw.source.levels_visited, stream.memory().source_levels);
        total.bytes += input.len(); total.labels += p.mapper_output_labels; total.label_bytes += p.label_bytes;
        total.raw_hash_bytes += work.source_leaf_hash_bytes; total.label_hash_bytes += p.label_hash_bytes; total.event_hash_bytes += p.event_hash_bytes;
        total.key_comparisons += p.key_comparisons; total.source_parents += sw.source.parent_hashes;
        total.source_folds += sw.source.root_fold_hashes; total.source_levels_visited += sw.source.levels_visited;
        total.index_hashes += sw.index.hashes(); total.branches += sw.index.map.rehashed_branches; total.branch_reads += sw.index.map.branch_reads;
        total.key_bytes += sw.index.map.key_bytes_scanned; total.insertion_comparisons += sw.index.map.insertion_search_comparisons;
        total.new_leaves += sw.index.map.new_leaves; total.new_branches += sw.index.map.new_branches;
        total.maximum_path_capacity = total.maximum_path_capacity.max(sw.index.map.temporary_path_capacity);
        total.map_storage += sw.index.map.storage; total.source_frontier_growth += sw.source.items_at_growth;
        total.chronology_frontier_growth += sw.index.frontier_items_at_growth;
        total.transcript_hashes += tw.checkpoint_rehashes; total.transcript_heights += tw.height_visits;
    }
    let pm = producer.memory(); let fm = full.memory(); let sm = stream.memory(); let cp = producer.checkpoint(count).unwrap();
    assert_eq!(stream.checkpoint().unwrap(), cp); assert_eq!(full.checkpoint().unwrap(), cp);
    assert_eq!(producer.index_construction_hashes(), full.index_construction_hashes());
    assert_eq!(pm.index, fm.index); assert_eq!(pm.source_tree, fm.source_tree); assert_eq!(pm.record_payloads, total.bytes);
    let distinct = match pm.index { RawIndexMemory::Persistent(m) => m.map.distinct_keys, _ => unreachable!() };
    assert_eq!((sm.index.map.leaf_nodes, sm.index.map.branch_nodes), (distinct, distinct.saturating_sub(1)));
    assert_eq!((total.new_leaves, total.new_branches), (sm.index.map.leaf_nodes, sm.index.map.branch_nodes));
    assert_eq!(total.map_storage.items, total.new_leaves + total.new_branches); assert_eq!(seed_calls, 0);
    assert_eq!(stream.index_construction_hashes(), 6 + total.index_hashes);
    let hashes = stream.setup_work().hashes() + total.index_hashes + 2 * count + total.labels + cp.index.count + total.source_parents + total.source_folds;
    let live = LIVE.load(Relaxed) - initial; let peak = PEAK.load(Relaxed) - initial; let calls = CALLS.load(Relaxed) - initial_calls;
    assert_eq!(live, pm.heap_bytes() + fm.heap_bytes() + sm.heap_bytes());
    // Independent deallocation deltas validate each participant, not just their sum.
    drop(stream); assert_eq!(LIVE.load(Relaxed) - initial, pm.heap_bytes() + fm.heap_bytes());
    drop(full); assert_eq!(LIVE.load(Relaxed) - initial, pm.heap_bytes());
    drop(producer); assert_eq!(LIVE.load(Relaxed), initial);
    println!(concat!("{{\"backend\":\"{}\",\"pattern\":\"{}\",\"raw_records\":{},\"mapped_events\":{},",
        "\"raw_bytes\":{},\"mapper_output_labels\":{},\"label_bytes\":{},\"source_leaf_hash_bytes_per_participant\":{},",
        "\"label_hash_bytes_per_participant\":{},\"event_hash_bytes_per_participant\":{},\"mapping_key_comparisons\":{},",
        "\"source_parent_hashes_per_participant\":{},\"source_root_fold_hashes_per_participant\":{},\"stream_source_levels_visited\":{},",
        "\"append_index_hashes_per_participant\":{},\"total_hash_calls_per_participant\":{},",
        "\"rehashed_map_branches_per_participant\":{},\"map_branch_reads_per_participant\":{},\"map_key_bytes_scanned\":{},",
        "\"stream_map_insertion_comparisons\":{},\"stream_new_leaves\":{},\"stream_new_branches\":{},\"stream_maximum_path_capacity\":{},",
        "\"stream_map_items_inserted\":{},\"stream_map_block_allocations\":{},\"stream_map_descriptor_growths\":{},\"stream_map_descriptors_at_growth\":{},",
        "\"stream_source_frontier_items_at_growth\":{},\"stream_chronology_frontier_items_at_growth\":{},",
        "\"transcript_checkpoint_rehashes\":{},\"transcript_height_visits\":{},\"seed_requests\":0,\"baseline_distinct_keys\":{},",
        "\"requested_live_bytes\":{},\"combined_construction_peak_requested_bytes\":{},\"combined_allocation_calls\":{},",
        "\"producer_capacity_bytes\":{},\"full_auditor_capacity_bytes\":{},\"stream_auditor_capacity_bytes\":{},",
        "\"stream_capacity_components\":{{\"current_leaves\":{},\"current_branches\":{},\"chronology_frontier\":{},\"source_frontier\":{}}},",
        "\"stream_frontiers\":{{\"chronology_levels\":{},\"chronology_peaks\":{},\"source_levels\":{},\"source_peaks\":{}}},",
        "\"capacity_matches_allocator\":true,\"each_drop_matches_capacity\":true,\"drop_restores_live_bytes\":true,\"retained_certificates\":0,",
        "\"source_root\":{:?},\"index_root\":{:?}}}"),
        name, pattern, count, cp.index.count, total.bytes, total.labels, total.label_bytes, total.raw_hash_bytes,
        total.label_hash_bytes, total.event_hash_bytes, total.key_comparisons, total.source_parents, total.source_folds, total.source_levels_visited,
        total.index_hashes, hashes, total.branches, total.branch_reads, total.key_bytes, total.insertion_comparisons,
        total.new_leaves, total.new_branches, total.maximum_path_capacity, total.map_storage.items, total.map_storage.block_allocations,
        total.map_storage.descriptor_growths, total.map_storage.descriptor_items_at_growth, total.source_frontier_growth, total.chronology_frontier_growth,
        total.transcript_hashes, total.transcript_heights, distinct, live, peak, calls, pm.heap_bytes(), fm.heap_bytes(), sm.heap_bytes(),
        sm.index.map.leaves, sm.index.map.branches, sm.index.chronology_frontier, sm.source_frontier,
        sm.index.chronology_levels, sm.index.chronology_peaks, sm.source_levels, sm.source_peaks, cp.source_root, cp.index.root);
}
