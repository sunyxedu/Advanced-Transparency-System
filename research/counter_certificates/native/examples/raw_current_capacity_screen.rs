//! Matched current-only Persistent/Compact auditor allocation and work.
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

#[derive(Clone, Copy)]
enum Memory { Persistent(RawStreamingAuditMemory), Compact(RawStreamingCompactMemory) }
impl Memory {
    fn heap_bytes(self) -> usize { match self { Self::Persistent(m) => m.heap_bytes(), Self::Compact(m) => m.heap_bytes() } }
    fn source_levels(self) -> usize { match self { Self::Persistent(m) => m.source_levels, Self::Compact(m) => m.source_levels } }
}
impl std::fmt::Display for Memory {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match *self {
            Self::Persistent(m) => write!(f, concat!("{{\"components\":{{\"current_leaves\":{},\"current_branches\":{},",
                "\"chronology_frontier\":{},\"source_frontier\":{}}},\"counts\":{{\"leaf_nodes\":{},\"branch_nodes\":{},",
                "\"chronology_levels\":{},\"chronology_peaks\":{},\"source_levels\":{},\"source_peaks\":{}}}}}"),
                m.index.map.leaves, m.index.map.branches, m.index.chronology_frontier, m.source_frontier,
                m.index.map.leaf_nodes, m.index.map.branch_nodes, m.index.chronology_levels, m.index.chronology_peaks, m.source_levels, m.source_peaks),
            Self::Compact(m) => write!(f, concat!("{{\"components\":{{\"scheduler_levels\":{},\"queued_entries\":{},\"active_jobs\":{},",
                "\"publication\":{},\"source_frontier\":{}}},\"counts\":{{\"live_entries\":{},\"entry_capacity\":{},",
                "\"recent_roots\":{},\"heights\":{},\"queued_runs\":{},\"pending_jobs\":{},\"source_levels\":{},\"source_peaks\":{}}}}}"),
                m.index.levels, m.index.queued_entries, m.index.active_jobs, m.index.publication, m.source_frontier,
                m.index.live_entries, m.index.entry_capacity, m.index.recent_roots, m.index.heights, m.index.queued_runs,
                m.index.pending_jobs, m.source_levels, m.source_peaks),
        }
    }
}
enum Current { Persistent(RawStreamingPersistentAudit<Mapper>), Compact(RawStreamingCompactAudit<Mapper>) }
impl Current {
    fn new(ctx: RawLogContext) -> Self { match ctx.profile {
        RawIndexProfile::Persistent => Self::Persistent(RawStreamingPersistentAudit::new(ctx, Mapper).unwrap()),
        RawIndexProfile::Compact { .. } => Self::Compact(RawStreamingCompactAudit::new(ctx, Mapper).unwrap()),
        RawIndexProfile::Perfect { .. } | RawIndexProfile::SetChain { .. } | RawIndexProfile::CappedChain { .. } => panic!("frozen driver supports Compact/Persistent only"),
    } }
    fn setup(&self) -> RawSetupWork { match self { Self::Persistent(a) => a.setup_work(), Self::Compact(a) => a.setup_work() } }
    fn memory(&self) -> Memory { match self { Self::Persistent(a) => Memory::Persistent(a.memory()), Self::Compact(a) => Memory::Compact(a.memory()) } }
    fn checkpoint(&self) -> RawLogCheckpoint { match self { Self::Persistent(a) => a.checkpoint().unwrap(), Self::Compact(a) => a.checkpoint().unwrap() } }
    fn index_hashes(&self) -> usize { match self { Self::Persistent(a) => a.index_construction_hashes(), Self::Compact(a) => a.index_construction_hashes() } }
    fn advance(&mut self, raw: &[u8], transcript: &[RawEventTranscript], cp: RawLogCheckpoint, producer: RawAppendWork, total: &mut Ledger) {
        let before = self.index_hashes();
        let (actual, projection, source, index_hashes) = match self {
            Self::Persistent(a) => {
                let (actual, w) = a.advance(raw, transcript, cp).unwrap();
                assert_eq!(w.index.hashes(), producer.index_hashes); assert_eq!(w.index.events, producer.events);
                assert_eq!(w.index.map.rehashed_branches, producer.persistent_copied_branches);
                assert_eq!(w.index.map.branch_reads, producer.persistent_branch_reads);
                assert_eq!(w.index.map.key_bytes_scanned, producer.persistent_key_bytes);
                assert_eq!(w.index.chronology_parents, producer.persistent_chronology_parents);
                total.current_branches += w.index.map.rehashed_branches;
                total.current_new_nodes += w.index.map.new_leaves + w.index.map.new_branches;
                total.maximum_map_path_capacity = total.maximum_map_path_capacity.max(w.index.map.temporary_path_capacity);
                (actual, w.projection, w.source, w.index.hashes())
            }
            Self::Compact(a) => {
                let (actual, w) = a.advance(raw, transcript, cp).unwrap();
                assert!(w.compact_service_steps as u128 <= w.compact_service_bound);
                assert_eq!(w.compact_service_bound, producer.compact_service_bound);
                total.current_steps += w.compact_service_steps; total.current_heights += w.compact_height_visits;
                total.maximum_current_steps = total.maximum_current_steps.max(w.compact_service_steps);
                total.current_step_bound += w.compact_service_bound; total.current_seeds += w.seed_reads;
                total.current_root_reads += w.recent_root_reads; total.current_root_writes += w.recent_roots_written;
                total.current_run_allocations += w.source_run_allocations; total.current_level_growth += w.level_items_at_growth;
                let m = a.memory().index; assert!(m.pending_jobs <= m.heights); assert!(m.queued_runs <= 4 * m.heights);
                assert!(m.recent_roots <= 4 * m.heights);
                total.current_pending_boundaries += usize::from(m.pending_jobs != 0);
                total.maximum_current_pending = total.maximum_current_pending.max(m.pending_jobs);
                (actual, w.projection, w.source, w.index_hashes)
            }
        };
        assert_eq!(actual, cp); assert_eq!(self.index_hashes() - before, index_hashes);
        assert_eq!((projection.mapper_output_labels, projection.label_bytes, projection.distinct_labels, projection.events),
            (producer.mapper_output_labels, producer.label_bytes, producer.distinct_labels, producer.events));
        assert_eq!((projection.label_hash_bytes, projection.event_hash_bytes, projection.key_comparisons),
            (producer.label_hash_bytes, producer.event_hash_bytes, producer.key_comparisons));
        assert_eq!(projection.source_leaf_hash_bytes, raw.len() + 1);
        assert_eq!(projection.source_leaf_hash_bytes + source.leaf_hash_bytes, producer.source_leaf_hash_bytes);
        assert_eq!((source.parent_hashes, source.root_fold_hashes), (producer.source_parent_hashes, producer.source_root_fold_hashes));
        assert_eq!((projection.index_hashes, projection.retained_record_bytes, projection.storage), (0, 0, SegmentWork::default()));
        assert_eq!(source.levels_visited, self.memory().source_levels());
        total.current_hashes += index_hashes; total.source_visits += source.levels_visited;
        total.source_growth += source.items_at_growth; total.mapping_comparisons += projection.key_comparisons;
    }
}
#[derive(Default)]
struct Ledger {
    bytes: usize, labels: usize, label_bytes: usize, raw_hash_bytes: usize, label_hash_bytes: usize, event_hash_bytes: usize,
    source_parents: usize, source_folds: usize, source_visits: usize, source_growth: usize, mapping_comparisons: usize,
    full_hashes: usize, full_steps: usize, full_heights: usize, full_branches: usize, full_branch_reads: usize,
    transcript_hashes: usize, transcript_heights: usize, transcript_seeds: usize,
    current_hashes: usize, current_steps: usize, current_heights: usize, current_step_bound: u128, maximum_current_steps: usize,
    current_branches: usize, current_new_nodes: usize, maximum_map_path_capacity: usize,
    current_run_allocations: usize, current_level_growth: usize, current_seeds: usize,
    current_root_reads: usize, current_root_writes: usize, current_pending_boundaries: usize, maximum_current_pending: usize,
}
fn main() {
    let (name, profile, pattern, count) = arguments(); assert_eq!(usize::BITS, 64);
    let initial = LIVE.load(Relaxed); let initial_calls = CALLS.load(Relaxed); PEAK.store(initial, Relaxed);
    let ctx = RawLogContext { source_id: [43; 32], source_format: [44; 32], mapper_id: Mapper.id(), profile };
    let mut producer = RawLogArchive::new(ctx, Mapper).unwrap(); let mut full = RawAuditReplica::new(ctx, Mapper).unwrap();
    let mut current = Current::new(ctx); let mut total = Ledger::default(); let mut seed_calls = 0;
    assert_eq!(producer.setup_work(), current.setup()); assert_eq!(full.setup_work(), current.setup()); assert_eq!(current.setup().hashes(), 9);
    for position in 0..count {
        let input = raw(position, pattern); let work = producer.append(&input, |i| { seed_calls += 1; seed(i) }).unwrap();
        assert!(work.compact_service_steps as u128 <= work.compact_service_bound);
        let cp = producer.checkpoint(position + 1).unwrap(); let (transcript, tw) = producer.transcript(position + 1).unwrap();
        let (actual, mut fw) = full.advance(&input, &transcript, cp).unwrap(); assert_eq!(actual, cp);
        assert_eq!((fw.seed_transcript_height_visits, fw.seed_transcript_reads), (tw.height_visits, tw.seed_reads));
        fw.seed_transcript_height_visits = 0; fw.seed_transcript_reads = 0;
        let mut expected = work; expected.retained_record_bytes = 0; expected.storage = SegmentWork::default(); assert_eq!(fw, expected);
        current.advance(&input, &transcript, cp, work, &mut total);
        total.bytes += input.len(); total.labels += work.mapper_output_labels; total.label_bytes += work.label_bytes;
        total.raw_hash_bytes += work.source_leaf_hash_bytes; total.label_hash_bytes += work.label_hash_bytes; total.event_hash_bytes += work.event_hash_bytes;
        total.source_parents += work.source_parent_hashes; total.source_folds += work.source_root_fold_hashes;
        total.full_hashes += work.index_hashes; total.full_steps += work.compact_service_steps; total.full_heights += work.compact_height_visits;
        total.full_branches += work.persistent_copied_branches; total.full_branch_reads += work.persistent_branch_reads;
        total.transcript_hashes += tw.checkpoint_rehashes; total.transcript_heights += tw.height_visits; total.transcript_seeds += tw.seed_reads;
        assert!(total.current_steps <= total.full_steps);
    }
    let pm = producer.memory(); let fm = full.memory(); let cm = current.memory(); let cp = producer.checkpoint(count).unwrap();
    assert_eq!(current.checkpoint(), cp); assert_eq!(full.checkpoint().unwrap(), cp); assert_eq!(pm.index, fm.index); assert_eq!(pm.source_tree, fm.source_tree);
    assert_eq!(producer.index_construction_hashes(), full.index_construction_hashes()); assert_eq!(pm.record_payloads, total.bytes);
    assert_eq!(producer.index_construction_hashes(), producer.setup_work().index_initial_hashes + total.full_hashes);
    assert_eq!(current.index_hashes(), current.setup().index_initial_hashes + total.current_hashes);
    assert_eq!(total.transcript_seeds, seed_calls); assert_eq!(total.current_seeds, seed_calls);
    let common_hashes = current.setup().hashes() + 2 * count + total.labels + cp.index.count + total.source_parents + total.source_folds;
    let live = LIVE.load(Relaxed) - initial; let peak = PEAK.load(Relaxed) - initial; let calls = CALLS.load(Relaxed) - initial_calls;
    assert_eq!(live, pm.heap_bytes() + fm.heap_bytes() + cm.heap_bytes());
    drop(current); assert_eq!(LIVE.load(Relaxed) - initial, pm.heap_bytes() + fm.heap_bytes());
    drop(full); assert_eq!(LIVE.load(Relaxed) - initial, pm.heap_bytes()); drop(producer); assert_eq!(LIVE.load(Relaxed), initial);
    println!(concat!("{{\"backend\":\"{}\",\"pattern\":\"{}\",\"raw_records\":{},\"mapped_events\":{},\"raw_bytes\":{},",
        "\"mapper_output_labels\":{},\"label_bytes\":{},\"source_leaf_hash_bytes_per_participant\":{},\"label_hash_bytes_per_participant\":{},",
        "\"event_hash_bytes_per_participant\":{},\"source_parent_hashes_per_participant\":{},\"source_root_fold_hashes_per_participant\":{},",
        "\"current_source_levels_visited\":{},\"current_source_frontier_growth\":{},\"mapping_key_comparisons\":{},",
        "\"full_append_index_hashes\":{},\"current_append_index_hashes\":{},\"full_total_hash_calls\":{},\"current_total_hash_calls\":{},",
        "\"full_compact_service_steps\":{},\"current_compact_service_steps\":{},\"current_compact_service_bound\":{},\"maximum_current_steps_per_raw\":{},",
        "\"full_compact_height_visits\":{},\"current_compact_height_visits\":{},\"full_copied_branches\":{},\"current_rehashed_branches\":{},",
        "\"full_map_branch_reads\":{},\"current_new_map_nodes\":{},\"maximum_current_map_path_capacity\":{},",
        "\"current_run_allocations\":{},\"current_level_growth\":{},\"current_root_reads\":{},\"current_root_writes\":{},",
        "\"current_pending_boundaries\":{},\"maximum_current_pending_jobs\":{},\"transcript_checkpoint_rehashes\":{},\"transcript_height_visits\":{},",
        "\"seed_requests\":{},\"current_seed_reads\":{},\"fixture_seed_hash_calls\":{},",
        "\"requested_live_bytes\":{},\"combined_construction_peak_requested_bytes\":{},\"combined_allocation_calls\":{},",
        "\"producer_capacity_bytes\":{},\"full_auditor_capacity_bytes\":{},\"current_auditor_capacity_bytes\":{},\"current_memory\":{},",
        "\"capacity_matches_allocator\":true,\"each_drop_matches_capacity\":true,\"drop_restores_live_bytes\":true,\"retained_certificates\":0,",
        "\"source_root\":{:?},\"index_root\":{:?}}}"),
        name, pattern, count, cp.index.count, total.bytes, total.labels, total.label_bytes, total.raw_hash_bytes, total.label_hash_bytes,
        total.event_hash_bytes, total.source_parents, total.source_folds, total.source_visits, total.source_growth, total.mapping_comparisons,
        total.full_hashes, total.current_hashes, common_hashes + total.full_hashes, common_hashes + total.current_hashes,
        total.full_steps, total.current_steps, total.current_step_bound, total.maximum_current_steps, total.full_heights, total.current_heights,
        total.full_branches, total.current_branches, total.full_branch_reads, total.current_new_nodes, total.maximum_map_path_capacity,
        total.current_run_allocations, total.current_level_growth, total.current_root_reads, total.current_root_writes,
        total.current_pending_boundaries, total.maximum_current_pending, total.transcript_hashes, total.transcript_heights,
        seed_calls, total.current_seeds, 5 * seed_calls, live, peak, calls, pm.heap_bytes(), fm.heap_bytes(), cm.heap_bytes(), cm, cp.source_root, cp.index.root);
}
