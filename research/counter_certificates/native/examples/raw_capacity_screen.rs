//! Isolated requested-heap/work accounting, not a speed benchmark. One complete
//! raw producer and one independent-state auditor; no certificate archive.
use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use ats_counter_certificates_research::*;
use sha2::{Digest, Sha256};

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
#[global_allocator]
static ALLOCATOR: Accounting = Accounting;

fn arguments() -> (&'static str, RawIndexProfile, &'static str, usize) {
    let mut args = std::env::args().skip(1);
    let (name, profile) = match args.next().as_deref() {
        Some("persistent") => ("persistent", RawIndexProfile::Persistent),
        Some("compact3k2") => ("compact3k2", RawIndexProfile::Compact { density: 3, max_keys: 2, base_height: 2 }),
        Some("compact4k2") => ("compact4k2", RawIndexProfile::Compact { density: 4, max_keys: 2, base_height: 2 }),
        Some("compact3k4") => ("compact3k4", RawIndexProfile::Compact { density: 3, max_keys: 4, base_height: 2 }),
        Some("compact16k2") => ("compact16k2", RawIndexProfile::Compact { density: 16, max_keys: 2, base_height: 2 }),
        _ => panic!("backend"),
    };
    let pattern = match args.next().as_deref() {
        Some("fresh") => "fresh", Some("hot") => "hot", Some("mixed4096") => "mixed4096", Some("fanout") => "fanout", _ => panic!("pattern"),
    };
    let count = args.next().expect("count").parse().expect("integer count"); assert!(args.next().is_none());
    (name, profile, pattern, count)
}
#[derive(Clone, Copy)]
struct Mapper;
impl ProjectionMapper for Mapper {
    fn id(&self) -> Hash { [41; 32] }
    fn labels(&self, raw: &[u8]) -> Result<Vec<Vec<u8>>, MappingError> {
        if raw.len() < 18 || raw[0] != 1 || raw.len() != 18 + 8 * usize::from(raw[1]) { return Err(MappingError::MalformedRecord); }
        Ok(raw[2..raw.len() - 16].chunks_exact(8).map(|bytes| bytes.to_vec()).collect())
    }
}
// These known fixture labels also supply the query oracle, independently of
// the production mapper's binary record parser and the raw adapter's encoder.
fn labels(position: usize, pattern: &str) -> ([u64; 8], usize) {
    let mut result = [0; 8];
    let count = match pattern {
        "fresh" => { result[0] = position as u64; 1 }, "hot" => 1,
        "mixed4096" => { result[0] = (position % 4096) as u64; 1 },
        "fanout" => match position % 8 { 0 => 0, 1 => 8, _ => { result[1] = 1 + (position % 4096) as u64; result[2] = result[1]; 3 } },
        _ => unreachable!(),
    }; (result, count)
}
fn raw(position: usize, pattern: &str) -> Vec<u8> {
    let (labels, count) = labels(position, pattern); let mut raw = Vec::with_capacity(18 + 8 * count);
    raw.extend([1, count as u8]); for label in &labels[..count] { raw.extend(label.to_be_bytes()); }
    raw.extend((position as u64).to_be_bytes()); raw.extend([0, 255, 0, 255, 0, 0, 1, 0]); raw
}
fn seed(interval: Interval) -> BucketSeed {
    let mut bytes = [0; 80];
    for part in 0..5u32 {
        let mut h = Sha256::new(); h.update(b"ats-raw-capacity/seed-fixture/v1\0");
        h.update((interval.start as u64).to_be_bytes()); h.update(interval.height.to_be_bytes()); h.update(part.to_be_bytes());
        bytes[16 * part as usize..16 * (part as usize + 1)].copy_from_slice(&h.finalize()[..16]);
    } BucketSeed::decode(bytes)
}

struct IndexDetails(RawIndexMemory);
impl std::fmt::Display for IndexDetails {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.0 {
            RawIndexMemory::Perfect(_) | RawIndexMemory::SetChain(_) | RawIndexMemory::CappedChain(_) => panic!("frozen driver supports Compact/Persistent only"),
            RawIndexMemory::Compact(m) => {
                let a = m.archive;
                write!(f, concat!("{{\"events\":{},\"checkpoints\":{},\"directory\":{},\"slots\":{},\"terminal_roots\":{},",
                    "\"small_nodes\":{},\"small_entries\":{},\"large_nodes\":{},\"counter_buffers\":{},\"batch_buffers\":{},",
                    "\"frontier\":{},\"scheduler_levels\":{},\"queued_runs\":{},\"active_jobs\":{},\"publication\":{}}}"),
                    a.events, a.checkpoints, a.directory, a.slots, a.terminal_roots, a.small_nodes, a.small_entries, a.large_nodes,
                    a.counter_buffers, a.batch_buffers, a.frontier, m.levels, m.queued_runs, m.active_jobs, m.publication)
            }
            RawIndexMemory::Persistent(m) => write!(f, concat!("{{\"map_leaves\":{},\"map_branches\":{},\"map_snapshots\":{},",
                "\"events\":{},\"posting_objects\":{},\"posting_tails\":{},\"chronology_leaves\":{},\"chronology_internal\":{},",
                "\"chronology_checkpoints\":{},\"chronology_frontier\":{}}}"),
                m.map.leaves, m.map.branches, m.map.snapshots, m.map.events, m.map.posting_objects, m.map.posting_tails,
                m.chronology.leaf_hashes, m.chronology.internal_hashes, m.chronology.checkpoints, m.chronology.frontier),
        }
    }
}
#[derive(Default)]
struct Ledger {
    bytes: usize, labels: usize, label_bytes: usize, raw_hash_bytes: usize, label_hash_bytes: usize, event_hash_bytes: usize,
    source_parents: usize, source_folds: usize, index_hashes: usize, copies: usize, branch_reads: usize,
    steps: usize, maximum_steps: usize, maximum_copies: usize, maximum_source_folds: usize,
    heights: usize, transcript_heights: usize, transcript_hashes: usize, seeds: usize,
}
fn main() {
    let (name, profile, pattern, count) = arguments(); assert_eq!(usize::BITS, 64);
    let initial = LIVE.load(Relaxed); let initial_calls = CALLS.load(Relaxed); PEAK.store(initial, Relaxed);
    let ctx = RawLogContext { source_id: [43; 32], source_format: [44; 32], mapper_id: Mapper.id(), profile };
    let mut producer = RawLogArchive::new(ctx, Mapper).unwrap(); let mut auditor = RawAuditReplica::new(ctx, Mapper).unwrap();
    let mut total = Ledger::default(); let mut seed_calls = 0;
    assert_eq!(producer.setup_work(), auditor.setup_work()); assert_eq!(producer.setup_work().hashes(), 9);
    for position in 0..count {
        let input = raw(position, pattern);
        let work = producer.append(&input, |i| { seed_calls += 1; seed(i) }).unwrap();
        assert!(work.compact_service_steps as u128 <= work.compact_service_bound);
        let cp = producer.checkpoint(position + 1).unwrap(); let (transcript, tw) = producer.transcript(position + 1).unwrap();
        let (verified, mut audit_work) = auditor.advance(&input, &transcript, cp).unwrap(); assert_eq!(verified, cp);
        assert_eq!((audit_work.retained_record_bytes, audit_work.storage), (0, SegmentWork::default()));
        assert_eq!((audit_work.seed_transcript_height_visits, audit_work.seed_transcript_reads), (tw.height_visits, tw.seed_reads));
        audit_work.seed_transcript_height_visits = 0; audit_work.seed_transcript_reads = 0;
        let mut expected = work; expected.storage = SegmentWork::default(); expected.retained_record_bytes = 0; assert_eq!(audit_work, expected);
        total.bytes += input.len(); total.labels += work.mapper_output_labels; total.label_bytes += work.label_bytes;
        total.raw_hash_bytes += work.source_leaf_hash_bytes; total.label_hash_bytes += work.label_hash_bytes; total.event_hash_bytes += work.event_hash_bytes;
        total.source_parents += work.source_parent_hashes; total.source_folds += work.source_root_fold_hashes; total.index_hashes += work.index_hashes;
        total.copies += work.persistent_copied_branches; total.branch_reads += work.persistent_branch_reads; total.steps += work.compact_service_steps;
        total.maximum_steps = total.maximum_steps.max(work.compact_service_steps); total.maximum_copies = total.maximum_copies.max(work.persistent_copied_branches);
        total.maximum_source_folds = total.maximum_source_folds.max(work.source_root_fold_hashes); total.heights += work.compact_height_visits;
        total.transcript_heights += tw.height_visits; total.transcript_hashes += tw.checkpoint_rehashes; total.seeds += tw.seed_reads;
    }
    let pm = producer.memory(); let am = auditor.memory(); let cp = producer.checkpoint(count).unwrap();
    assert_eq!(pm.index, am.index); assert_eq!(pm.source_tree, am.source_tree); assert_eq!(pm.record_payloads, total.bytes);
    assert_eq!(total.seeds, seed_calls); assert_eq!(producer.index_construction_hashes(), producer.setup_work().index_initial_hashes + total.index_hashes);
    assert_eq!(producer.index_construction_hashes(), auditor.index_construction_hashes()); assert_eq!(auditor.checkpoint().unwrap(), cp);
    let live = LIVE.load(Relaxed) - initial; let peak = PEAK.load(Relaxed) - initial; let calls = CALLS.load(Relaxed) - initial_calls;
    assert_eq!(live, pm.heap_bytes() + am.heap_bytes(), "independent requested-heap accounting");
    let (pending, distinct) = match pm.index { RawIndexMemory::Compact(m) => (m.pending_jobs, None), RawIndexMemory::Persistent(m) => (0, Some(m.map.distinct_keys)),
        RawIndexMemory::Perfect(_) | RawIndexMemory::SetChain(_) | RawIndexMemory::CappedChain(_) => panic!("frozen driver supports Compact/Persistent only") };
    let per_participant_hashes = producer.setup_work().hashes() + total.index_hashes + 2 * count + total.labels + cp.index.count + total.source_parents + total.source_folds;
    // Query allocations and work do not enter construction capture. These
    // detached checks assume the certificate premise exercised by the suite.
    let mut query_checks = 0;
    for prefix in [0, count / 2, count] { for label in [0u64, 17, u64::MAX] {
        let expected: Vec<_> = (0..prefix).filter(|&i| { let (ids, n) = labels(i, pattern); ids[..n].contains(&label) }).collect();
        let old = producer.checkpoint(prefix).unwrap(); let query = label.to_be_bytes();
        let (history, _) = producer.prove_history(prefix, &query).unwrap(); let records = verify_raw_history(ctx, old, &query, &history).unwrap();
        assert_eq!(records.iter().map(|r| r.position).collect::<Vec<_>>(), expected);
        for record in records { assert_eq!(record.leaf_input, raw(record.position, pattern)); }
        let (latest, work) = producer.prove_latest(prefix, &query).unwrap();
        assert_eq!(verify_raw_latest(ctx, old, &query, &latest).unwrap().map(|r| r.position), expected.last().copied());
        assert!(work.metadata_lookups <= 1); assert!(verify_raw_suffix_absence(ctx, old, &query, prefix, &latest));
        assert!(verify_raw_extension(ctx, old, cp, &producer.prove_extension(prefix, count).unwrap())); query_checks += 1;
    } }
    drop(producer); drop(auditor); assert_eq!(LIVE.load(Relaxed), initial, "data-state/proof drop restores allocation zero point");
    println!(concat!("{{\"backend\":\"{}\",\"pattern\":\"{}\",\"raw_records\":{},\"mapped_events\":{},",
        "\"raw_bytes\":{},\"mapper_output_labels\":{},\"label_bytes\":{},\"source_leaf_hash_bytes_per_participant\":{},",
        "\"label_hash_bytes_per_participant\":{},\"event_hash_bytes_per_participant\":{},",
        "\"source_parent_hashes_per_participant\":{},\"source_root_fold_hashes_per_participant\":{},\"max_source_folds_per_record\":{},",
        "\"append_index_hashes_per_participant\":{},\"total_hash_calls_per_participant\":{},\"fixture_seed_hash_calls\":{},",
        "\"transcript_checkpoint_rehashes\":{},\"transcript_height_visits\":{},\"seed_requests\":{},",
        "\"copied_map_branches_per_participant\":{},\"map_branch_reads_per_participant\":{},\"max_raw_copied_branches\":{},",
        "\"compact_service_steps_per_participant\":{},\"max_raw_service_steps\":{},\"compact_height_visits_per_participant\":{},",
        "\"pending_jobs_per_participant\":{},\"baseline_distinct_keys\":{},",
        "\"requested_live_bytes\":{},\"construction_peak_requested_bytes\":{},\"construction_allocation_calls\":{},",
        "\"producer_capacity_bytes\":{},\"auditor_capacity_bytes\":{},\"query_checks\":{},",
        "\"capacity_matches_allocator\":true,\"drop_restores_live_bytes\":true,\"retained_certificates\":0,",
        "\"source_root\":{:?},\"index_root\":{:?},\"capacity_components\":{{\"producer\":{{",
        "\"source_tree\":{},\"raw_boundaries\":{},\"event_metadata\":{},\"record_descriptors\":{},\"raw_payloads\":{},\"index\":{}}},",
        "\"auditor\":{{\"source_tree\":{},\"index\":{}}}}}}}"),
        name, pattern, count, cp.index.count, total.bytes, total.labels, total.label_bytes, total.raw_hash_bytes, total.label_hash_bytes, total.event_hash_bytes,
        total.source_parents, total.source_folds, total.maximum_source_folds, total.index_hashes, per_participant_hashes, 5 * seed_calls,
        total.transcript_hashes, total.transcript_heights, seed_calls, total.copies, total.branch_reads, total.maximum_copies,
        total.steps, total.maximum_steps, total.heights, pending, distinct.map_or_else(|| "null".to_owned(), |d| d.to_string()),
        live, peak, calls, pm.heap_bytes(), am.heap_bytes(), query_checks, cp.source_root, cp.index.root,
        pm.source_tree, pm.boundaries, pm.event_metadata, pm.record_descriptors, pm.record_payloads, IndexDetails(pm.index), am.source_tree, IndexDetails(am.index));
}
