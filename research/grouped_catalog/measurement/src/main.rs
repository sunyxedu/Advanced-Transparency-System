use ats_grouped_catalog_research::*;
use serde_json::json;
use sha2::{Digest, Sha256};
use std::{hint::black_box, time::Instant};

#[cfg(feature = "allocation-counter")]
mod allocations {
    use std::alloc::{GlobalAlloc, Layout, System};
    use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
    static LIVE: AtomicUsize = AtomicUsize::new(0);
    static PEAK: AtomicUsize = AtomicUsize::new(0);
    pub struct Counter;
    fn added(bytes: usize) { let after = LIVE.fetch_add(bytes, Relaxed) + bytes; PEAK.fetch_max(after, Relaxed); }
    // The wrapper preserves the System allocator's exact pointers/layouts.
    // Only successful allocations change the counters; all runs are sequential.
    unsafe impl GlobalAlloc for Counter {
        unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
            let pointer = unsafe { System.alloc(layout) };
            if !pointer.is_null() { added(layout.size()); }
            pointer
        }
        unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
            let pointer = unsafe { System.alloc_zeroed(layout) };
            if !pointer.is_null() { added(layout.size()); }
            pointer
        }
        unsafe fn dealloc(&self, pointer: *mut u8, layout: Layout) {
            unsafe { System.dealloc(pointer, layout) };
            LIVE.fetch_sub(layout.size(), Relaxed);
        }
        unsafe fn realloc(&self, pointer: *mut u8, layout: Layout, size: usize) -> *mut u8 {
            let result = unsafe { System.realloc(pointer, layout, size) };
            if !result.is_null() {
                if size >= layout.size() { added(size - layout.size()); }
                else { LIVE.fetch_sub(layout.size() - size, Relaxed); }
            }
            result
        }
    }
    pub fn live() -> usize { LIVE.load(Relaxed) }
    pub fn reset_peak() { PEAK.store(live(), Relaxed); }
    pub fn peak() -> usize { PEAK.load(Relaxed) }
}

#[cfg(feature = "allocation-counter")]
#[global_allocator]
static ALLOCATOR: allocations::Counter = allocations::Counter;

enum Archive { Full(MaterializedArchive), Compact(ScheduledArchive) }

impl Archive {
    fn new(profile: &str, context: LogContext) -> Self {
        match profile {
            "full" => Self::Full(MaterializedArchive::new(context).unwrap()),
            "fast" => Self::Compact(ScheduledArchive::new(context).unwrap()),
            "linear2" => Self::Compact(ScheduledArchive::with_layout(context, ArchiveLayout::linear(2).unwrap()).unwrap()),
            _ => panic!("unknown profile"),
        }
    }
    fn append(&mut self, record: SourceRecord) -> usize {
        match self {
            Self::Full(archive) => archive.append(record).unwrap().steps,
            Self::Compact(archive) => archive.append(record).unwrap().job_steps,
        }
    }
    fn checkpoint(&self, count: usize) -> Checkpoint {
        match self { Self::Full(a) => a.checkpoint(count).unwrap(), Self::Compact(a) => a.checkpoint(count).unwrap() }
    }
    fn prove(&self, count: usize, key: &CatalogKey) -> GeneratedHistoryProof {
        match self { Self::Full(a) => a.prove_history(count, key).unwrap(), Self::Compact(a) => a.prove_history(count, key).unwrap() }
    }
    fn heap_bytes(&self) -> usize {
        match self { Self::Full(a) => a.memory().total_heap_bytes(), Self::Compact(a) => a.memory().total_heap_bytes() }
    }
    fn pending_jobs(&self) -> usize {
        match self { Self::Full(a) => a.pending_jobs(), Self::Compact(a) => a.pending_jobs() }
    }
}

// This is a bijection of u64, so the fresh-key fixture has no collisions.
fn permute(mut value: u64) -> u64 {
    value ^= value >> 30;
    value = value.wrapping_mul(0xbf58476d1ce4e5b9);
    value ^= value >> 27;
    value = value.wrapping_mul(0x94d049bb133111eb);
    value ^ (value >> 31)
}

fn key(pattern: &str, position: usize) -> CatalogKey {
    let number = match pattern {
        "fresh" => permute(position as u64 + 17),
        "hot" => 7,
        "mixed" => permute(position as u64 + 17) % 4096,
        _ => panic!("unknown pattern"),
    };
    let mut key = [0; 32];
    key[..8].copy_from_slice(&number.to_be_bytes());
    key
}

fn record(pattern: &str, position: usize) -> SourceRecord {
    let mut payload = vec![0; 49];
    payload[..8].copy_from_slice(&(position as u64).to_be_bytes());
    for (i, byte) in payload[8..].iter_mut().enumerate() { *byte = (position + i) as u8; }
    SourceRecord { key: key(pattern, position), payload }
}

fn integer(hash: &mut Sha256, value: usize) { hash.update((value as u64).to_be_bytes()); }
fn hex(bytes: &[u8]) -> String { bytes.iter().map(|byte| format!("{byte:02x}")).collect() }

// Explicit length-delimited transcript fingerprint, outside all timed sections.
// This is not a protocol wire-format or a claim about network serialization.
fn fingerprint(proof: &HistoryProof) -> String {
    let mut hash = Sha256::new();
    hash.update(b"ats-grouped/measurement-proof/v1\0");
    integer(&mut hash, proof.parts.len());
    for part in &proof.parts {
        hash.update(part.opening.catalog);
        match part.opening.body {
            ChronicleBody::Leaf { source } => { hash.update([0]); hash.update(source); }
            ChronicleBody::Branch { left, right } => { hash.update([1]); hash.update(left); hash.update(right); }
        }
        match part.catalog.terminal {
            None => hash.update([0]),
            Some(entry) => { hash.update([1]); hash.update(entry.key); hash.update(entry.value.encode()); }
        }
        integer(&mut hash, part.catalog.path.len());
        for step in &part.catalog.path { hash.update(step.separator); hash.update(step.sibling); }
        integer(&mut hash, part.records.len());
        for entry in &part.records {
            integer(&mut hash, entry.position);
            hash.update(entry.record.key);
            integer(&mut hash, entry.record.payload.len());
            hash.update(&entry.record.payload);
        }
    }
    hex(&hash.finalize())
}

fn main() {
    let arguments: Vec<_> = std::env::args().collect();
    assert_eq!(arguments.len(), 4, "arguments: PROFILE PATTERN EVENT_COUNT");
    let profile = &arguments[1];
    let pattern = &arguments[2];
    let count: usize = arguments[3].parse().unwrap();
    assert!(count >= 16);
    let context = LogContext { log_id: [19; 32], profile_id: [31; 32], base_height: 2 };
    let boundaries = [count / 16, count / 4, count / 2, count];
    let mut checkpoints = Vec::with_capacity(4);
    let mut append_samples = Vec::with_capacity(count);
    #[cfg(feature = "allocation-counter")]
    let initial_heap = { allocations::reset_peak(); allocations::live() };
    let mut archive = Archive::new(profile, context);
    let mut total_steps = 0;
    let mut max_steps = 0;
    for position in 0..count {
        let input = record(pattern, position);
        let start = Instant::now();
        let steps = archive.append(input);
        let checkpoint = archive.checkpoint(position + 1);
        let elapsed = start.elapsed().as_nanos() as u64;
        black_box(checkpoint);
        append_samples.push(elapsed);
        if boundaries.contains(&(position + 1)) { checkpoints.push(checkpoint); }
        total_steps += steps;
        max_steps = max_steps.max(steps);
    }
    assert_eq!(checkpoints.len(), 4);
    let heap_report = archive.heap_bytes();
    #[cfg(feature = "allocation-counter")]
    let (heap_measured, append_peak) = {
        let measured = allocations::live() - initial_heap;
        let peak = allocations::peak() - initial_heap;
        assert_eq!(heap_report, measured, "owned capacity report must match actual live allocation requests");
        (Some(measured), Some(peak))
    };
    #[cfg(not(feature = "allocation-counter"))]
    let (heap_measured, append_peak): (Option<usize>, Option<usize>) = (None, None);
    let pending_jobs = archive.pending_jobs();
    let mut queries = Vec::new();
    for checkpoint in checkpoints {
        for seed in [3u64, 11] {
            let position = (permute(seed) as usize) % checkpoint.count;
            for absent in [false, true] {
                let mut query_key = key(pattern, position);
                if absent { query_key[31] = 1; }
                // Warm the same query once. Allocation-counter runs are never used for timing.
                let warmup = archive.prove(checkpoint.count, &query_key);
                assert!(verify_history(&context, &checkpoint, &query_key, &warmup.proof));
                let expected: Vec<_> = (0..checkpoint.count).filter(|&p| key(pattern, p) == query_key).collect();
                assert!(warmup.proof.parts.iter().flat_map(|part| &part.records)
                    .map(|entry| entry.position).eq(expected.iter().copied()));
                let proof_hash = fingerprint(&warmup.proof);
                let work = warmup.work;
                drop(warmup);
                let mut generate_samples = Vec::with_capacity(5);
                let mut verify_samples = Vec::with_capacity(5);
                for _ in 0..5 {
                    let start = Instant::now();
                    let generated = archive.prove(checkpoint.count, &query_key);
                    generate_samples.push(start.elapsed().as_nanos() as u64);
                    let start = Instant::now();
                    let valid = verify_history(&context, &checkpoint, &query_key, &generated.proof);
                    verify_samples.push(start.elapsed().as_nanos() as u64);
                    assert!(black_box(valid));
                    assert_eq!(fingerprint(&generated.proof), proof_hash);
                }
                queries.push(json!({"t": checkpoint.count, "seed": seed, "absent": absent,
                    "checkpoint": hex(&checkpoint.digest), "proof_sha256": proof_hash,
                    "output_records": expected.len(), "catalogs": work.catalogs,
                    "path_steps": work.catalog_path_steps, "recovered_entries": work.recovered_entries,
                    "routing_jumps": work.routing_jumps, "group_node_visits": work.group_node_visits,
                    "generate_ns": generate_samples, "verify_ns": verify_samples}));
            }
        }
    }
    assert_eq!(heap_report, archive.heap_bytes());
    assert_eq!(pending_jobs, archive.pending_jobs());
    println!("{}", json!({"profile": profile, "pattern": pattern, "n": count,
        "allocation_counter": cfg!(feature = "allocation-counter"), "base_height": 2,
        "event_payload_bytes": 49, "heap_report": heap_report, "heap_measured": heap_measured,
        "append_peak": append_peak, "pending_jobs": pending_jobs,
        "total_steps": total_steps, "max_steps": max_steps, "append_ns": append_samples,
        "queries": queries}));
}
