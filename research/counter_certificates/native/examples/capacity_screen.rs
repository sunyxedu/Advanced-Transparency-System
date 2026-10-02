//! Requested-allocation and construction-work screen, not a timing benchmark.
use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use ats_counter_certificates_research::*;
use sha2::{Digest, Sha256};

struct Accounting;
static LIVE: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);
static CALLS: AtomicUsize = AtomicUsize::new(0);

fn added(bytes: usize) {
    let now = LIVE.fetch_add(bytes, Relaxed) + bytes;
    PEAK.fetch_max(now, Relaxed);
}
unsafe impl GlobalAlloc for Accounting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let result = unsafe { System.alloc(layout) };
        if !result.is_null() { added(layout.size()); CALLS.fetch_add(1, Relaxed); }
        result
    }
    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        let result = unsafe { System.alloc_zeroed(layout) };
        if !result.is_null() { added(layout.size()); CALLS.fetch_add(1, Relaxed); }
        result
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) };
        LIVE.fetch_sub(layout.size(), Relaxed);
    }
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        let result = unsafe { System.realloc(ptr, layout, new_size) };
        if !result.is_null() {
            if new_size >= layout.size() { added(new_size - layout.size()); }
            else { LIVE.fetch_sub(layout.size() - new_size, Relaxed); }
            CALLS.fetch_add(1, Relaxed);
        }
        result
    }
}
#[global_allocator]
static ALLOCATOR: Accounting = Accounting;

fn arguments() -> (&'static str, &'static str, usize) {
    let mut args = std::env::args().skip(1);
    let backend = match args.next().as_deref() {
        Some("counter16") => "counter16", Some("persistent") => "persistent", _ => panic!("backend"),
    };
    let pattern = match args.next().as_deref() {
        Some("fresh") => "fresh", Some("hot") => "hot", Some("mixed4096") => "mixed4096", _ => panic!("pattern"),
    };
    let count = args.next().expect("count").parse().expect("integer count");
    assert!(args.next().is_none());
    (backend, pattern, count)
}
fn label_at(position: usize, pattern: &str) -> usize {
    match pattern { "fresh" => position, "hot" => 0, "mixed4096" => position % 4096, _ => unreachable!() }
}
fn key(label: usize) -> Hash {
    let mut hash = Sha256::new(); hash.update(b"ats-capacity/key/v1\0");
    hash.update((label as u64).to_be_bytes()); hash.finalize().into()
}
fn event(position: usize, pattern: &str) -> Event {
    let mut hash = Sha256::new(); hash.update(b"ats-capacity/record/v1\0");
    hash.update((position as u64).to_be_bytes());
    Event { key: key(label_at(position, pattern)), record: hash.finalize().into() }
}
fn seed(interval: Interval) -> BucketSeed {
    let mut bytes = [0u8; 80];
    for part in 0..5u32 {
        let mut hash = Sha256::new(); hash.update(b"ats-capacity/seed-fixture/v1\0");
        hash.update((interval.start as u64).to_be_bytes()); hash.update(interval.height.to_be_bytes()); hash.update(part.to_be_bytes());
        bytes[part as usize * 16..(part as usize + 1) * 16].copy_from_slice(&hash.finalize()[..16]);
    }
    BucketSeed::decode(bytes)
}
fn scan(count: usize, label: usize, pattern: &str) -> Vec<Occurrence> {
    (0..count).filter(|&position| label_at(position, pattern) == label)
        .map(|position| Occurrence { position, record: event(position, pattern).record }).collect()
}

#[derive(Clone, Copy)]
enum Details { Counter(ScheduledMemory), Persistent(BaselineMemory) }
impl std::fmt::Display for Details {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Counter(m) => write!(out,
                "{{\"checkpoints\":{},\"records_and_birth_refs\":{},\"directory\":{},\"nodes_and_levels\":{},\"counters\":{},\"batches\":{},\"frontier\":{},\"queued_runs\":{},\"active_jobs\":{},\"scheduler_levels\":{},\"publication\":{}}}",
                m.archive.checkpoints, m.archive.records_and_birth_refs, m.archive.directory, m.archive.nodes_and_levels,
                m.archive.counters, m.archive.batches, m.archive.frontier, m.queued_runs, m.active_jobs, m.levels, m.publication),
            Self::Persistent(m) => write!(out,
                "{{\"map_leaves\":{},\"map_branches\":{},\"map_snapshots\":{},\"events\":{},\"posting_objects\":{},\"posting_tails\":{},\"chronology_leaves\":{},\"chronology_internal\":{},\"chronology_checkpoints\":{},\"chronology_frontier\":{}}}",
                m.map.leaves, m.map.branches, m.map.snapshots, m.map.events, m.map.posting_objects, m.map.posting_tails,
                m.chronology.leaf_hashes, m.chronology.internal_hashes, m.chronology.checkpoints, m.chronology.frontier),
        }
    }
}
struct Report {
    live: usize, peak: usize, calls: usize, hashes: usize, distinct: usize, root: Hash, details: Details,
    copied_branches: usize, branch_reads: usize, max_copies: usize, max_job_steps: usize,
    job_steps: usize, bucket_additions: usize, counter_hashes: usize, pending_jobs: usize,
    seed_hash_calls: usize, history_checks: usize, latest_checks: usize,
}
fn measured(memory: usize, initial: usize, initial_calls: usize) -> (usize, usize, usize) {
    let live = LIVE.load(Relaxed).checked_sub(initial).unwrap();
    assert_eq!(live, memory, "independent allocator differs from archive capacity ledger");
    (live, PEAK.load(Relaxed) - initial, CALLS.load(Relaxed) - initial_calls)
}

fn counter(count: usize, pattern: &str, initial: usize, initial_calls: usize) -> Report {
    let context = ScheduledContext::new([43; 32], 2).unwrap();
    let mut archive = ScheduledArchive::new(context);
    let mut seed_calls = 0;
    let mut max_steps = 0;
    for position in 0..count {
        let work = archive.append(event(position, pattern), |interval| { seed_calls += 1; seed(interval) }).unwrap();
        assert!(work.job_steps as u128 <= work.job_step_limit);
        max_steps = max_steps.max(work.job_steps);
    }
    let memory = archive.memory();
    let (live, peak, calls) = measured(memory.heap_bytes(), initial, initial_calls);
    let build = archive.build_work();
    assert_eq!(build.index_hashes(), archive.work().job_hashes);
    assert!(archive.index_hashes() <= 156 * count + 3);
    assert_eq!(seed_calls, archive.work().jobs_started);
    let mut report = Report { live, peak, calls, hashes: archive.index_hashes(), distinct: archive.distinct(),
        root: archive.checkpoint(count).unwrap().root, details: Details::Counter(memory),
        copied_branches: 0, branch_reads: 0, max_copies: 0, max_job_steps: max_steps,
        job_steps: build.steps, bucket_additions: build.bucket_additions, counter_hashes: build.counter_hashes,
        pending_jobs: memory.pending_jobs, seed_hash_calls: 5 * seed_calls, history_checks: 0, latest_checks: 0 };
    // Proofs/expected answers are deliberately created after memory capture.
    for prefix in [0, count / 2, count] {
        let cp = archive.checkpoint(prefix).unwrap();
        for label in [0, 17, count + 999] {
            let query = key(label);
            let expected = scan(prefix, label, pattern);
            let (proof, _) = archive.prove_history(prefix, &query).unwrap();
            assert_eq!(verify_scheduled_history(context, cp, &query, &proof).as_deref(), Some(expected.as_slice()));
            report.history_checks += 1;
            let (latest, _) = archive.prove_latest(prefix, &query).unwrap();
            let actual = verify_scheduled_latest(context, cp, &query, &latest).unwrap()
                .map(|item| Occurrence { position: item.position, record: item.event.record });
            assert_eq!(actual, expected.last().copied());
            report.latest_checks += 1;
        }
    }
    drop(archive);
    assert_eq!(LIVE.load(Relaxed), initial, "retained allocation after dropping counter archive/proofs");
    report
}

fn persistent(count: usize, pattern: &str, initial: usize, initial_calls: usize) -> Report {
    let context = [43; 32];
    let mut archive = PersistentHistoryArchive::new(context);
    let mut max_copies = 0;
    for position in 0..count {
        let work = archive.append(event(position, pattern)).unwrap();
        max_copies = max_copies.max(work.map.copied_branches);
    }
    let memory = archive.memory();
    let (live, peak, calls) = measured(memory.heap_bytes(), initial, initial_calls);
    let map = archive.map_work();
    assert_eq!(archive.index_hashes(), 6 + 8 * count + archive.distinct() + map.copied_branches - count.count_ones() as usize);
    assert!(map.copied_branches <= 256 * count);
    let mut report = Report { live, peak, calls, hashes: archive.index_hashes(), distinct: archive.distinct(),
        root: archive.checkpoint(count).unwrap().root, details: Details::Persistent(memory),
        copied_branches: map.copied_branches, branch_reads: map.branch_reads, max_copies,
        max_job_steps: 0, job_steps: 0, bucket_additions: 0, counter_hashes: 0, pending_jobs: 0,
        seed_hash_calls: 0, history_checks: 0, latest_checks: 0 };
    for prefix in [0, count / 2, count] {
        let cp = archive.checkpoint(prefix).unwrap();
        for label in [0, 17, count + 999] {
            let query = key(label);
            let expected = scan(prefix, label, pattern);
            let (proof, _) = archive.prove_history(prefix, &query).unwrap();
            assert_eq!(verify_baseline_history(&context, cp, &query, &proof), Some(expected.as_slice()));
            report.history_checks += 1;
            let (latest, _) = archive.prove_latest(prefix, &query).unwrap();
            assert_eq!(verify_baseline_latest(&context, cp, &query, &latest), Some(expected.last().copied()));
            report.latest_checks += 1;
        }
    }
    drop(archive);
    assert_eq!(LIVE.load(Relaxed), initial, "retained allocation after dropping persistent archive/proofs");
    report
}

fn main() {
    let (backend, pattern, count) = arguments();
    assert_eq!(usize::BITS, 64, "this concrete screen fixes 64-bit references");
    let initial = LIVE.load(Relaxed);
    let initial_calls = CALLS.load(Relaxed);
    PEAK.store(initial, Relaxed);
    let r = match backend {
        "counter16" => counter(count, pattern, initial, initial_calls),
        "persistent" => persistent(count, pattern, initial, initial_calls), _ => unreachable!(),
    };
    println!(concat!("{{\"backend\":\"{}\",\"pattern\":\"{}\",\"mapped_events\":{},\"distinct_keys\":{},",
        "\"requested_live_bytes\":{},\"construction_peak_requested_bytes\":{},\"construction_allocation_calls\":{},",
        "\"index_hash_calls\":{},\"fixture_event_hash_calls\":{},\"fixture_seed_hash_calls\":{},",
        "\"copied_map_branches\":{},\"map_branch_reads\":{},\"max_append_copied_branches\":{},",
        "\"interval_job_steps\":{},\"max_append_job_steps\":{},\"bucket_additions\":{},\"counter_hashes\":{},\"pending_jobs\":{},",
        "\"history_checks\":{},\"latest_checks\":{},\"capacity_matches_allocator\":true,\"drop_restores_live_bytes\":true,",
        "\"checkpoint_root\":{:?},\"capacity_components\":{}}}"),
        backend, pattern, count, r.distinct, r.live, r.peak, r.calls, r.hashes, 2 * count, r.seed_hash_calls,
        r.copied_branches, r.branch_reads, r.max_copies, r.job_steps, r.max_job_steps, r.bucket_additions,
        r.counter_hashes, r.pending_jobs, r.history_checks, r.latest_checks, r.root, r.details);
}
