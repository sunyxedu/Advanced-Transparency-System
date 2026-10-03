//! Complete raw producer plus one current-only auditor. Allocation/work only;
//! no timing, entropy theorem, certificate retention or SOTA claim.
use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use std::fmt::{self, Write};
use ats_counter_certificates_research::*;
use sha2::{Digest, Sha256};
#[allow(dead_code)]
#[path = "support/raw_query_fixture.rs"] mod fixture;
use fixture::{Mapper, labels, raw};

struct Accounting;
static LIVE: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);
static CALLS: AtomicUsize = AtomicUsize::new(0);
fn added(bytes: usize) { let now = LIVE.fetch_add(bytes, Relaxed) + bytes; PEAK.fetch_max(now, Relaxed); }
unsafe impl GlobalAlloc for Accounting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let p = unsafe { System.alloc(layout) }; if !p.is_null() { added(layout.size()); CALLS.fetch_add(1, Relaxed); } p
    }
    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        let p = unsafe { System.alloc_zeroed(layout) }; if !p.is_null() { added(layout.size()); CALLS.fetch_add(1, Relaxed); } p
    }
    unsafe fn dealloc(&self, p: *mut u8, layout: Layout) { unsafe { System.dealloc(p, layout) }; LIVE.fetch_sub(layout.size(), Relaxed); }
    unsafe fn realloc(&self, p: *mut u8, layout: Layout, size: usize) -> *mut u8 {
        let result = unsafe { System.realloc(p, layout, size) };
        if !result.is_null() {
            if size >= layout.size() { added(size - layout.size()); } else { LIVE.fetch_sub(layout.size() - size, Relaxed); }
            CALLS.fetch_add(1, Relaxed);
        } result
    }
}
#[global_allocator] static ALLOCATOR: Accounting = Accounting;

struct Numbers<'a>(&'a [(&'static str, u128)]);
impl fmt::Display for Numbers<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_char('{')?;
        for (i, (key, value)) in self.0.iter().enumerate() { if i != 0 { f.write_char(',')?; } write!(f, "\"{key}\":{value}")?; }
        f.write_char('}')
    }
}
macro_rules! numbers { ($($name:ident: $value:expr),* $(,)?) => { Numbers(&[$((stringify!($name), $value as u128)),*]) }; }
fn arguments() -> (&'static str, RawIndexProfile, &'static str, usize) {
    let mut args = std::env::args().skip(1);
    let (name, profile) = match args.next().as_deref() {
        Some("persistent") => ("persistent", RawIndexProfile::Persistent),
        Some("capped") => ("capped", RawIndexProfile::CappedChain { failure_bits: 128 }), _ => panic!("backend"),
    };
    let pattern = match args.next().as_deref() {
        Some("fresh") => "fresh", Some("hot") => "hot", Some("mixed4096") => "mixed4096", Some("fanout") => "fanout", _ => panic!("pattern"),
    };
    let count = args.next().expect("count").parse().expect("integer count"); assert!(args.next().is_none()); (name, profile, pattern, count)
}
fn seed(interval: Interval, attempt: usize) -> Option<Hash> {
    let mut h = Sha256::new(); h.update(b"ats-set-chain-raw/capacity-seed-fixture/v1\0");
    h.update((interval.start as u64).to_be_bytes()); h.update(interval.height.to_be_bytes()); h.update((attempt as u64).to_be_bytes());
    Some(h.finalize().into())
}

#[derive(Clone, Copy)]
enum AuditMemory { Persistent(RawStreamingAuditMemory), Capped(RawStreamingCappedMemory) }
impl AuditMemory {
    fn heap(self) -> usize { match self { Self::Persistent(m) => m.heap_bytes(), Self::Capped(m) => m.heap_bytes() } }
    fn source_levels(self) -> usize { match self { Self::Persistent(m) => m.source_levels, Self::Capped(m) => m.source_levels } }
}
impl fmt::Display for AuditMemory {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::Persistent(m) => write!(f, "{{\"components\":{},\"counts\":{}}}", numbers! {
                current_leaves: m.index.map.leaves, current_branches: m.index.map.branches,
                chronology_frontier: m.index.chronology_frontier, source_frontier: m.source_frontier,
            }, numbers! { leaf_nodes: m.index.map.leaf_nodes, branch_nodes: m.index.map.branch_nodes,
                chronology_levels: m.index.chronology_levels, chronology_peaks: m.index.chronology_peaks,
                source_levels: m.source_levels, source_peaks: m.source_peaks }),
            Self::Capped(m) => { let a = m.index.audit; let c = m.index.control; let h = a.heads.capture;
                write!(f, "{{\"components\":{},\"counts\":{}}}", numbers! {
                    heads: h.row_heap_bytes, directory: h.branch_heap_bytes, captured_saves: h.saved_heap_bytes,
                    snapshot_pending: a.heads.pending.heap_bytes(), frontier: a.frontier_heap_bytes,
                    recent_roots: a.root_heap_bytes, publication: a.publication.heap_bytes(),
                    levels: c.row_heap_bytes, queued_runs: c.queue_heap_bytes, active_jobs: c.job_heap_bytes,
                    source_frontier: m.source_frontier,
                }, numbers! { heads: h.keys, saved_slots: h.saved_slots, saved_live: h.saved_live,
                    recent_roots: a.cached_roots, root_heights: a.root_heights,
                    heights: c.height_rows, queued_runs: c.queued_runs, live_entries: c.queued_rows,
                    entry_capacity: c.queued_row_capacity, queued_mass: c.queued_mass, job_mass: c.job_mass,
                    pending_jobs: c.pending_jobs, pending_classifications: c.pending_classifications,
                    source_levels: m.source_levels, source_peaks: m.source_peaks })
            }
        }
    }
}
struct ProducerMemory(RawLogMemory);
impl fmt::Display for ProducerMemory {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let m = self.0;
        write!(f, "{{\"common\":{},\"index\":", numbers! { source_tree: m.source_tree, boundaries: m.boundaries,
            event_metadata: m.event_metadata, record_descriptors: m.record_descriptors, record_payloads: m.record_payloads })?;
        match m.index {
            RawIndexMemory::Persistent(m) => write!(f, "{}", numbers! { map_leaves: m.map.leaves, map_branches: m.map.branches,
                map_snapshots: m.map.snapshots, events: m.map.events, posting_objects: m.map.posting_objects,
                posting_tails: m.map.posting_tails, chronology_leaves: m.chronology.leaf_hashes,
                chronology_internal: m.chronology.internal_hashes, chronology_checkpoints: m.chronology.checkpoints, chronology_frontier: m.chronology.frontier })?,
            RawIndexMemory::CappedChain(m) => { let a = m.archive; let c = m.control; let h = a.heads;
                write!(f, "{}", numbers! {
                    source: h.source_heap_bytes, postings: h.posting_heap_bytes,
                    heads: h.capture.row_heap_bytes, directory: h.capture.branch_heap_bytes, captured_saves: h.capture.saved_heap_bytes,
                    snapshot_rows: h.snapshots.row_heap_bytes, snapshot_nodes: h.snapshots.node_heap_bytes,
                    snapshot_descriptors: h.snapshots.descriptor_heap_bytes, snapshot_frontier: h.snapshots.frontier_heap_bytes,
                    nodes: a.node_heap_bytes, table_headers: a.table_heap_bytes, helpers: a.helper_heap_bytes,
                    frontier: a.frontier_heap_bytes, publication: a.publication.heap_bytes(),
                    levels: c.row_heap_bytes, queued_runs: c.queue_heap_bytes, active_jobs: c.job_heap_bytes })?;
            }
            RawIndexMemory::Compact(_) | RawIndexMemory::Perfect(_) | RawIndexMemory::SetChain(_) => unreachable!(),
        }
        f.write_char('}')
    }
}

#[derive(Default)]
struct Ledger {
    raw_bytes: usize, labels: usize, label_bytes: usize, raw_hash_bytes: usize, label_hash_bytes: usize, event_hash_bytes: usize,
    source_parents: usize, source_folds: usize, source_visits: usize, source_growth: usize, mapping_comparisons: usize,
    producer_hashes: usize, producer_steps: usize, producer_bound: u128, producer_visits: usize, producer_descriptors: usize,
    copied_branches: usize, producer_branch_reads: usize, producer_key_bytes: usize, producer_event_reads: usize,
    transcript_hashes: usize, transcript_heights: usize, transcript_seeds: usize,
    transcript_metadata: usize, transcript_geometry: usize, transcript_allocations: usize, transcript_capacity: usize,
    transcript_bytes: u128, transcript_compressions: u128,
    audit_hashes: usize, audit_steps: usize, audit_bound: u128, audit_visits: usize, maximum_producer_steps: usize, maximum_audit_steps: usize,
    rehashed_branches: usize, new_map_nodes: usize, maximum_map_path_capacity: usize,
    run_allocations: usize, level_growth: usize, seed_reads: usize, disclosures: usize, root_reads: usize, root_writes: usize,
    pending_audit_boundaries: usize, maximum_audit_pending: usize, raw_descriptor_growth: usize,
}
enum Audit { Persistent(RawStreamingPersistentAudit<Mapper>), Capped(RawStreamingCappedAudit<Mapper>) }
impl Audit {
    fn new(ctx: RawLogContext) -> Self { match ctx.profile {
        RawIndexProfile::Persistent => Self::Persistent(RawStreamingPersistentAudit::new(ctx, Mapper).unwrap()),
        RawIndexProfile::CappedChain { .. } => Self::Capped(RawStreamingCappedAudit::new(ctx, Mapper).unwrap()), _ => unreachable!(),
    } }
    fn setup(&self) -> RawSetupWork { match self { Self::Persistent(a) => a.setup_work(), Self::Capped(a) => a.setup_work() } }
    fn memory(&self) -> AuditMemory { match self { Self::Persistent(a) => AuditMemory::Persistent(a.memory()), Self::Capped(a) => AuditMemory::Capped(a.memory()) } }
    fn hashes(&self) -> usize { match self { Self::Persistent(a) => a.index_construction_hashes(), Self::Capped(a) => a.index_construction_hashes() } }
    fn checkpoint(&self) -> RawLogCheckpoint { match self { Self::Persistent(a) => a.checkpoint().unwrap(), Self::Capped(a) => a.checkpoint().unwrap() } }
    fn capped_work(&self) -> (CappedAuditWork, CappedControlWork) { match self { Self::Capped(a) => a.capped_construction_work(), _ => (CappedAuditWork::default(), CappedControlWork::default()) } }
    fn advance(&mut self, producer: &RawLogArchive<Mapper>, input: &[u8], cp: RawLogCheckpoint, pw: RawAppendWork, total: &mut Ledger) {
        let before = self.hashes();
        let (actual, projection, source, index_hashes, transcript) = match self {
            Self::Persistent(a) => {
                let (ts, tw) = producer.transcript(cp.source_count).unwrap(); let (actual, w) = a.advance(input, &ts, cp).unwrap();
                assert_eq!(w.index.hashes(), pw.index_hashes); assert_eq!(w.index.events, pw.events);
                assert_eq!(w.index.map.rehashed_branches, pw.persistent_copied_branches);
                assert_eq!(w.index.map.branch_reads, pw.persistent_branch_reads); assert_eq!(w.index.map.key_bytes_scanned, pw.persistent_key_bytes);
                total.rehashed_branches += w.index.map.rehashed_branches; total.new_map_nodes += w.index.map.new_leaves + w.index.map.new_branches;
                total.maximum_map_path_capacity = total.maximum_map_path_capacity.max(w.index.map.temporary_path_capacity);
                (actual, w.projection, w.source, w.index.hashes(), tw)
            }
            Self::Capped(a) => {
                let (ts, tw) = producer.capped_transcript(cp.source_count).unwrap(); let (actual, w) = a.advance(input, &ts, cp).unwrap();
                assert!(w.index.capped.service_steps as u128 <= w.index.capped.service_bound); assert_eq!(w.disclosures, tw.seed_reads);
                total.audit_steps += w.index.capped.service_steps; total.audit_bound += w.index.capped.service_bound; total.audit_visits += w.index.capped.control_visits;
                total.maximum_audit_steps = total.maximum_audit_steps.max(w.index.capped.service_steps);
                total.seed_reads += w.disclosures; total.disclosures += w.disclosures; total.run_allocations += w.index.capped.leaf_run_allocations;
                total.level_growth += w.index.index_descriptors_at_growth; total.root_reads += w.index.capped.publication_root_reads; total.root_writes += w.recent_roots_written;
                let state = a.memory().index; let m = state.control; let d = state.audit.heads.capture.keys;
                assert!(m.queued_mass < 8 * d && m.job_mass < 2 * d && m.queued_row_capacity <= 2 * m.queued_rows);
                assert!(m.pending_classifications <= 2 * m.height_rows); assert!(m.pending_jobs <= m.height_rows && m.queued_runs <= 4 * m.height_rows && state.audit.cached_roots <= 4 * state.audit.root_heights);
                total.pending_audit_boundaries += usize::from(m.pending_jobs != 0); total.maximum_audit_pending = total.maximum_audit_pending.max(m.pending_jobs);
                (actual, w.projection, w.source, w.index.index_hashes, tw)
            }
        };
        assert_eq!(actual, cp); assert_eq!(self.hashes() - before, index_hashes);
        assert_eq!((projection.mapper_output_labels, projection.label_bytes, projection.distinct_labels, projection.events),
            (pw.mapper_output_labels, pw.label_bytes, pw.distinct_labels, pw.events));
        assert_eq!((projection.label_hash_bytes, projection.event_hash_bytes, projection.key_comparisons),
            (pw.label_hash_bytes, pw.event_hash_bytes, pw.key_comparisons));
        assert_eq!(projection.source_leaf_hash_bytes + source.leaf_hash_bytes, pw.source_leaf_hash_bytes);
        assert_eq!((source.parent_hashes, source.root_fold_hashes), (pw.source_parent_hashes, pw.source_root_fold_hashes));
        assert_eq!(source.levels_visited, self.memory().source_levels());
        total.audit_hashes += index_hashes; total.source_visits += source.levels_visited; total.source_growth += source.items_at_growth;
        total.mapping_comparisons += projection.key_comparisons;
        total.transcript_hashes += transcript.checkpoint_rehashes; total.transcript_heights += transcript.height_visits; total.transcript_seeds += transcript.seed_reads;
        total.transcript_metadata += transcript.metadata_reads; total.transcript_geometry += transcript.geometry_intervals;
        total.transcript_allocations += transcript.allocations; total.transcript_capacity += transcript.capacity_bytes;
        total.transcript_bytes += transcript.hashed_bytes; total.transcript_compressions += transcript.sha256_compressions;
    }
}

fn check_queries(archive: &RawLogArchive<Mapper>, pattern: &str) -> (usize, usize, usize) {
    let n = archive.len(); let mut queries = 0; let mut suffixes = 0; let mut extensions = 0;
    for count in std::collections::BTreeSet::from([0, n / 2, n]) {
        let cp = archive.checkpoint(count).unwrap();
        for label in std::collections::BTreeSet::from([0u64, (n / 2) as u64, n.saturating_sub(1) as u64, 4095, 4096, u64::MAX]) {
            let expected: Vec<_> = (0..count).filter(|&i| { let (keys, len) = labels(i, pattern); keys[..len].contains(&label) }).collect();
            let (history, _) = archive.prove_history(count, &label.to_be_bytes()).unwrap();
            let values = verify_raw_history(archive.context(), cp, &label.to_be_bytes(), &history).unwrap();
            assert_eq!(values.iter().map(|v| v.position).collect::<Vec<_>>(), expected);
            for value in values { assert_eq!(value.leaf_input, raw(value.position, pattern)); }
            let (latest, work) = archive.prove_latest(count, &label.to_be_bytes()).unwrap();
            let last = verify_raw_latest(archive.context(), cp, &label.to_be_bytes(), &latest).unwrap();
            assert_eq!(last.map(|v| v.position), expected.last().copied()); if let Some(last) = last { assert_eq!(last.leaf_input, raw(last.position, pattern)); }
            match work.index { RawIndexQueryWork::CappedChain(w) => assert_eq!(w.lookup.output_records, 0), RawIndexQueryWork::Persistent(w) => assert_eq!(w.posting_reads, 0), _ => unreachable!() }
            for start in [0, count / 2, count, count + 1] {
                assert_eq!(verify_raw_suffix_absence(archive.context(), cp, &label.to_be_bytes(), start, &latest),
                    start <= count && expected.last().is_none_or(|&position| position < start)); suffixes += 1;
            }
            queries += 1;
        }
        let extension = archive.prove_extension(count, n).unwrap();
        assert!(verify_raw_extension(archive.context(), cp, archive.checkpoint(n).unwrap(), &extension)); extensions += 1;
    }
    (queries, suffixes, extensions)
}


#[derive(Default)]
struct CappedWork { chronology: CappedChronologyWork, control: CappedControlWork, heads: HeadCaptureWork,
    snapshot: HeadSnapshotBuildWork, hashes: usize, bytes: u128, compressions: u128 }
impl CappedWork {
    fn producer(w: CappedArchiveWork, control: CappedControlWork) -> Self {
        Self { chronology: w.chronology, control, heads: w.heads.capture, snapshot: w.heads.snapshots.build,
            hashes: w.hashes(), bytes: w.hashed_bytes(), compressions: w.sha256_compressions() }
    }
    fn audit(w: CappedAuditWork, control: CappedControlWork) -> Self {
        Self { chronology: w.chronology, control, heads: w.heads.capture, snapshot: w.heads.snapshots,
            hashes: w.hashes(), bytes: w.hashed_bytes(), compressions: w.sha256_compressions() }
    }
}
impl fmt::Display for CappedWork {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let b = self.chronology; let c = self.control.service; let i = b.intervals; let h = self.heads; let s = self.snapshot;
        write!(f, "{}", numbers! {
            events: b.events, hashes: self.hashes, hashed_bytes: self.bytes, sha256_compressions: self.compressions,
            prepare_steps: i.prepare_steps, finalize_steps: i.finalize_steps, jobs: i.jobs, completed: i.completed,
            trial_attempts: i.trials, seed_requests: i.seed_requests, distinct_rows: i.distinct_rows,
            interval_allocations: i.allocations, interval_hashes: i.hashes, interval_hashed_bytes: i.hashed_bytes,
            interval_sha256_compressions: i.sha256_compressions,
            distinct_keys: h.inserts, directory_branches: h.search_branches + h.insertion_branches + h.predecessor_branches,
            key_comparisons: h.key_comparisons, key_bytes: h.key_bytes, differing_bytes: h.differing_bytes,
            captures: h.captures, saves: h.saves, save_reuses: h.save_reuses,
            snapshot_rows: s.rows, snapshot_carries: s.carries, snapshot_folds: s.final_folds,
            snapshot_hashes: s.hashes.hashes(), snapshot_node_writes: s.node_writes,
            full_nodes: b.full_nodes, plain_nodes: b.plain_nodes,
            classified: self.control.classified, full_classified: self.control.full_classified, plain_classified: self.control.plain_classified,
            classification_peeks: self.control.classification_peeks, classification_pops: self.control.classification_pops,
            peak_classification_len: self.control.peak_classification_len,
            leaf_run_allocations: b.leaf_run_allocations, publication_hashes: b.publication.hashes(),
            control_appends: c.appends, release_checks: c.release_checks, phase_checks: c.phase_checks, disclosure_checks: c.disclosure_checks,
            prepare_visits: c.prepare_visits, finalize_visits: c.finalize_visits, disclosed: c.disclosed,
            queue_pushes: c.queue_pushes, queue_pops: c.queue_pops, peak_queue_len: c.peak_queue_len,
            peak_live_jobs: c.peak_live_jobs, level_allocations: c.level_allocations, level_items_at_growth: c.level_items_at_growth
        })
    }
}

fn main() {
    let (backend, profile, pattern, count) = arguments(); assert_eq!(usize::BITS, 64);
    let initial = LIVE.load(Relaxed); let initial_calls = CALLS.load(Relaxed); PEAK.store(initial, Relaxed);
    let ctx = RawLogContext { source_id: [43; 32], source_format: [44; 32], mapper_id: Mapper.id(), profile };
    let mut producer = RawLogArchive::new(ctx, Mapper).unwrap(); let mut audit = Audit::new(ctx); let mut total = Ledger::default(); let mut seed_calls = 0;
    assert_eq!(producer.setup_work(), audit.setup()); assert_eq!(audit.setup().hashes(), if matches!(profile, RawIndexProfile::Persistent) { 9 } else { 10 });
    for position in 0..count {
        let input = raw(position, pattern); let before = producer.index_construction_hashes();
        let work = match profile {
            RawIndexProfile::Persistent => producer.append(&input, |_| panic!("unexpected baseline seed")).unwrap(),
            RawIndexProfile::CappedChain { .. } => producer.append_capped(&input, |i, a| { seed_calls += 1; seed(i, a) }).unwrap(), _ => unreachable!(),
        };
        assert_eq!(producer.index_construction_hashes() - before, work.index_hashes);
        assert!(work.capped.service_steps as u128 <= work.capped.service_bound);
        let cp = producer.checkpoint(position + 1).unwrap(); audit.advance(&producer, &input, cp, work, &mut total);
        total.raw_bytes += input.len(); total.labels += work.mapper_output_labels; total.label_bytes += work.label_bytes;
        total.raw_hash_bytes += work.source_leaf_hash_bytes; total.label_hash_bytes += work.label_hash_bytes; total.event_hash_bytes += work.event_hash_bytes;
        total.source_parents += work.source_parent_hashes; total.source_folds += work.source_root_fold_hashes;
        total.producer_hashes += work.index_hashes; total.producer_steps += work.capped.service_steps; total.producer_bound += work.capped.service_bound;
        total.maximum_producer_steps = total.maximum_producer_steps.max(work.capped.service_steps); total.producer_visits += work.capped.control_visits;
        total.producer_descriptors += work.index_descriptors_at_growth; total.copied_branches += work.persistent_copied_branches;
        total.producer_branch_reads += work.persistent_branch_reads; total.producer_key_bytes += work.persistent_key_bytes;
        total.producer_event_reads += work.persistent_source_event_reads; total.raw_descriptor_growth += work.storage.descriptor_items_at_growth;
    }
    let pm = producer.memory(); let am = audit.memory(); let cp = producer.checkpoint(count).unwrap(); let p = producer.capped_construction_work(); let (a, ac) = audit.capped_work();
    assert_eq!(audit.checkpoint(), cp); assert_eq!(pm.record_payloads, total.raw_bytes);
    assert_eq!(producer.index_construction_hashes(), producer.setup_work().index_initial_hashes + total.producer_hashes);
    assert_eq!(audit.hashes(), audit.setup().index_initial_hashes + total.audit_hashes);
    assert_eq!(total.transcript_seeds, total.seed_reads); assert!(total.seed_reads <= seed_calls);
    if let Some((p, c)) = p {
        assert_eq!(p.chronology.intervals.seed_requests, seed_calls); assert_eq!(p.hashes(), producer.index_construction_hashes()); assert_eq!(a.hashes(), audit.hashes());
        assert_eq!(p.chronology.intervals.prepare_steps + p.chronology.intervals.finalize_steps, total.producer_steps);
        assert_eq!(a.chronology.intervals.prepare_steps + a.chronology.intervals.finalize_steps, total.audit_steps);
        assert_eq!(c.service.prepare_visits + c.service.finalize_visits, total.producer_visits);
        assert_eq!(ac.service.prepare_visits + ac.service.finalize_visits, total.audit_visits);
        assert_eq!(c.service.release_checks + c.service.phase_checks + c.service.disclosure_checks, 3 * cp.index.count);
        assert_eq!(ac.service.release_checks + ac.service.phase_checks + ac.service.disclosure_checks, 2 * cp.index.count);
    } else { assert_eq!(seed_calls, 0); assert_eq!(total.copied_branches, total.rehashed_branches); }
    let (p, pc) = p.unwrap_or_default();
    let common_hashes = audit.setup().hashes() + 2 * count + total.labels + cp.index.count + total.source_parents + total.source_folds;
    let live = LIVE.load(Relaxed) - initial; let peak = PEAK.load(Relaxed) - initial; let calls = CALLS.load(Relaxed) - initial_calls;
    assert_eq!(live, pm.heap_bytes() + am.heap());
    // Query allocations and oracle scans occur after the construction snapshot.
    let (queries, suffixes, extensions) = check_queries(&producer, pattern);
    assert_eq!(LIVE.load(Relaxed) - initial, live); drop(audit); assert_eq!(LIVE.load(Relaxed) - initial, pm.heap_bytes());
    drop(producer); assert_eq!(LIVE.load(Relaxed), initial);
    println!(concat!("{{\"backend\":\"{}\",\"pattern\":\"{}\",\"source_root\":{:?},\"index_root\":{:?},",
        "\"common\":{},\"producer\":{},\"audit\":{},\"transcript\":{},\"allocation\":{},",
        "\"producer_memory\":{},\"audit_memory\":{},\"capped_producer\":{},\"capped_audit\":{},\"checks\":{},",
        "\"capacity_matches_allocator\":true,\"each_drop_matches_capacity\":true,\"drop_restores_live_bytes\":true,\"retained_certificates\":0}}"),
        backend, pattern, cp.source_root, cp.index.root,
        numbers! { raw_records: count, mapped_events: cp.index.count, raw_bytes: total.raw_bytes, mapper_output_labels: total.labels,
            label_bytes: total.label_bytes, source_leaf_hash_bytes_per_participant: total.raw_hash_bytes, label_hash_bytes_per_participant: total.label_hash_bytes,
            event_hash_bytes_per_participant: total.event_hash_bytes, source_parent_hashes_per_participant: total.source_parents,
            source_root_fold_hashes_per_participant: total.source_folds, current_source_levels_visited: total.source_visits,
            current_source_frontier_growth: total.source_growth, mapping_key_comparisons_per_participant: total.mapping_comparisons },
        numbers! { append_index_hashes: total.producer_hashes, total_hash_calls_excluding_seed_and_transcript: common_hashes + total.producer_hashes,
            interval_steps: total.producer_steps, interval_service_bound: total.producer_bound, maximum_interval_steps_per_raw: total.maximum_producer_steps,
            active_control_visits: total.producer_visits, index_descriptor_growth: total.producer_descriptors, raw_descriptor_growth: total.raw_descriptor_growth,
            copied_branches: total.copied_branches, persistent_branch_reads: total.producer_branch_reads, persistent_key_bytes: total.producer_key_bytes,
            persistent_source_event_reads: total.producer_event_reads, capacity_bytes: pm.heap_bytes(), inline_bytes: std::mem::size_of::<RawLogArchive<Mapper>>() },
        numbers! { append_index_hashes: total.audit_hashes, total_hash_calls_excluding_transcript: common_hashes + total.audit_hashes,
            interval_steps: total.audit_steps, interval_service_bound: total.audit_bound, maximum_interval_steps_per_raw: total.maximum_audit_steps,
            active_control_visits: total.audit_visits, rehashed_branches: total.rehashed_branches, new_map_nodes: total.new_map_nodes,
            maximum_map_path_capacity: total.maximum_map_path_capacity, run_allocations: total.run_allocations, level_growth: total.level_growth,
            root_reads: total.root_reads, root_writes: total.root_writes, pending_boundaries: total.pending_audit_boundaries,
            maximum_pending_jobs: total.maximum_audit_pending, capacity_bytes: am.heap(), inline_enum_bytes: std::mem::size_of::<Audit>() },
        numbers! { checkpoint_rehashes: total.transcript_hashes, height_visits: total.transcript_heights, seed_requests: seed_calls,
            accepted_seed_reads: total.seed_reads, disclosures: total.disclosures, fixture_seed_hash_calls: seed_calls,
            metadata_reads: total.transcript_metadata, geometry_intervals: total.transcript_geometry,
            allocations: total.transcript_allocations, capacity_bytes: total.transcript_capacity,
            hashed_bytes: total.transcript_bytes, sha256_compressions: total.transcript_compressions },
        numbers! { requested_live_bytes: live, combined_construction_peak_requested_bytes: peak, combined_construction_allocation_calls: calls },
        ProducerMemory(pm), am,
        CappedWork::producer(p, pc), CappedWork::audit(a, ac),
        numbers! { historical_history_latest_pairs: queries, suffix_predicates: suffixes, extensions: extensions });
}
