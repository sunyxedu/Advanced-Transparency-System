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
        Some("perfect2") => ("perfect2", RawIndexProfile::Perfect { max_keys: 2, failure_bits: 128 }),
        Some("perfect4") => ("perfect4", RawIndexProfile::Perfect { max_keys: 4, failure_bits: 128 }), _ => panic!("backend"),
    };
    let pattern = match args.next().as_deref() {
        Some("fresh") => "fresh", Some("hot") => "hot", Some("mixed4096") => "mixed4096", Some("fanout") => "fanout", _ => panic!("pattern"),
    };
    let count = args.next().expect("count").parse().expect("integer count"); assert!(args.next().is_none()); (name, profile, pattern, count)
}
fn seed(interval: Interval, attempt: usize) -> Option<Hash> {
    let mut h = Sha256::new(); h.update(b"ats-perfect-raw/capacity-seed-fixture/v1\0");
    h.update((interval.start as u64).to_be_bytes()); h.update(interval.height.to_be_bytes()); h.update((attempt as u64).to_be_bytes());
    Some(h.finalize().into())
}

#[derive(Clone, Copy)]
enum AuditMemory { Persistent(RawStreamingAuditMemory), Perfect(RawStreamingPerfectMemory) }
impl AuditMemory {
    fn heap(self) -> usize { match self { Self::Persistent(m) => m.heap_bytes(), Self::Perfect(m) => m.heap_bytes() } }
    fn source_levels(self) -> usize { match self { Self::Persistent(m) => m.source_levels, Self::Perfect(m) => m.source_levels } }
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
            Self::Perfect(m) => write!(f, "{{\"components\":{},\"counts\":{}}}", numbers! {
                levels: m.index.levels, queued_entries: m.index.queued_entries, active_jobs: m.index.active_jobs,
                publication: m.index.publication, source_frontier: m.source_frontier,
            }, numbers! { live_entries: m.index.live_entries, entry_capacity: m.index.entry_capacity,
                recent_roots: m.index.recent_roots, heights: m.index.heights, queued_runs: m.index.queued_runs,
                pending_jobs: m.index.pending_jobs, pending_disclosures: m.index.pending_disclosures,
                source_levels: m.source_levels, source_peaks: m.source_peaks }),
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
            RawIndexMemory::Perfect(m) => { let a = m.archive; write!(f, "{}", numbers! {
                events: a.events, checkpoints: a.checkpoints, directory: a.directory, slots: a.slots, terminal_roots: a.terminal_roots,
                small_nodes: a.small_nodes, small_entries: a.small_entries, large_nodes: a.large_nodes, table_buffers: a.table_buffers,
                representative_buffers: a.representative_buffers, inverse_buffers: a.inverse_buffers, batch_buffers: a.batch_buffers,
                frontier: a.frontier, levels: m.levels, queued_runs: m.queued_runs, active_jobs: m.active_jobs, publication: m.publication })?; }
            RawIndexMemory::Compact(_) | RawIndexMemory::SetChain(_) | RawIndexMemory::CappedChain(_) => unreachable!(),
        }
        f.write_char('}')
    }
}

#[derive(Default)]
struct Ledger {
    raw_bytes: usize, labels: usize, label_bytes: usize, raw_hash_bytes: usize, label_hash_bytes: usize, event_hash_bytes: usize,
    source_parents: usize, source_folds: usize, source_visits: usize, source_growth: usize, mapping_comparisons: usize,
    producer_hashes: usize, producer_steps: usize, producer_bound: u128, producer_heights: usize, producer_descriptors: usize,
    copied_branches: usize, producer_branch_reads: usize, producer_key_bytes: usize, producer_event_reads: usize,
    transcript_hashes: usize, transcript_heights: usize, transcript_seeds: usize,
    audit_hashes: usize, audit_steps: usize, audit_bound: u128, audit_heights: usize, maximum_producer_steps: usize, maximum_audit_steps: usize,
    rehashed_branches: usize, new_map_nodes: usize, maximum_map_path_capacity: usize,
    run_allocations: usize, level_growth: usize, seed_reads: usize, disclosures: usize, root_reads: usize, root_writes: usize,
    pending_audit_boundaries: usize, maximum_audit_pending: usize, raw_descriptor_growth: usize,
}
enum Audit { Persistent(RawStreamingPersistentAudit<Mapper>), Perfect(RawStreamingPerfectAudit<Mapper>) }
impl Audit {
    fn new(ctx: RawLogContext) -> Self { match ctx.profile {
        RawIndexProfile::Persistent => Self::Persistent(RawStreamingPersistentAudit::new(ctx, Mapper).unwrap()),
        RawIndexProfile::Perfect { .. } => Self::Perfect(RawStreamingPerfectAudit::new(ctx, Mapper).unwrap()), _ => unreachable!(),
    } }
    fn setup(&self) -> RawSetupWork { match self { Self::Persistent(a) => a.setup_work(), Self::Perfect(a) => a.setup_work() } }
    fn memory(&self) -> AuditMemory { match self { Self::Persistent(a) => AuditMemory::Persistent(a.memory()), Self::Perfect(a) => AuditMemory::Perfect(a.memory()) } }
    fn hashes(&self) -> usize { match self { Self::Persistent(a) => a.index_construction_hashes(), Self::Perfect(a) => a.index_construction_hashes() } }
    fn checkpoint(&self) -> RawLogCheckpoint { match self { Self::Persistent(a) => a.checkpoint().unwrap(), Self::Perfect(a) => a.checkpoint().unwrap() } }
    fn perfect_work(&self) -> PerfectAuditWork { match self { Self::Perfect(a) => a.perfect_construction_work(), _ => PerfectAuditWork::default() } }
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
            Self::Perfect(a) => {
                let (ts, tw) = producer.perfect_transcript(cp.source_count).unwrap(); let (actual, w) = a.advance(input, &ts, cp).unwrap();
                assert!(w.perfect_service_steps as u128 <= w.perfect_service_bound); assert_eq!(w.seed_reads, tw.seed_reads);
                total.audit_steps += w.perfect_service_steps; total.audit_bound += w.perfect_service_bound; total.audit_heights += w.perfect_height_visits;
                total.maximum_audit_steps = total.maximum_audit_steps.max(w.perfect_service_steps);
                total.seed_reads += w.seed_reads; total.disclosures += w.disclosures; total.run_allocations += w.source_run_allocations;
                total.level_growth += w.level_items_at_growth; total.root_reads += w.recent_root_reads; total.root_writes += w.recent_roots_written;
                let m = a.memory().index; assert!(m.pending_jobs <= m.heights && m.queued_runs <= 4 * m.heights && m.recent_roots <= 4 * m.heights);
                total.pending_audit_boundaries += usize::from(m.pending_jobs != 0); total.maximum_audit_pending = total.maximum_audit_pending.max(m.pending_jobs);
                (actual, w.projection, w.source, w.index_hashes, tw)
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
            match work.index { RawIndexQueryWork::Perfect(w) => assert_eq!(w.output, 0), RawIndexQueryWork::Persistent(w) => assert_eq!(w.posting_reads, 0), _ => unreachable!() }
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

fn main() {
    let (backend, profile, pattern, count) = arguments(); assert_eq!(usize::BITS, 64);
    let initial = LIVE.load(Relaxed); let initial_calls = CALLS.load(Relaxed); PEAK.store(initial, Relaxed);
    let ctx = RawLogContext { source_id: [43; 32], source_format: [44; 32], mapper_id: Mapper.id(), profile };
    let mut producer = RawLogArchive::new(ctx, Mapper).unwrap(); let mut audit = Audit::new(ctx); let mut total = Ledger::default(); let mut seed_calls = 0;
    assert_eq!(producer.setup_work(), audit.setup()); assert_eq!(audit.setup().hashes(), 9);
    for position in 0..count {
        let input = raw(position, pattern); let before = producer.index_construction_hashes();
        let work = match profile {
            RawIndexProfile::Persistent => producer.append(&input, |_| panic!("unexpected baseline seed")).unwrap(),
            RawIndexProfile::Perfect { .. } => producer.append_perfect(&input, |i, a| { seed_calls += 1; seed(i, a) }).unwrap(), _ => unreachable!(),
        };
        assert_eq!(producer.index_construction_hashes() - before, work.index_hashes);
        assert!(work.perfect_service_steps as u128 <= work.perfect_service_bound);
        let cp = producer.checkpoint(position + 1).unwrap(); audit.advance(&producer, &input, cp, work, &mut total);
        total.raw_bytes += input.len(); total.labels += work.mapper_output_labels; total.label_bytes += work.label_bytes;
        total.raw_hash_bytes += work.source_leaf_hash_bytes; total.label_hash_bytes += work.label_hash_bytes; total.event_hash_bytes += work.event_hash_bytes;
        total.source_parents += work.source_parent_hashes; total.source_folds += work.source_root_fold_hashes;
        total.producer_hashes += work.index_hashes; total.producer_steps += work.perfect_service_steps; total.producer_bound += work.perfect_service_bound;
        total.maximum_producer_steps = total.maximum_producer_steps.max(work.perfect_service_steps); total.producer_heights += work.perfect_height_visits;
        total.producer_descriptors += work.index_descriptors_at_growth; total.copied_branches += work.persistent_copied_branches;
        total.producer_branch_reads += work.persistent_branch_reads; total.producer_key_bytes += work.persistent_key_bytes;
        total.producer_event_reads += work.persistent_source_event_reads; total.raw_descriptor_growth += work.storage.descriptor_items_at_growth;
    }
    let pm = producer.memory(); let am = audit.memory(); let cp = producer.checkpoint(count).unwrap(); let p = producer.perfect_construction_work(); let a = audit.perfect_work();
    assert_eq!(audit.checkpoint(), cp); assert_eq!(pm.record_payloads, total.raw_bytes);
    assert_eq!(producer.index_construction_hashes(), producer.setup_work().index_initial_hashes + total.producer_hashes);
    assert_eq!(audit.hashes(), audit.setup().index_initial_hashes + total.audit_hashes);
    assert_eq!(total.transcript_seeds, total.seed_reads); assert!(total.seed_reads <= seed_calls);
    if let Some(p) = p {
        assert_eq!(p.seed_requests, seed_calls); assert_eq!(p.index_hashes(), producer.index_construction_hashes()); assert_eq!(a.index_hashes(), audit.hashes());
        assert_eq!(p.interval_prepare_steps + p.interval_finalize_steps, total.producer_steps);
        assert_eq!(a.interval_prepare_steps + a.interval_finalize_steps, total.audit_steps);
    } else { assert_eq!(seed_calls, 0); assert_eq!(total.copied_branches, total.rehashed_branches); }
    let p = p.unwrap_or_default();
    let common_hashes = audit.setup().hashes() + 2 * count + total.labels + cp.index.count + total.source_parents + total.source_folds;
    let live = LIVE.load(Relaxed) - initial; let peak = PEAK.load(Relaxed) - initial; let calls = CALLS.load(Relaxed) - initial_calls;
    assert_eq!(live, pm.heap_bytes() + am.heap());
    // Query allocations and oracle scans occur after the construction snapshot.
    let (queries, suffixes, extensions) = check_queries(&producer, pattern);
    assert_eq!(LIVE.load(Relaxed) - initial, live); drop(audit); assert_eq!(LIVE.load(Relaxed) - initial, pm.heap_bytes());
    drop(producer); assert_eq!(LIVE.load(Relaxed), initial);
    println!(concat!("{{\"backend\":\"{}\",\"pattern\":\"{}\",\"source_root\":{:?},\"index_root\":{:?},",
        "\"common\":{},\"producer\":{},\"audit\":{},\"transcript\":{},\"allocation\":{},",
        "\"producer_memory\":{},\"audit_memory\":{},\"perfect_producer\":{},\"perfect_audit\":{},\"checks\":{},",
        "\"capacity_matches_allocator\":true,\"each_drop_matches_capacity\":true,\"drop_restores_live_bytes\":true,\"retained_certificates\":0}}"),
        backend, pattern, cp.source_root, cp.index.root,
        numbers! { raw_records: count, mapped_events: cp.index.count, raw_bytes: total.raw_bytes, mapper_output_labels: total.labels,
            label_bytes: total.label_bytes, source_leaf_hash_bytes_per_participant: total.raw_hash_bytes, label_hash_bytes_per_participant: total.label_hash_bytes,
            event_hash_bytes_per_participant: total.event_hash_bytes, source_parent_hashes_per_participant: total.source_parents,
            source_root_fold_hashes_per_participant: total.source_folds, current_source_levels_visited: total.source_visits,
            current_source_frontier_growth: total.source_growth, mapping_key_comparisons_per_participant: total.mapping_comparisons },
        numbers! { append_index_hashes: total.producer_hashes, total_hash_calls_excluding_seed_and_transcript: common_hashes + total.producer_hashes,
            interval_steps: total.producer_steps, interval_service_bound: total.producer_bound, maximum_interval_steps_per_raw: total.maximum_producer_steps,
            height_visits: total.producer_heights, index_descriptor_growth: total.producer_descriptors, raw_descriptor_growth: total.raw_descriptor_growth,
            copied_branches: total.copied_branches, persistent_branch_reads: total.producer_branch_reads, persistent_key_bytes: total.producer_key_bytes,
            persistent_source_event_reads: total.producer_event_reads, capacity_bytes: pm.heap_bytes(), inline_bytes: std::mem::size_of::<RawLogArchive<Mapper>>() },
        numbers! { append_index_hashes: total.audit_hashes, total_hash_calls_excluding_transcript: common_hashes + total.audit_hashes,
            interval_steps: total.audit_steps, interval_service_bound: total.audit_bound, maximum_interval_steps_per_raw: total.maximum_audit_steps,
            height_visits: total.audit_heights, rehashed_branches: total.rehashed_branches, new_map_nodes: total.new_map_nodes,
            maximum_map_path_capacity: total.maximum_map_path_capacity, run_allocations: total.run_allocations, level_growth: total.level_growth,
            root_reads: total.root_reads, root_writes: total.root_writes, pending_boundaries: total.pending_audit_boundaries,
            maximum_pending_jobs: total.maximum_audit_pending, capacity_bytes: am.heap(), inline_enum_bytes: std::mem::size_of::<Audit>() },
        numbers! { checkpoint_rehashes: total.transcript_hashes, height_visits: total.transcript_heights, seed_requests: seed_calls,
            accepted_seed_reads: total.seed_reads, disclosures: total.disclosures, fixture_seed_hash_calls: seed_calls },
        numbers! { requested_live_bytes: live, combined_construction_peak_requested_bytes: peak, combined_construction_allocation_calls: calls },
        ProducerMemory(pm), am,
        numbers! { prepare_steps: p.interval_prepare_steps, finalize_steps: p.interval_finalize_steps, merged_keys: p.merged_keys,
            run_key_reads: p.run_key_reads, source_event_reads: p.source_event_reads, group_joins: p.group_joins, trial_attempts: p.trial_attempts,
            cyclic_trials: p.cyclic_trials, graph_vertices: p.graph_vertices, graph_key_hashes: p.graph_key_hashes, graph_steps: p.slot_graph_steps,
            encoding_steps: p.slot_encoding_steps, slot_hashes: p.slot_hashes, slot_hashed_bytes: p.slot_hashed_bytes,
            slot_sha256_compressions: p.slot_sha256_compressions, inverse_forward_calls: p.inverse_forward_calls, inverse_steps: p.inverse_steps,
            representative_select_steps: p.representative_select_steps, batch_hashes: p.batch_hashes, header_hashes: p.header_hashes,
            chronology_hashes: p.chronology_hashes, publication_hashes: p.publication_hashes, interval_allocations: p.interval_allocations,
            directory_append_branch_visit_bound: if matches!(profile, RawIndexProfile::Perfect { .. }) { 512 * cp.index.count } else { 0 },
            directory_append_key_byte_bound: if matches!(profile, RawIndexProfile::Perfect { .. }) { 64 * cp.index.count } else { 0 } },
        numbers! { prepare_steps: a.interval_prepare_steps, finalize_steps: a.interval_finalize_steps, merged_keys: a.merged_keys,
            merge_comparisons: a.merge_comparisons, group_joins: a.group_joins, seed_reads: a.seed_reads, graph_vertices: a.graph_vertices,
            graph_key_hashes: a.graph_key_hashes, graph_steps: a.slot_graph_steps, encoding_steps: a.slot_encoding_steps,
            slot_hashes: a.slot_hashes, slot_hashed_bytes: a.slot_hashed_bytes, slot_sha256_compressions: a.slot_sha256_compressions,
            batch_hashes: a.batch_hashes, header_hashes: a.header_hashes, chronology_hashes: a.chronology_hashes,
            publication_hashes: a.publication_hashes, interval_allocations: a.interval_allocations },
        numbers! { historical_history_latest_pairs: queries, suffix_predicates: suffixes, extensions: extensions });
}
