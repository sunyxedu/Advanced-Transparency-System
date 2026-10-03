//! Incremental raw accounting; complete cumulative ledgers remain available.
use super::*;
use crate::{CappedAuditWork, CappedChronologyWork, HeadCaptureWork, HeadSnapshotBuildWork};

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct RawCappedWork {
    pub hashed_bytes: u128, pub sha256_compressions: u128,
    pub service_steps: usize, pub service_bound: u128, pub control_visits: usize, pub event_checks: usize,
    pub classifications: usize, pub classification_peeks: usize, pub classification_pops: usize,
    pub directory_branches: usize, pub key_comparisons: usize, pub key_bytes: usize, pub differing_bytes: usize,
    pub captures: usize, pub saves: usize, pub save_reuses: usize,
    pub row_writes: usize, pub branch_writes: usize, pub link_writes: usize,
    pub snapshot_rows: usize, pub snapshot_carries: usize, pub snapshot_folds: usize, pub snapshot_node_writes: usize,
    pub source_reads: usize, pub publication_root_reads: usize, pub publication_source_reads: usize,
    pub full_nodes: usize, pub plain_nodes: usize, pub leaf_run_allocations: usize,
    pub transcript_allocations: usize, pub transcript_capacity: usize,
}
fn snapshot_descriptors(w: HeadSnapshotBuildWork) -> usize {
    w.row_storage.descriptor_items_at_growth + w.node_storage.descriptor_items_at_growth + w.frontier_items_at_growth
}
fn descriptors(h: HeadCaptureWork, c: CappedChronologyWork, control: CappedControlWork) -> usize {
    h.row_storage.descriptor_items_at_growth + h.branch_storage.descriptor_items_at_growth + h.saved_storage.descriptor_items_at_growth
        + c.node_storage.descriptor_items_at_growth + c.table_storage.descriptor_items_at_growth + c.frontier_items_at_growth
        + c.publication.records.descriptor_items_at_growth + c.publication.tails.descriptor_items_at_growth
        + c.publication.active_items_at_growth + control.service.level_items_at_growth
}
fn common(h: HeadCaptureWork, s: HeadSnapshotBuildWork, c: CappedChronologyWork, w: CappedControlWork) -> RawCappedWork {
    RawCappedWork {
        service_steps: c.intervals.prepare_steps + c.intervals.finalize_steps,
        control_visits: w.service.prepare_visits + w.service.finalize_visits,
        event_checks: w.service.release_checks + w.service.phase_checks + w.service.disclosure_checks,
        classifications: w.classified, classification_peeks: w.classification_peeks, classification_pops: w.classification_pops,
        directory_branches: h.search_branches + h.insertion_branches + h.predecessor_branches,
        key_comparisons: h.key_comparisons + s.key_comparisons, key_bytes: h.key_bytes + s.key_bytes, differing_bytes: h.differing_bytes,
        captures: h.captures, saves: h.saves, save_reuses: h.save_reuses,
        row_writes: h.row_writes, branch_writes: h.branch_writes, link_writes: h.link_writes,
        snapshot_rows: s.rows, snapshot_carries: s.carries, snapshot_folds: s.final_folds, snapshot_node_writes: s.node_writes,
        publication_root_reads: c.publication_root_reads, publication_source_reads: c.publication_source_reads,
        full_nodes: c.full_nodes, plain_nodes: c.plain_nodes, leaf_run_allocations: c.leaf_run_allocations,
        transcript_allocations: c.transcript_allocations, transcript_capacity: c.transcript_capacity,
        ..Default::default()
    }
}
pub(super) fn producer(w: CappedArchiveWork, c: CappedControlWork) -> (RawCappedWork, usize, usize) {
    let h = w.heads; let mut out = common(h.capture, h.snapshots.build, w.chronology, c);
    out.hashed_bytes = w.hashed_bytes(); out.sha256_compressions = w.sha256_compressions();
    out.source_reads = h.previous_source_reads + h.captured_source_reads;
    out.key_comparisons += h.source_key_comparisons;
    let descriptors = descriptors(h.capture, w.chronology, c) + snapshot_descriptors(h.snapshots.build)
        + h.source_storage.descriptor_items_at_growth + h.posting_storage.descriptor_items_at_growth
        + h.snapshots.descriptors.descriptor_items_at_growth;
    (out, w.hashes(), descriptors)
}
pub(super) fn audit(w: CappedAuditWork, c: CappedControlWork) -> (RawCappedWork, usize, usize) {
    let mut out = common(w.heads.capture, w.heads.snapshots, w.chronology, c);
    out.hashed_bytes = w.hashed_bytes(); out.sha256_compressions = w.sha256_compressions();
    (out, w.hashes(), descriptors(w.heads.capture, w.chronology, c)
        + snapshot_descriptors(w.heads.snapshots) + w.root_items_at_growth)
}
pub(super) fn include(before: (RawCappedWork, usize, usize), after: (RawCappedWork, usize, usize), work: &mut RawAppendWork) {
    work.index_hashes += after.1 - before.1; work.index_descriptors_at_growth += after.2 - before.2;
    let (a, b) = (before.0, after.0);
    macro_rules! delta { ($($f:ident),*) => { $(work.capped.$f += b.$f - a.$f;)* }; }
    delta!(hashed_bytes, sha256_compressions, service_steps, control_visits, event_checks,
        classifications, classification_peeks, classification_pops, directory_branches, key_comparisons, key_bytes, differing_bytes,
        captures, saves, save_reuses, row_writes, branch_writes, link_writes,
        snapshot_rows, snapshot_carries, snapshot_folds, snapshot_node_writes, source_reads,
        publication_root_reads, publication_source_reads, full_nodes, plain_nodes, leaf_run_allocations,
        transcript_allocations, transcript_capacity);
}
