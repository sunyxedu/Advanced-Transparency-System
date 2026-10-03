//! Independent size arithmetic over public proof fields; no codec calls.
use ats_counter_certificates_research::*;
use std::fmt::{self, Write};

pub struct Counts<'a>(pub &'a [(&'a str, usize)]);
impl fmt::Display for Counts<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_char('{')?;
        for (i, (key, value)) in self.0.iter().enumerate() {
            if i != 0 { f.write_char(',')?; } write!(f, "\"{key}\":{value}")?;
        } f.write_char('}')
    }
}
pub struct Work(pub RawQueryWork);
impl fmt::Display for Work {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let w = self.0;
        write!(f, "{{\"extraction_nodes\":{},\"metadata_lookups\":{},\"returned_bytes\":{},\"index\":",
            w.extraction_nodes, w.metadata_lookups, w.returned_bytes)?;
        match w.index {
            RawIndexQueryWork::Persistent(w) => write!(f, "{}", Counts(&[
                ("branch_reads", w.branch_reads), ("source_event_reads", w.source_event_reads),
                ("posting_reads", w.posting_reads), ("output", w.output),
            ]))?,
            RawIndexQueryWork::CappedChain(w) => {
                let c = w.chronology; let l = w.lookup; let s = w.snapshot.snapshot;
                write!(f, "{}", Counts(&[
                    ("directory_branches", l.directory.branches), ("directory_key_comparisons", l.directory.key_comparisons),
                    ("directory_key_bytes", l.directory.key_bytes), ("posting_comparisons", l.posting_comparisons),
                    ("posting_reads", l.posting_reads), ("posting_search_width", l.posting_search_width),
                    ("current_head_fast_path", usize::from(l.current_head_fast_path)),
                    ("lookup_snapshot_rows", l.snapshot.rows_read), ("lookup_snapshot_key_comparisons", l.snapshot.key_comparisons),
                    ("lookup_snapshot_key_bytes", l.snapshot.key_bytes), ("lookup_snapshot_descriptors", l.snapshot_descriptors),
                    ("lookup_source_reads", l.source_reads), ("lookup_source_key_comparisons", l.source_key_comparisons),
                    ("lookup_allocations", l.allocations), ("lookup_capacity_bytes", l.capacity_bytes),
                    ("snapshot_key_comparisons", s.key_comparisons), ("snapshot_key_bytes", s.key_bytes),
                    ("snapshot_rows", s.rows_read), ("snapshot_nodes", s.nodes_read), ("snapshot_source_reads", s.source_reads),
                    ("snapshot_openings", s.openings), ("snapshot_path_steps", s.path_steps),
                    ("snapshot_hashes", s.hashes.hashes()), ("snapshot_allocations", s.allocations), ("snapshot_capacity_bytes", s.capacity_bytes),
                    ("endpoint_source_reads", w.endpoint_source_reads), ("endpoint_spans", w.endpoint_spans),
                    ("descriptor_hashes", w.descriptor_hashes), ("table_reads", w.table_reads),
                    ("plain_steps", w.plain_steps), ("full_steps", w.full_steps), ("hashes", w.hashes()),
                    ("source_reads", c.source_reads), ("node_reads", c.node_reads), ("key_comparisons", c.key_comparisons),
                    ("leaf_hashes", c.leaf_hashes), ("endpoint_hashes", c.endpoint_hashes),
                    ("representative_selects", c.representative_selects), ("inverse_forward_calls", c.inverse_forward_calls),
                    ("inverse_mark_reads", c.inverse_mark_reads), ("inverse_shortcut_reads", c.inverse_shortcut_reads),
                    ("anchor_inspections", c.anchor_inspections), ("prefix_record_reads", c.prefix_record_reads),
                    ("opening_blocks", c.opening_blocks), ("opening_siblings", c.opening_siblings),
                    ("path_steps", c.path_steps), ("exclusions", c.exclusions), ("geometry_intervals", c.geometry_intervals),
                    ("parent_checks", c.parent_checks), ("output_records", l.output_records),
                    ("allocations", c.allocations), ("capacity_bytes", c.capacity_bytes),
                ]))?;
            }
            _ => unreachable!(),
        } f.write_char('}')
    }
}

#[derive(Default)]
pub struct Shape {
    pub bytes: usize, raw_bytes: usize, records: usize, occurrences: usize,
    anchor: usize, anchor_steps: usize, anchor_plain: usize, anchor_full: usize, earlier: usize, later: usize,
    leaf: usize, empty: usize, occupied: usize, owner_steps: usize, openings: usize, opening_siblings: usize, same_block: usize,
    map_depth: usize, map_terminal: usize,
    event_count: usize, distinct: usize, stage_start: usize, stage_distinct: usize, snapshot_cut: usize, snapshot_distinct: usize,
    recent_claim: usize, snapshot_claim: usize, snapshot_empty: usize, snapshot_present: usize, snapshot_absent: usize,
    snapshot_openings: usize, snapshot_siblings: usize, before: usize, after: usize,
    answer_head: usize, answer_position: usize, answer_count: usize,
}
impl Shape {
    fn raw(&mut self, r: &RawRecordResult) -> usize { self.records += 1; self.raw_bytes += r.leaf_input.len(); 24 + r.leaf_input.len() }
    fn opening(&mut self, p: &PackedSetOpening) -> usize {
        self.openings += 1; let siblings = p.endpoints.iter().map(|e| e.siblings.len()).sum::<usize>();
        self.opening_siblings += siblings; self.same_block += usize::from(p.endpoints[0].block == p.endpoints[1].block); 96 + 32 * siblings
    }
    fn exclusion(&mut self, p: &SetChainExclusion) -> usize {
        match p {
            SetChainExclusion::Leaf(_) => { self.leaf += 1; 113 }
            SetChainExclusion::Branch { query, owner, .. } => {
                let mut bytes = 138 + self.opening(query);
                if let Some(owner) = owner {
                    self.occupied += 1; self.owner_steps += owner.source.path.len();
                    bytes += 120 + 104 * owner.source.path.len() + self.opening(&owner.slot);
                } else { self.empty += 1; } bytes
            }
        }
    }
    fn gap(&mut self, p: &CappedGapProof) -> usize {
        let mut bytes = 41;
        if let Some(anchor) = &p.anchor {
            self.anchor = 1; self.anchor_steps = anchor.path.len(); bytes += 120;
            for step in &anchor.path {
                bytes += match step.branch { CappedBranch::Plain => { self.anchor_plain += 1; 1 }, CappedBranch::FullSet(_) => { self.anchor_full += 1; 73 } };
                bytes += 1 + match &step.sibling {
                    CappedGapSibling::Earlier(_) => { self.earlier += 1; 32 }
                    CappedGapSibling::Later(p) => self.exclusion(p),
                };
            }
        }
        self.later = p.later.len(); bytes + p.later.iter().map(|p| self.exclusion(p)).sum::<usize>()
    }
    fn head(&mut self, leaf: SetChainLeaf) { self.answer_head = 1; self.answer_position = leaf.position; self.answer_count = leaf.count; }
    fn snapshot_opening(&mut self, p: &HeadSnapshotOpening) -> usize {
        self.snapshot_openings += 1; self.snapshot_siblings += p.siblings.len(); 128 + 32 * p.siblings.len()
    }
    fn query(&mut self, p: &CappedQueryProof) -> usize {
        let e = p.endpoint; self.event_count = e.chronology.count; self.distinct = e.distinct;
        self.stage_start = e.stage_start; self.stage_distinct = e.stage_distinct;
        self.snapshot_cut = e.snapshot.cut; self.snapshot_distinct = e.snapshot.distinct;
        113 + match &p.claim {
            CappedClaim::Recent(gap) => {
                self.recent_claim = 1; if let Some(a) = &gap.anchor { self.head(a.leaf); } self.gap(gap)
            }
            CappedClaim::Snapshot { range, head } => {
                self.snapshot_claim = 1;
                self.gap(range) + match head {
                    HeadSnapshotProof::Empty => { self.snapshot_empty = 1; 1 }
                    HeadSnapshotProof::Present(p) => { self.snapshot_present = 1; self.head(p.head); 1 + self.snapshot_opening(p) }
                    HeadSnapshotProof::Absent { before, after } => {
                        self.snapshot_absent = 1; self.before = usize::from(before.is_some()); self.after = usize::from(after.is_some());
                        3 + before.as_ref().map_or(0, |p| self.snapshot_opening(p)) + after.as_ref().map_or(0, |p| self.snapshot_opening(p))
                    }
                }
            }
        }
    }
    fn map(&mut self, p: &MapProof) -> usize {
        self.map_depth = p.path.len(); self.map_terminal = usize::from(p.terminal.is_some()); 9 + 112 * self.map_terminal + 34 * self.map_depth
    }
    pub fn inspect(message: &RawWireMessage) -> Self {
        let mut s = Self::default();
        s.bytes = 10 + match message {
            RawWireMessage::History(p) => {
                let index = match &p.index {
                    RawIndexHistoryProof::CappedChain(p) => { s.occurrences += p.values.len(); s.query(&p.query) + 8 + 40 * p.values.len() }
                    RawIndexHistoryProof::Persistent(p) => { s.occurrences += p.history.occurrences.len(); s.map(&p.history.map) + 8 + 40 * p.history.occurrences.len() + 32 }, _ => unreachable!(),
                }; index + 8 + p.records.iter().map(|r| s.raw(r)).sum::<usize>()
            }
            RawWireMessage::Latest(p) => {
                let index = match &p.index {
                    RawIndexLatestProof::CappedChain(p) => s.query(p),
                    RawIndexLatestProof::Persistent(p) => s.map(&p.map) + 32, _ => unreachable!(),
                }; index + 1 + p.record.as_ref().map_or(0, |r| s.raw(r))
            }
            _ => unreachable!(),
        }; s
    }
    pub fn check_work(&self, w: RawQueryWork, history: bool) {
        assert_eq!((w.metadata_lookups, w.returned_bytes), (self.records, self.raw_bytes)); assert_eq!(w.extraction_nodes, 1);
        match w.index {
            RawIndexQueryWork::Persistent(wi) => {
                assert_eq!(wi.branch_reads, self.map_depth); assert_eq!(wi.output, if history { self.records } else { 0 }); assert_eq!(wi.posting_reads, wi.output);
            }
            RawIndexQueryWork::CappedChain(wi) => {
                let c = wi.chronology; assert_eq!(wi.lookup.output_records, if history { self.records } else { 0 });
                assert_eq!(c.exclusions, self.leaf + self.empty + self.occupied);
                assert_eq!(c.opening_blocks, 2 * self.openings); assert_eq!(c.opening_siblings, self.opening_siblings);
                assert_eq!(c.path_steps, self.anchor_steps + self.owner_steps);
                assert_eq!(wi.plain_steps, self.anchor_plain); assert_eq!(wi.full_steps, self.anchor_full + self.owner_steps);
                assert_eq!(wi.snapshot.snapshot.openings, self.snapshot_openings);
                assert_eq!(wi.snapshot.snapshot.path_steps, self.snapshot_siblings);
            }
            _ => unreachable!(),
        }
    }
}
impl fmt::Display for Shape {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", Counts(&[
            ("wire_bytes", self.bytes), ("raw_payload_bytes", self.raw_bytes), ("returned_records", self.records),
            ("non_raw_bytes", self.bytes - self.raw_bytes), ("explicit_occurrences", self.occurrences),
            ("anchor", self.anchor), ("anchor_steps", self.anchor_steps), ("anchor_plain", self.anchor_plain), ("anchor_full", self.anchor_full),
            ("earlier_siblings", self.earlier), ("later_roots", self.later),
            ("exclusion_leaf", self.leaf), ("exclusion_empty", self.empty), ("exclusion_occupied", self.occupied), ("owner_steps", self.owner_steps),
            ("packed_openings", self.openings), ("packed_siblings", self.opening_siblings), ("same_packed_block", self.same_block),
            ("map_depth", self.map_depth), ("map_terminal", self.map_terminal),
            ("event_count", self.event_count), ("distinct", self.distinct), ("stage_start", self.stage_start), ("stage_distinct", self.stage_distinct),
            ("snapshot_cut", self.snapshot_cut), ("snapshot_distinct", self.snapshot_distinct),
            ("recent_claim", self.recent_claim), ("snapshot_claim", self.snapshot_claim),
            ("snapshot_empty", self.snapshot_empty), ("snapshot_present", self.snapshot_present), ("snapshot_absent", self.snapshot_absent),
            ("snapshot_openings", self.snapshot_openings), ("snapshot_siblings", self.snapshot_siblings),
            ("snapshot_before", self.before), ("snapshot_after", self.after),
            ("answer_head", self.answer_head), ("answer_position", self.answer_position), ("answer_count", self.answer_count),
        ]))
    }
}
