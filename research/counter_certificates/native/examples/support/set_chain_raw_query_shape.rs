//! Independent wire-size arithmetic over public fields, without codec calls.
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
            RawIndexQueryWork::SetChain(w) => write!(f, "{}", Counts(&[
                ("directory_branches", w.directory_branches), ("key_comparisons", w.key_comparisons),
                ("posting_comparisons", w.posting_comparisons), ("source_reads", w.source_reads), ("node_reads", w.node_reads),
                ("leaf_hashes", w.leaf_hashes), ("endpoint_hashes", w.endpoint_hashes),
                ("representative_selects", w.representative_selects), ("inverse_forward_calls", w.inverse_forward_calls),
                ("inverse_mark_reads", w.inverse_mark_reads), ("inverse_shortcut_reads", w.inverse_shortcut_reads),
                ("anchor_inspections", w.anchor_inspections), ("prefix_record_reads", w.prefix_record_reads),
                ("opening_blocks", w.opening_blocks), ("opening_siblings", w.opening_siblings),
                ("path_steps", w.path_steps), ("exclusions", w.exclusions), ("geometry_intervals", w.geometry_intervals),
                ("parent_checks", w.parent_checks), ("output_records", w.output_records),
                ("allocations", w.allocations), ("capacity_bytes", w.capacity_bytes),
            ]))?,
            _ => unreachable!(),
        } f.write_char('}')
    }
}

#[derive(Default)]
pub struct Shape {
    pub bytes: usize, pub raw_bytes: usize, pub records: usize, pub occurrences: usize,
    pub anchor: usize, pub anchor_steps: usize, pub earlier: usize, pub later: usize,
    pub leaf: usize, pub empty: usize, pub occupied: usize, pub owner_steps: usize,
    pub openings: usize, pub opening_siblings: usize, pub same_block: usize,
    pub map_depth: usize, pub map_terminal: usize,
}
impl Shape {
    fn raw(&mut self, r: &RawRecordResult) -> usize {
        self.records += 1; self.raw_bytes += r.leaf_input.len(); 24 + r.leaf_input.len()
    }
    fn opening(&mut self, p: &PackedSetOpening) -> usize {
        self.openings += 1; let siblings = p.endpoints.iter().map(|e| e.siblings.len()).sum::<usize>();
        self.opening_siblings += siblings; self.same_block += usize::from(p.endpoints[0].block == p.endpoints[1].block);
        96 + 32 * siblings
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
    fn gap(&mut self, p: &SetGapProof) -> usize {
        let mut bytes = 41;
        if let Some(anchor) = &p.anchor {
            self.anchor = 1; self.anchor_steps = anchor.path.len(); bytes += 120;
            for step in &anchor.path { bytes += 73 + match &step.sibling {
                SetGapSibling::Earlier(_) => { self.earlier += 1; 32 }
                SetGapSibling::Later(p) => self.exclusion(p),
            }; }
        }
        self.later = p.later.len(); bytes + p.later.iter().map(|p| self.exclusion(p)).sum::<usize>()
    }
    fn map(&mut self, p: &MapProof) -> usize {
        self.map_depth = p.path.len(); self.map_terminal = usize::from(p.terminal.is_some());
        9 + 112 * self.map_terminal + 34 * self.map_depth
    }
    pub fn inspect(message: &RawWireMessage) -> Self {
        let mut s = Self::default();
        s.bytes = 10 + match message {
            RawWireMessage::History(p) => {
                let index = match &p.index {
                    RawIndexHistoryProof::SetChain(p) => {
                        s.occurrences += p.values.len(); s.gap(&p.gap) + 8 + 40 * p.values.len()
                    }
                    RawIndexHistoryProof::Persistent(p) => {
                        s.occurrences += p.history.occurrences.len(); s.map(&p.history.map) + 8 + 40 * p.history.occurrences.len() + 32
                    }, _ => unreachable!(),
                }; index + 8 + p.records.iter().map(|r| s.raw(r)).sum::<usize>()
            }
            RawWireMessage::Latest(p) => {
                let index = match &p.index {
                    RawIndexLatestProof::SetChain(p) => s.gap(p),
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
                assert_eq!(wi.branch_reads, self.map_depth);
                assert_eq!(wi.output, if history { self.records } else { 0 }); assert_eq!(wi.posting_reads, wi.output);
            }
            RawIndexQueryWork::SetChain(wi) => {
                assert_eq!(wi.output_records, if history { self.records } else { 0 });
                assert_eq!(wi.exclusions, self.leaf + self.empty + self.occupied);
                assert_eq!(wi.opening_blocks, 2 * self.openings); assert_eq!(wi.opening_siblings, self.opening_siblings);
                assert_eq!(wi.path_steps, self.anchor_steps + self.owner_steps);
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
            ("anchor", self.anchor), ("anchor_steps", self.anchor_steps), ("earlier_siblings", self.earlier), ("later_roots", self.later),
            ("exclusion_leaf", self.leaf), ("exclusion_empty", self.empty), ("exclusion_occupied", self.occupied), ("owner_steps", self.owner_steps),
            ("packed_openings", self.openings), ("packed_siblings", self.opening_siblings), ("same_packed_block", self.same_block),
            ("map_depth", self.map_depth), ("map_terminal", self.map_terminal),
        ]))
    }
}
