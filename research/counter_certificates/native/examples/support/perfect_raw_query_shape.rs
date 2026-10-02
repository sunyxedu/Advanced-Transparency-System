//! Independent byte arithmetic over public fields; no codec calls.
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
            RawIndexQueryWork::Perfect(w) => write!(f, "{}", Counts(&[
                ("directory_bits", w.directory_bits), ("visited", w.visited), ("counter_openings", w.counter_openings),
                ("key_hashes", w.key_hashes), ("collisions", w.collisions), ("inverse_forward_calls", w.inverse_forward_calls),
                ("inverse_mark_reads", w.inverse_mark_reads), ("inverse_shortcut_reads", w.inverse_shortcut_reads),
                ("groups", w.groups), ("small_catalogs", w.small_catalogs), ("output", w.output),
                ("source_event_reads", w.source_event_reads), ("outer_recomputed_hashes", w.outer_recomputed_hashes),
                ("position_comparisons", w.position_comparisons), ("maximum_position_search", w.maximum_position_search),
                ("batch_comparisons", w.batch_comparisons), ("maximum_batch_search", w.maximum_batch_search),
            ]))?,
            _ => unreachable!(),
        } f.write_char('}')
    }
}

#[derive(Default)]
pub struct Shape {
    pub bytes: usize, pub raw_bytes: usize, pub records: usize, pub roots: usize,
    pub nodes: [usize; 7], pub occurrences: usize, pub catalogs: usize, pub entries: usize,
    pub large_openings: usize, pub slot_openings: usize, pub counter_openings: usize,
    pub counter_siblings: usize, pub same_counter_block: usize, pub certificates: [usize; 5],
    pub batch_siblings: usize, pub chronology_steps: usize, pub map_depth: usize, pub map_terminal: usize,
}
impl Shape {
    fn raw(&mut self, r: &RawRecordResult) -> usize {
        self.records += 1; self.raw_bytes += r.leaf_input.len(); 24 + r.leaf_input.len()
    }
    fn occurrences(&mut self, values: &Option<Vec<Occurrence>>) -> usize {
        1 + values.as_ref().map_or(0, |v| { self.occurrences += v.len(); 8 + 40 * v.len() })
    }
    fn path(&mut self, values: &[SharedStep]) -> usize { self.chronology_steps += values.len(); 8 + 65 * values.len() }
    fn batch(&mut self, p: &BatchProof) -> usize { self.batch_siblings += p.siblings.len(); 16 + 32 * p.siblings.len() }
    fn small(&mut self, p: &SmallCatalogOpening) -> usize { self.catalogs += 1; self.entries += p.entries.len(); 72 + 120 * p.entries.len() }
    fn large(&mut self) -> usize { self.large_openings += 1; 248 }
    fn counter(&mut self, p: &WideCounterProof) -> usize {
        self.counter_openings += 1; let siblings = p.start.siblings.len() + p.end.siblings.len();
        self.counter_siblings += siblings; self.same_counter_block += usize::from(p.start.block_index == p.end.block_index);
        96 + 40 * siblings
    }
    fn slot(&mut self, p: &PerfectSlotOpening) -> usize {
        self.slot_openings += 1; 10 + self.counter(&p.orientation[0]) + self.counter(&p.orientation[1]) + self.counter(&p.counter)
    }
    fn claim(&mut self, claim: &PerfectClaim) -> usize {
        88 + match &claim.certificate {
            PerfectGroupCertificate::Local(batch) => { self.certificates[0] += 1; 1 + self.batch(batch) }
            PerfectGroupCertificate::Remote { birth, path } => {
                let (kind, bytes) = match birth {
                    PerfectBirth::Leaf => (1, 1),
                    PerfectBirth::Dense { last_path, .. } => (2, 65 + self.path(last_path)),
                    PerfectBirth::Small(p) => (3, 1 + self.small(p)),
                    PerfectBirth::Large { batch, .. } => (4, 1 + self.large() + self.batch(batch)),
                }; self.certificates[kind] += 1; 1 + bytes + self.path(path)
            }
        }
    }
    fn node(&mut self, p: &PerfectQueryProof) -> usize {
        let (kind, bytes) = match p {
            PerfectQueryProof::Leaf(_) => (0, 65), PerfectQueryProof::Pair(_) => (1, 129),
            PerfectQueryProof::Dense { occurrences, latest, .. } => (2,
                98 + self.occurrences(occurrences) + latest.as_ref().map_or(0, |p| 32 + self.path(&p.path))),
            PerfectQueryProof::Small { opening, occurrences } => (3, 1 + self.small(opening) + self.occurrences(occurrences)),
            PerfectQueryProof::Zero { slot, .. } => (4, 1 + self.large() + self.slot(slot)),
            PerfectQueryProof::Collision { slot, occupant, .. } => (5,
                1 + self.large() + self.slot(slot) + 72 + self.path(&occupant.path) + self.slot(&occupant.slot)),
            PerfectQueryProof::Group { slot, claim, occurrences, .. } => (6,
                1 + self.large() + self.slot(slot) + self.claim(claim) + self.occurrences(occurrences)),
        }; self.nodes[kind] += 1; bytes
    }
    fn roots(&mut self, roots: &[PerfectQueryProof]) -> usize {
        self.roots = roots.len(); 8 + roots.iter().map(|p| self.node(p)).sum::<usize>()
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
                    RawIndexHistoryProof::Perfect(p) => s.roots(&p.roots),
                    RawIndexHistoryProof::Persistent(p) => {
                        s.occurrences += p.history.occurrences.len(); s.map(&p.history.map) + 8 + 40 * p.history.occurrences.len() + 32
                    }, _ => unreachable!(),
                }; index + 8 + p.records.iter().map(|r| s.raw(r)).sum::<usize>()
            }
            RawWireMessage::Latest(p) => {
                let index = match &p.index {
                    RawIndexLatestProof::Perfect(p) => s.roots(&p.roots),
                    RawIndexLatestProof::Persistent(p) => s.map(&p.map) + 32, _ => unreachable!(),
                }; index + 1 + p.record.as_ref().map_or(0, |r| s.raw(r))
            }
            _ => unreachable!(),
        }; s
    }
    pub fn check_work(&self, w: RawQueryWork, history: bool) {
        assert_eq!((w.metadata_lookups, w.returned_bytes), (self.records, self.raw_bytes));
        match w.index {
            RawIndexQueryWork::Persistent(wi) => {
                assert_eq!(wi.branch_reads, self.map_depth); assert_eq!(w.extraction_nodes, 1);
                assert_eq!(wi.output, if history { self.records } else { 0 }); assert_eq!(wi.posting_reads, wi.output);
            }
            RawIndexQueryWork::Perfect(wi) => {
                assert_eq!(self.nodes.iter().sum::<usize>(), self.roots); assert_eq!(wi.visited, self.roots);
                assert_eq!(w.extraction_nodes, self.roots); assert_eq!(wi.counter_openings, self.counter_openings);
                assert_eq!(wi.collisions, self.nodes[5]); assert_eq!(wi.groups, self.nodes[6]);
                assert_eq!(wi.small_catalogs, self.catalogs); assert_eq!(wi.output, if history { self.records } else { 0 });
            }
            _ => unreachable!(),
        }
    }
}
impl fmt::Display for Shape {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", Counts(&[
            ("wire_bytes", self.bytes), ("raw_payload_bytes", self.raw_bytes), ("returned_records", self.records),
            ("non_raw_bytes", self.bytes - self.raw_bytes), ("cover_roots", self.roots),
            ("leaf", self.nodes[0]), ("pair", self.nodes[1]), ("dense", self.nodes[2]), ("small", self.nodes[3]),
            ("zero", self.nodes[4]), ("collision", self.nodes[5]), ("group", self.nodes[6]),
            ("explicit_occurrences", self.occurrences), ("catalog_openings", self.catalogs), ("catalog_entries", self.entries),
            ("large_openings", self.large_openings), ("slot_openings", self.slot_openings), ("counter_openings", self.counter_openings),
            ("counter_siblings", self.counter_siblings), ("same_counter_block", self.same_counter_block),
            ("local_birth", self.certificates[0]), ("remote_leaf_birth", self.certificates[1]), ("remote_dense_birth", self.certificates[2]),
            ("remote_small_birth", self.certificates[3]), ("remote_large_birth", self.certificates[4]),
            ("batch_siblings", self.batch_siblings), ("chronology_steps", self.chronology_steps),
            ("map_depth", self.map_depth), ("map_terminal", self.map_terminal),
        ]))
    }
}
