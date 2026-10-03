//! Independent arithmetic over the public proof fields, not the wire codec.
use ats_counter_certificates_research::*;
use std::fmt::{self, Write};

pub struct Counts<'a>(pub &'a [(&'a str, usize)]);
impl fmt::Display for Counts<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_char('{')?;
        for (i, (name, value)) in self.0.iter().enumerate() {
            if i > 0 { f.write_char(',')?; }
            write!(f, "\"{name}\":{value}")?;
        }
        f.write_char('}')
    }
}
pub struct Work(pub RawQueryWork);
impl fmt::Display for Work {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let w = self.0;
        write!(f, "{{\"extraction_nodes\":{},\"metadata_lookups\":{},\"returned_bytes\":{},\"index\":",
            w.extraction_nodes, w.metadata_lookups, w.returned_bytes)?;
        match w.index {
            RawIndexQueryWork::Perfect(_) | RawIndexQueryWork::SetChain(_) | RawIndexQueryWork::CappedChain(_) => panic!("frozen driver supports Compact/Persistent only"),
            RawIndexQueryWork::Compact(w) => write!(f, "{}", Counts(&[
                ("directory_bits", w.directory_bits), ("visited", w.visited), ("splits", w.splits),
                ("counter_openings", w.counter_openings), ("groups", w.groups), ("small_catalogs", w.small_catalogs),
                ("output", w.output), ("source_event_reads", w.source_event_reads),
                ("outer_recomputed_hashes", w.outer_recomputed_hashes), ("position_comparisons", w.position_comparisons),
                ("maximum_position_search", w.maximum_position_search), ("batch_comparisons", w.batch_comparisons),
                ("maximum_batch_search", w.maximum_batch_search),
            ]))?,
            RawIndexQueryWork::Persistent(w) => write!(f, "{}", Counts(&[
                ("branch_reads", w.branch_reads), ("source_event_reads", w.source_event_reads),
                ("posting_reads", w.posting_reads), ("output", w.output),
            ]))?,
        }
        f.write_char('}')
    }
}

#[derive(Default)]
pub struct Shape {
    pub bytes: usize, pub raw_bytes: usize, pub records: usize, pub roots: usize,
    pub nodes: [usize; 7], pub max_depth: usize, pub occurrences: usize,
    pub catalogs: usize, pub entries: usize, pub large_openings: usize,
    pub counter_openings: usize, pub counter_siblings: usize, pub same_counter_block: usize,
    pub certificates: [usize; 5], pub batch_siblings: usize, pub chronology_steps: usize,
    pub map_depth: usize, pub map_terminal: usize,
}
impl Shape {
    fn raw(&mut self, record: &RawRecordResult) -> usize {
        self.records += 1; self.raw_bytes += record.leaf_input.len(); 24 + record.leaf_input.len()
    }
    fn occurrences(&mut self, values: &Option<Vec<Occurrence>>) -> usize {
        1 + values.as_ref().map_or(0, |v| { self.occurrences += v.len(); 8 + 40 * v.len() })
    }
    fn path(&mut self, path: &[SharedStep]) -> usize { self.chronology_steps += path.len(); 8 + 65 * path.len() }
    fn batch(&mut self, batch: &BatchProof) -> usize { self.batch_siblings += batch.siblings.len(); 16 + 32 * batch.siblings.len() }
    fn small(&mut self, opening: &SmallCatalogOpening) -> usize {
        self.catalogs += 1; self.entries += opening.entries.len(); 72 + 120 * opening.entries.len()
    }
    fn large(&mut self) -> usize { self.large_openings += 1; 244 }
    fn counter(&mut self, proof: &WideCounterProof) -> usize {
        self.counter_openings += 1;
        let siblings = proof.start.siblings.len() + proof.end.siblings.len(); self.counter_siblings += siblings;
        self.same_counter_block += usize::from(proof.start.block_index == proof.end.block_index);
        96 + 40 * siblings
    }
    fn claim(&mut self, claim: &CompactClaim) -> usize {
        88 + match &claim.certificate {
            CompactGroupCertificate::Local(batch) => { self.certificates[0] += 1; 1 + self.batch(batch) }
            CompactGroupCertificate::Remote { birth, path } => {
                let (kind, bytes) = match birth {
                    CompactBirth::Leaf => (1, 1),
                    CompactBirth::Dense { last_path, .. } => (2, 65 + self.path(last_path)),
                    CompactBirth::Small(opening) => (3, 1 + self.small(opening)),
                    CompactBirth::Large { batch, .. } => (4, 1 + self.large() + self.batch(batch)),
                };
                self.certificates[kind] += 1; 1 + bytes + self.path(path)
            }
        }
    }
    fn node(&mut self, node: &CompactQueryProof, depth: usize) -> usize {
        self.max_depth = self.max_depth.max(depth);
        let (kind, bytes) = match node {
            CompactQueryProof::Leaf(_) => (0, 65),
            CompactQueryProof::Pair(_) => (1, 129),
            CompactQueryProof::Dense { occurrences, latest, .. } => {
                let tail = latest.as_ref().map_or(0, |tail| 32 + self.path(&tail.path));
                (2, 98 + self.occurrences(occurrences) + tail)
            }
            CompactQueryProof::Small { opening, occurrences } => (3, 1 + self.small(opening) + self.occurrences(occurrences)),
            CompactQueryProof::Zero { counter, .. } => (4, 1 + self.large() + self.counter(counter)),
            CompactQueryProof::Group { counter, claim, occurrences, .. } =>
                (5, 1 + self.large() + self.counter(counter) + self.claim(claim) + self.occurrences(occurrences)),
            CompactQueryProof::Split { left, right, .. } => (6, 33 + self.node(left, depth + 1) + self.node(right, depth + 1)),
        };
        self.nodes[kind] += 1; bytes
    }
    fn compact(&mut self, roots: &[CompactQueryProof]) -> usize {
        self.roots = roots.len(); 8 + roots.iter().map(|r| self.node(r, 0)).sum::<usize>()
    }
    fn map(&mut self, map: &MapProof) -> usize {
        self.map_depth = map.path.len(); self.map_terminal = usize::from(map.terminal.is_some());
        9 + 112 * self.map_terminal + 34 * self.map_depth
    }
    pub fn inspect(message: &RawWireMessage) -> Self {
        let mut s = Self::default();
        // Magic + message tag + backend tag. All other fields are counted below.
        s.bytes = 10 + match message {
            RawWireMessage::History(proof) => {
                let index = match &proof.index {
                    RawIndexHistoryProof::Perfect(_) | RawIndexHistoryProof::SetChain(_) | RawIndexHistoryProof::CappedChain(_) => panic!("frozen driver supports Compact/Persistent only"),
                    RawIndexHistoryProof::Compact(proof) => s.compact(&proof.roots),
                    RawIndexHistoryProof::Persistent(proof) => {
                        s.occurrences += proof.history.occurrences.len();
                        s.map(&proof.history.map) + 8 + 40 * proof.history.occurrences.len() + 32
                    }
                };
                index + 8 + proof.records.iter().map(|r| s.raw(r)).sum::<usize>()
            }
            RawWireMessage::Latest(proof) => {
                let index = match &proof.index {
                    RawIndexLatestProof::Perfect(_) | RawIndexLatestProof::SetChain(_) | RawIndexLatestProof::CappedChain(_) => panic!("frozen driver supports Compact/Persistent only"),
                    RawIndexLatestProof::Compact(proof) => s.compact(&proof.roots),
                    RawIndexLatestProof::Persistent(proof) => s.map(&proof.map) + 32,
                };
                index + 1 + proof.record.as_ref().map_or(0, |r| s.raw(r))
            }
            _ => panic!("query messages only"),
        }; s
    }
    pub fn check_work(&self, work: RawQueryWork, history: bool) {
        assert_eq!((self.records, self.raw_bytes), (work.metadata_lookups, work.returned_bytes));
        match work.index {
            RawIndexQueryWork::Perfect(_) | RawIndexQueryWork::SetChain(_) | RawIndexQueryWork::CappedChain(_) => panic!("frozen driver supports Compact/Persistent only"),
            RawIndexQueryWork::Compact(w) => {
                assert_eq!(self.nodes.iter().sum::<usize>(), w.visited);
                assert_eq!(self.nodes[6], w.splits); assert_eq!(self.nodes[5], w.groups);
                assert_eq!(self.catalogs, w.small_catalogs);
                // A split attempts an opening that is discarded from the proof.
                assert_eq!(self.counter_openings + w.splits, w.counter_openings);
                assert_eq!(work.extraction_nodes, w.visited);
                assert_eq!(w.output, if history { self.records } else { 0 });
                assert_eq!(w.visited, self.roots + 2 * w.splits);
            }
            RawIndexQueryWork::Persistent(w) => {
                assert_eq!(w.branch_reads, self.map_depth); assert_eq!(work.extraction_nodes, 1);
                assert_eq!(w.output, if history { self.records } else { 0 });
                assert_eq!(w.posting_reads, if history { self.records } else { 0 });
            }
        }
    }
}
impl fmt::Display for Shape {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", Counts(&[
            ("wire_bytes", self.bytes), ("raw_payload_bytes", self.raw_bytes), ("returned_records", self.records),
            ("non_raw_bytes", self.bytes - self.raw_bytes), ("cover_roots", self.roots),
            ("leaf", self.nodes[0]), ("pair", self.nodes[1]), ("dense", self.nodes[2]), ("small", self.nodes[3]),
            ("zero", self.nodes[4]), ("group", self.nodes[5]), ("split", self.nodes[6]), ("max_split_depth", self.max_depth),
            ("explicit_occurrences", self.occurrences), ("catalog_openings", self.catalogs), ("catalog_entries", self.entries),
            ("large_openings", self.large_openings), ("counter_openings", self.counter_openings),
            ("counter_siblings", self.counter_siblings), ("same_counter_block", self.same_counter_block),
            ("local_birth", self.certificates[0]), ("remote_leaf_birth", self.certificates[1]),
            ("remote_dense_birth", self.certificates[2]), ("remote_small_birth", self.certificates[3]),
            ("remote_large_birth", self.certificates[4]), ("batch_siblings", self.batch_siblings),
            ("chronology_steps", self.chronology_steps), ("map_depth", self.map_depth), ("map_terminal", self.map_terminal),
        ]))
    }
}
