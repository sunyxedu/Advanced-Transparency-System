//! Persistent delta-node accounting, not an authenticated data structure.
#![forbid(unsafe_code)]
use serde_json::json;
use std::collections::BTreeMap;

enum Node {
    Base(Vec<u64>),
    Delta {
        base: usize,
        entries: Vec<(usize, u64)>,
    },
}

struct Archive {
    width: usize,
    threshold: usize,
    nodes: Vec<Node>,
    current: Vec<u64>,
    base: usize,
    pending: BTreeMap<usize, u64>,
}

impl Archive {
    fn new(width: usize, threshold: usize) -> Self {
        assert!(threshold > 0 && threshold < width);
        Self {
            width,
            threshold,
            nodes: vec![Node::Base(vec![0; width])],
            current: vec![0; width],
            base: 0,
            pending: BTreeMap::new(),
        }
    }

    fn update(&mut self, position: usize, value: u64) {
        self.current[position] = value;
        self.pending.insert(position, value);
        if self.pending.len() > self.threshold {
            self.base = self.nodes.len();
            self.nodes.push(Node::Base(self.current.clone()));
            self.pending.clear();
        } else {
            self.nodes.push(Node::Delta {
                base: self.base,
                entries: self.pending.iter().map(|(i, v)| (*i, *v)).collect(),
            });
        }
    }

    fn read(&self, version: usize) -> (Vec<u64>, usize) {
        match &self.nodes[version] {
            Node::Base(v) => (v.clone(), 1),
            Node::Delta { base, entries } => {
                assert!(*base < version);
                let Node::Base(base_values) = &self.nodes[*base] else {
                    panic!("delta chain")
                };
                let mut out = base_values.clone();
                for (i, v) in entries {
                    out[*i] = *v;
                }
                (out, 2)
            }
        }
    }

    fn payload(&self) -> (usize, usize, usize, usize) {
        let (mut bases, mut deltas, mut packed, mut fixed) = (0, 0, 0, 0);
        for node in &self.nodes {
            match node {
                Node::Base(_) => {
                    bases += 1;
                    packed += self.width;
                    fixed += self.width;
                }
                Node::Delta { entries, .. } => {
                    deltas += 1;
                    packed += entries.len();
                    fixed += self.threshold;
                }
            }
        }
        (bases, deltas, packed, fixed)
    }
}

fn closed_form(width: usize, threshold: usize, updates: usize) -> (usize, usize, usize, usize) {
    let cycles = updates / (threshold + 1);
    let tail = updates % (threshold + 1);
    let bases = 1 + cycles;
    let deltas = updates - cycles;
    let packed = bases * width + cycles * threshold * (threshold + 1) / 2 + tail * (tail + 1) / 2;
    (bases, deltas, packed, bases * width + deltas * threshold)
}

fn main() {
    let mut cases = Vec::new();
    let mut reconstructed_versions = 0;
    let mut reconstructed_cells = 0;
    let mut formula_checks = 0;
    for width in [4, 16, 64, 256] {
        for threshold in [1, 3, 7, 10, 15, 31, 63].into_iter().filter(|t| *t < width) {
            let updates = 4 * width;
            for pattern in [
                "distinct_until_promotion",
                "repeat_one_slot",
                "four_repeats_per_slot",
            ] {
                let position = |step: usize| match pattern {
                    "distinct_until_promotion" => step % width,
                    "repeat_one_slot" => 0,
                    _ => (step / 4) % width,
                };
                let mut archive = Archive::new(width, threshold);
                for step in 0..updates {
                    archive.update(position(step), step as u64 + 1);
                    if pattern == "distinct_until_promotion" {
                        assert_eq!(archive.payload(), closed_form(width, threshold, step + 1));
                        formula_checks += 1;
                    }
                }
                let mut expected = vec![0; width];
                let mut loads = 0;
                // Query every historical version only after all updates finished.
                for version in 0..=updates {
                    if version > 0 {
                        expected[position(version - 1)] = version as u64;
                    }
                    let (actual, count) = archive.read(version);
                    assert_eq!(actual, expected);
                    assert!(count <= 2);
                    loads += count;
                    reconstructed_versions += 1;
                    reconstructed_cells += width;
                }
                let (bases, deltas, packed, fixed) = archive.payload();
                if pattern == "repeat_one_slot" {
                    assert_eq!((bases, deltas, packed), (1, updates, width + updates));
                }
                cases.push(
                    json!({"width":width,"threshold":threshold,"updates":updates,
                    "pattern":pattern,"bases":bases,"deltas":deltas,
                    "packed_payload_cells":packed,"fixed_capacity_payload_cells":fixed,
                    "historical_node_loads":loads}),
                );
            }
        }
    }
    let optima: Vec<_> = [16, 64, 256, 1024].into_iter().map(|width| {
        let updates = 64 * width;
        let packed_best = (1..width).min_by_key(|t| closed_form(width, *t, updates).2).unwrap();
        let fixed_best = (1..width).min_by_key(|t| closed_form(width, *t, updates).3).unwrap();
        json!({"width":width,"updates":updates,"packed_best_threshold":packed_best,
            "fixed_best_threshold":fixed_best,"method":"Exact finite closed-form enumeration; not measured storage."})
    }).collect();
    println!(
        "{}",
        json!({"schema":"ats-delta-archive-model-v1","cases":cases,
        "reconstructed_versions":reconstructed_versions,"reconstructed_cells":reconstructed_cells,
        "closed_form_checks":formula_checks,"optima":optima,
        "scope":"Payload cells omit indices, base references, commitments, allocation, caches and public parameters. No cryptographic proof or performance benchmark."})
    );
}
