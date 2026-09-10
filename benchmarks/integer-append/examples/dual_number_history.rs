//! Historical arithmetic screen for a prior-art RSA vector-commitment family.

#![forbid(unsafe_code)]

#[path = "support/dual_history.rs"]
mod dual_history;

use std::{collections::BTreeSet, hint::black_box, time::Instant};

use dual_history::{Digest as LogDigest, Pair, RangeIndex, balanced, encode, point_equations};
use num_bigint::BigUint;
use serde_json::json;
use sha2::{Digest, Sha256};

fn hash(seed: u64, index: usize, purpose: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"ats/dual-history/fixture/v1");
    h.update(purpose);
    h.update(seed.to_be_bytes());
    h.update((index as u64).to_be_bytes());
    h.finalize().into()
}

fn main() {
    let args: Vec<_> = std::env::args().collect();
    assert_eq!(args.len(), 3, "usage: example CAPACITY SEED");
    let capacity: usize = args[1].parse().expect("capacity");
    let seed: u64 = args[2].parse().expect("seed");
    assert!(capacity.is_power_of_two() && (8..=1_024).contains(&capacity));
    let mut bytes: Vec<_> = (0..12).flat_map(|i| hash(seed, i, b"modulus")).collect();
    bytes[0] |= 0x80;
    bytes[383] |= 1;
    let modulus = BigUint::from_bytes_be(&bytes);
    let base = BigUint::from(2_u8);
    let start = Instant::now();
    let items: Vec<_> = (0..capacity)
        .map(|i| {
            let mut bytes = hash(seed, i, b"factor");
            bytes[31] |= 1;
            Pair {
                product: (BigUint::from(1_u8) << 256) + BigUint::from_bytes_be(&bytes),
                derivative: BigUint::from_bytes_be(&hash(seed, i, b"value")),
            }
        })
        .collect();
    assert_eq!(
        items
            .iter()
            .map(|x| &x.product)
            .collect::<BTreeSet<_>>()
            .len(),
        capacity
    );
    let fixture_generation_ns = start.elapsed().as_nanos();
    let mut index = RangeIndex::new(capacity);
    let mut roots = vec![LogDigest::empty(&base, &modulus)];
    // A root-only warm-up is outside recorded arithmetic append costs.
    drop(roots[0].append(&items[0], &modulus));
    let mut root_append_ns = 0;
    let mut index_append_ns = 0;
    for item in &items {
        let start = Instant::now();
        roots.push(roots.last().unwrap().append(item, &modulus));
        root_append_ns += start.elapsed().as_nanos();
        let start = Instant::now();
        index.append(item.clone());
        index_append_ns += start.elapsed().as_nanos();
    }
    let mut versions = vec![0, 1, capacity / 3, capacity / 2, 2 * capacity / 3, capacity];
    versions.sort_unstable();
    versions.dedup();
    for &n in &versions {
        assert_eq!(roots[n], encode(&balanced(&items[..n]), &base, &modulus));
    }
    let mut queries = Vec::new();
    for (case, (version, position)) in [
        (capacity / 2, 0),
        (capacity, capacity / 2),
        (capacity, capacity - 1),
    ]
    .into_iter()
    .enumerate()
    {
        let mut samples = Vec::new();
        for sample in 0..3 {
            let indexed_first = (seed as usize + case + sample) % 2 == 0;
            let measure = |indexed: bool| {
                let start = Instant::now();
                let (pair, nodes) = if indexed {
                    let query = index.omitted(version, position);
                    (query.pair, Some(query.cover_nodes))
                } else {
                    (
                        balanced(&items[..position])
                            .combine(&balanced(&items[position + 1..version])),
                        None,
                    )
                };
                let pair_ns = start.elapsed().as_nanos();
                let exponent_bits = pair.bits();
                let start = Instant::now();
                let opening = encode(&pair, &base, &modulus);
                black_box(&opening);
                let power_ns = start.elapsed().as_nanos();
                (pair, opening, nodes, pair_ns, power_ns, exponent_bits)
            };
            let a = measure(indexed_first);
            let b = measure(!indexed_first);
            let (indexed, direct) = if indexed_first { (a, b) } else { (b, a) };
            assert_eq!(indexed.0, direct.0);
            assert_eq!(indexed.1, direct.1);
            let start = Instant::now();
            assert!(point_equations(
                &roots[version],
                &items[position],
                &indexed.1,
                &modulus,
            ));
            let equations_ns = start.elapsed().as_nanos();
            samples.push(json!({
                "sample": sample, "indexed_first": indexed_first,
                "indexed_pair_ns": indexed.3, "indexed_power_ns": indexed.4,
                "indexed_total_ns": indexed.3 + indexed.4,
                "direct_pair_ns": direct.3, "direct_power_ns": direct.4,
                "direct_total_ns": direct.3 + direct.4,
                "exponent_bits": indexed.5, "cover_nodes": indexed.2,
                "point_equations_ns": equations_ns,
                "exact_pairs_and_openings_equal": true, "point_equations_accepted": true,
            }));
        }
        queries.push(json!({"version": version,"position": position,"samples": samples}));
    }
    let mut prefixes = Vec::new();
    for (old, new) in [
        (0, capacity),
        (1, capacity),
        (capacity / 3, 2 * capacity / 3),
    ] {
        let start = Instant::now();
        let query = index.query(old, new);
        let witness_ns = start.elapsed().as_nanos();
        let start = Instant::now();
        assert_eq!(
            dual_history::transport(&roots[old], &query.pair, &modulus),
            roots[new],
        );
        let equations_ns = start.elapsed().as_nanos();
        prefixes.push(json!({
            "old": old, "new": new, "cover_nodes": query.cover_nodes,
            "integer_witness_bits": query.pair.bits(),
            "integer_witness_ns": witness_ns, "transport_equations_ns": equations_ns,
            "accepted": true,
        }));
    }
    println!(
        "{}",
        json!({
            "schema": "ats-dual-number-history-screen-v1",
            "capacity": capacity, "seed": seed, "modulus_bits": modulus.bits(),
            "factor_bits": 257, "maximum_value_bits": 256,
            "fixture_generation_ns": fixture_generation_ns,
            "root_append_total_ns": root_append_ns, "index_append_total_ns": index_append_ns,
            "combined_arithmetic_append_mean_ns": (root_append_ns + index_append_ns) / capacity as u128,
            "index_integer_payload_bits": index.payload_bits(),
            "input_pair_payload_bits": items.iter().map(Pair::bits).sum::<u64>(),
            "archived_roots_fixed_encoding_bytes": 2 * 384 * roots.len(),
            "point_opening_fixed_encoding_bytes": 2 * 384,
            "independently_checked_root_versions": versions,
            "queries": queries, "prefixes": prefixes,
            "timing_scope": "Arithmetic append includes root construction/archive and dyadic-index append. Query totals include integer pair construction and two modular exponentiations. Fixtures, root checks, comparisons and point-equation checks are separate.",
            "storage_scope": "Index payload sums minimal integer bit lengths. Input pairs and archived roots are separate; group/integer allocation capacity, headers and temporary arithmetic buffers are excluded. Whole-process RSS includes both query methods and checks.",
            "security_scope": "Uncertified odd modulus and distinct odd 257-bit factors, not certified primes. Point equations are arithmetic checks only. No hash-to-prime protocol, authenticated universe, wire verifier, extraction or succinct prefix argument.",
            "scope": "Prior-art commitment arithmetic with an integer range index. No SOTA, novelty, unconditional security, or end-to-end transparency-log performance claim."
        })
    );
}
