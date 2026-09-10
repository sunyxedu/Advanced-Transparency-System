//! Shared-witness prefix transcript arithmetic. No secure setup or Fiat--Shamir.
#![forbid(unsafe_code)]

// Reuse the arithmetic types; this screen does not call the historical index.
#[allow(dead_code)]
#[path = "support/dual_history.rs"]
mod dual_history;
#[path = "support/joint_prefix.rs"]
mod joint_prefix;

use std::{hint::black_box, time::Instant};

use dual_history::{Digest as LogDigest, Pair};
use joint_prefix::{Params, equations, materialized, streamed};
use num_bigint::BigUint;
use serde_json::json;
use sha2::{Digest, Sha256};

fn hash(seed: u64, index: usize, purpose: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"ats/joint-prefix/fixture/v1");
    h.update(purpose);
    h.update(seed.to_be_bytes());
    h.update((index as u64).to_be_bytes());
    h.finalize().into()
}

fn main() {
    let args: Vec<_> = std::env::args().collect();
    assert_eq!(args.len(), 3, "usage: example CAPACITY SEED");
    let capacity: usize = args[1].parse().expect("capacity");
    let seed: u64 = args[2].parse().expect("public seed");
    assert!(capacity.is_power_of_two() && (8..=512).contains(&capacity));
    let start = Instant::now();
    let mut bytes: Vec<_> = (0..12).flat_map(|i| hash(seed, i, b"modulus")).collect();
    bytes[0] |= 0x80;
    bytes[383] |= 1;
    let mut modulus = BigUint::from_bytes_be(&bytes);
    if &modulus % BigUint::from(3_u8) == BigUint::from(0_u8) {
        modulus += 2_u8;
    }
    let params = Params {
        modulus,
        rep_a: BigUint::from(2_u8),
        rep_d: BigUint::from(3_u8),
    };
    let items: Vec<_> = (0..capacity)
        .map(|i| {
            let mut factor = hash(seed, i, b"factor");
            factor[31] |= 1;
            Pair {
                product: (BigUint::from(1_u8) << 256) + BigUint::from_bytes_be(&factor),
                derivative: BigUint::from_bytes_be(&hash(seed, i, b"value")),
            }
        })
        .collect();
    let challenge = BigUint::parse_bytes(
        b"52435875175126190479447740508185965837690552500527637822603658699938581184513",
        10,
    )
    .unwrap();
    let fixture_ns = start.elapsed().as_nanos();
    let start = Instant::now();
    let mut roots = vec![LogDigest::empty(&BigUint::from(2_u8), &params.modulus)];
    for item in &items {
        roots.push(roots.last().unwrap().append(item, &params.modulus));
    }
    let root_archive_generation_ns = start.elapsed().as_nanos();
    assert_eq!(
        streamed(&items[..2], &roots[0], &params, &challenge),
        materialized(&items[..2], &roots[0], &params, &challenge).0
    );
    let mut cases = Vec::new();
    for (case, (m, n)) in [
        (0, capacity),
        (capacity / 4, capacity),
        (capacity / 3, 2 * capacity / 3),
    ]
    .into_iter()
    .enumerate()
    {
        let mut samples = Vec::new();
        for sample in 0..3 {
            let stream_first = (seed as usize + case + sample) % 2 == 0;
            let measure = |stream| {
                let start = Instant::now();
                let (result, bits) = if stream {
                    (streamed(&items[m..n], &roots[m], &params, &challenge), None)
                } else {
                    let (result, bits) = materialized(&items[m..n], &roots[m], &params, &challenge);
                    (result, Some(bits))
                };
                black_box(&result);
                (start.elapsed().as_nanos(), result, bits)
            };
            let first = measure(stream_first);
            let second = measure(!stream_first);
            let (stream, full) = if stream_first {
                (first, second)
            } else {
                (second, first)
            };
            assert_eq!(stream.1, full.1);
            let start = Instant::now();
            assert!(equations(
                &stream.1, &roots[m], &roots[n], &params, &challenge
            ));
            let equation_check_ns = start.elapsed().as_nanos();
            samples.push(json!({
                "sample": sample, "stream_first": stream_first,
                "streamed_ns": stream.0, "materialized_ns": full.0,
                "materialized_witness_bits": full.2.unwrap(),
                "equation_check_ns": equation_check_ns,
                "exact_transcript_match": true, "equations_accepted": true,
            }));
        }
        cases
            .push(json!({"old_size": m, "new_size": n, "suffix_records": n-m, "samples": samples}));
    }
    println!(
        "{}",
        json!({
            "schema": "ats-joint-prefix-arithmetic-v1", "capacity": capacity, "seed": seed,
            "modulus_bits": params.modulus.bits(), "challenge_bits": challenge.bits(), "cases": cases,
            "fixture_ns": fixture_ns, "root_archive_generation_ns": root_archive_generation_ns,
            "input_pair_payload_bits": items.iter().map(Pair::bits).sum::<u64>(),
            "root_archive_encoding_bytes": 768 * (capacity + 1),
            "transcript_encoding_bytes": 4 * 384 + 2 * 32,
            "stream_persistent_state_bound_bits": 5 * 3072 + 2 * 255,
            "stream_persistent_state_scope": "Five group elements including first message z, plus two residues; excludes input records, roots, parameters, temporaries, allocation overhead and modular-power workspace.",
            "timed_region": "First message and response arithmetic, including materialized integer construction or both stream passes. Fixed challenge supplied externally. Fixtures, root archive, warm-up, equality and equation checks excluded; equation checking timed separately.",
            "security_scope": "Uncertified odd modulus and factors, fixed bases and fixed public challenge. Honest arithmetic only: no independent-random-base setup, unpredictable challenge, Fiat--Shamir, authenticated universe, extraction or secure wire verifier.",
            "rss_scope": "Whole process retains input vector and all roots, and runs both methods and validation. It is not isolated streaming-prover memory.",
        })
    );
}
