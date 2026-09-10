//! Paired offline history-query experiment; no general log performance claim.

#![forbid(unsafe_code)]

use std::{hint::black_box, time::Instant};

use ark_bls12_381::{Fr, G1Projective as G1};
use ark_ff::{PrimeField, Zero};
use ark_serialize::CanonicalSerialize;
use ats_cauchy_history_screen::{Event, Work, batched, replay};
use buvc_rs::{vc_context::VcContext, vc_parameter::VcParameter};
use rand::{SeedableRng, rngs::StdRng};
use serde_json::json;
use sha2::{Digest, Sha256};

fn stats(work: &Work) -> serde_json::Value {
    json!({
        "batch_calls": work.batch_calls,
        "batch_output_positions": work.batch_output_positions,
        "batch_update_positions": work.batch_update_positions,
        "applied_query_deltas": work.applied_query_deltas,
        "scalar_update_calls": work.scalar_update_calls,
    })
}

fn main() {
    let args: Vec<_> = std::env::args().collect();
    assert_eq!(
        args.len(),
        5,
        "usage: screen LOG2_CAPACITY QUERIES SEED ORDER"
    );
    let logn: usize = args[1].parse().expect("log2 capacity");
    let queries: usize = args[2].parse().expect("queries");
    let seed: u64 = args[3].parse().expect("seed");
    assert!((3..=12).contains(&logn));
    let n = 1 << logn;
    assert!((1..=n).contains(&queries));
    assert!(matches!(args[4].as_str(), "batch-first" | "replay-first"));
    rayon::ThreadPoolBuilder::new()
        .num_threads(1)
        .build_global()
        .unwrap();

    let start = Instant::now();
    let mut rng = StdRng::seed_from_u64(seed);
    let (_, parameters) = VcParameter::new(logn, &mut rng);
    let parameters_ns = start.elapsed().as_nanos();
    let start = Instant::now();
    let context = VcContext::new(&parameters, logn);
    let context_ns = start.elapsed().as_nanos();

    let values: Vec<_> = (0..n)
        .map(|index| {
            let mut h = Sha256::new();
            h.update(b"ats/cauchy-history/value/v1");
            h.update(seed.to_be_bytes());
            h.update((index as u64).to_be_bytes());
            Fr::from_be_bytes_mod_order(&h.finalize())
        })
        .collect();
    let requests: Vec<_> = (0..queries)
        .map(|id| {
            let version = if queries == 1 {
                n / 2
            } else {
                1 + id * (n - 1) / (queries - 1)
            };
            let position = match id % 4 {
                0 => 0,
                1 => version / 2,
                2 => version - 1,
                _ => ((seed as usize).wrapping_mul(id + 1)) % version,
            };
            (version, position)
        })
        .collect();
    let mut events = Vec::with_capacity(n + queries);
    let mut roots = Vec::with_capacity(n);
    let mut root = G1::zero();
    let mut next = 0;
    for (position, &delta) in values.iter().enumerate() {
        events.push(Event::Update { position, delta });
        root = context.update_commitment(root, position, delta);
        roots.push(root);
        while next < requests.len() && requests[next].0 == position + 1 {
            events.push(Event::Query {
                position: requests[next].1,
                id: next,
            });
            next += 1;
        }
    }
    assert_eq!(next, requests.len());
    let start = Instant::now();
    let final_rebuild = context.build_commitment(&values);
    assert_eq!(final_rebuild.0, root);
    let full_vector_rebuild_ns = start.elapsed().as_nanos();

    // Warm both paths on a separate prefix. Full input construction, setup,
    // roots and validation are excluded from the paired query timings.
    let warm = [events[0], Event::Query { position: 0, id: 0 }];
    assert_eq!(batched(&context, &warm).0, replay(&context, &warm).0);
    let mut samples = Vec::new();
    let mut checked = 0;
    for sample in 0..3 {
        let batch_first = (args[4] == "batch-first") ^ (sample % 2 == 1);
        let measure = |batch: bool| {
            let start = Instant::now();
            let result = if batch {
                batched(&context, &events)
            } else {
                replay(&context, &events)
            };
            black_box(&result.0);
            (start.elapsed().as_nanos(), result)
        };
        let (first_ns, first) = measure(batch_first);
        let (second_ns, second) = measure(!batch_first);
        let (batch_ns, batch, replay_ns, replayed) = if batch_first {
            (first_ns, first, second_ns, second)
        } else {
            (second_ns, second, first_ns, first)
        };
        assert_eq!(batch.0, replayed.0);
        for (id, &(version, position)) in requests.iter().enumerate() {
            assert!(context.verify(
                &parameters,
                roots[version - 1],
                position,
                values[position],
                batch.0[id]
            ));
            checked += 1;
        }
        samples.push(json!({
            "sample": sample, "batch_first": batch_first,
            "batch_ns": batch_ns, "replay_ns": replay_ns,
            "batch_work": stats(&batch.1), "replay_work": stats(&replayed.1),
            "equal_proofs": queries, "pairing_acceptances": queries,
        }));
    }
    println!(
        "{}",
        json!({
            "schema": "ats-cauchy-history-screen-v1",
            "scope": "Prior-art offline historical query scheduling using pinned upstream KZG arithmetic; no online log, prefix consistency, or secure setup ceremony.",
            "upstream_revision": "a1d73baaccc3c8cdc9898317bde29fd421ed61ca",
            "capacity": n, "updates": n, "queries": queries, "seed": seed,
            "initial_order": args[4], "rayon_threads": 1,
            "parameter_generation_ns": parameters_ns, "context_derivation_ns": context_ns,
            "full_vector_rebuild_ns": full_vector_rebuild_ns,
            "parameter_compressed_bytes": parameters.compressed_size(),
            "context_compressed_bytes": context.compressed_size(),
            "checkpoint_fixture_compressed_bytes": roots.len() * G1::zero().compressed_size(),
            "one_result_vector_compressed_bytes": queries * G1::zero().compressed_size(),
            "input_delta_field_bytes": n * Fr::zero().compressed_size(),
            "pairing_acceptances": checked,
            "requests": requests, "samples": samples,
            "timed_region": "Input validation, offline scheduling, witness arithmetic, output allocation. Setup, event construction, root fixtures, warm-up, equality checks and pairing checks excluded.",
            "storage_scope": "Reported compressed payloads exclude metadata, allocator capacity, projective-coordinate expansion, simultaneous modes and polynomial temporaries. Whole-process RSS is separate. Record storage and an online historical archive are not supplied.",
            "security_scope": "Deterministic public setup seed is an arithmetic fixture. In-memory honest proof checks are not a detached wire-verifier audit or a new security reduction."
        })
    );
}
