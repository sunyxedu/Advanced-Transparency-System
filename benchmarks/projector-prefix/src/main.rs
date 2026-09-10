#![forbid(unsafe_code)]

use std::{hint::black_box, time::Instant};

use ark_bls12_381::{Fr, G1Affine};
use ark_ec::{AffineRepr, CurveGroup};
use ark_ff::{PrimeField, Zero};
use ats_projector_prefix_screen::{
    EndpointCache, PublicSetup, commit_quotient, direct_quotient, historical_roots, point_equation,
    prefix_equation,
};
use rand::{RngCore, SeedableRng, rngs::StdRng};
use serde_json::json;
use svc_bench::{asvc, hsvc};

fn main() {
    let args: Vec<_> = std::env::args().collect();
    assert_eq!(args.len(), 3, "usage: projector-prefix CAPACITY SEED");
    let capacity: usize = args[1].parse().expect("capacity");
    let seed: u64 = args[2].parse().expect("public seed");
    assert!(capacity.is_power_of_two() && (8..=512).contains(&capacity));
    let mut rng = StdRng::seed_from_u64(seed);
    let start = Instant::now();
    let setup = PublicSetup::fixture(capacity, &mut rng);
    let setup_ns = start.elapsed().as_nanos();
    let values: Vec<_> = (0..capacity)
        .map(|_| {
            let mut bytes = [0_u8; 32];
            rng.fill_bytes(&mut bytes);
            Fr::from_le_bytes_mod_order(&bytes)
        })
        .collect();
    let mut active = EndpointCache::empty(&setup);
    let mut archive = vec![active.clone()];
    let mut roots = vec![G1Affine::zero()];
    let mut appends = Vec::new();
    for (i, value) in values.iter().enumerate() {
        let start = Instant::now();
        let root = (roots.last().unwrap().into_group() + setup.pk.l_of_g1[i] * value).into_affine();
        roots.push(root);
        let root_ns = start.elapsed().as_nanos();
        let start = Instant::now();
        active.append(&setup, *value);
        archive.push(active.clone());
        let cache_and_history_ns = start.elapsed().as_nanos();
        appends.push(
            json!({"version":i+1,"root_ns":root_ns,"cache_and_history_ns":cache_and_history_ns,
            "combined_ns":root_ns+cache_and_history_ns}),
        );
    }
    assert_eq!(roots, historical_roots(&setup, &values));
    let mut endpoint_checks = Vec::new();
    let mut queries = Vec::new();
    for n in [capacity / 2, capacity] {
        let mut new = values.clone();
        new[n..].fill(Fr::zero());
        assert_eq!(asvc::commit(&setup.pk, &new).commit, roots[n]);
        let start = Instant::now();
        let reference = EndpointCache::build(&setup, &values, n);
        let reference_build_ns = start.elapsed().as_nanos();
        assert_eq!(reference.prefix_proofs, archive[n].prefix_proofs);
        assert!(
            reference
                .point_proofs
                .iter()
                .zip(&archive[n].point_proofs)
                .all(|(a, b)| a.pi == b.pi)
        );
        endpoint_checks.push(
            json!({"version":n,"fk_reference_build_ns":reference_build_ns,
            "point_proofs_compared":capacity,"prefix_proofs_compared":n+1,"all_match":true}),
        );
        for m in [0, n / 3, n - 1, n] {
            let mut old = values.clone();
            old[m..].fill(Fr::zero());
            let polynomial = direct_quotient(&setup, &old, &new, m).unwrap();
            assert_eq!(commit_quotient(&setup, &polynomial), archive[n].prefix(m));
            let mut samples = Vec::new();
            for sample in 0..3 {
                let cached_first = (seed as usize + n + m + sample) % 2 == 0;
                // Batch the tiny query to amortize timer cost; this is warm-cache latency.
                let measure = |cached| {
                    let start = Instant::now();
                    let mut result = G1Affine::zero();
                    for _ in 0..64 {
                        result = if cached {
                            black_box(&archive[n]).prefix(black_box(m))
                        } else {
                            hsvc::aggregate(black_box(&archive[n].point_proofs[..m])).pi
                        };
                        let _ = black_box(result);
                    }
                    (start.elapsed().as_nanos(), result)
                };
                let first = measure(cached_first);
                let second = measure(!cached_first);
                let (cached, scan) = if cached_first {
                    (first, second)
                } else {
                    (second, first)
                };
                assert_eq!(cached.1, scan.1);
                let start = Instant::now();
                assert!(prefix_equation(&setup, roots[m], roots[n], m, cached.1));
                let equation_ns = start.elapsed().as_nanos();
                samples.push(
                    json!({"sample":sample,"cached_first":cached_first,"iterations":64,
                    "cached_batch_ns":cached.0,"scan_batch_ns":scan.0,"equation_ns":equation_ns,
                    "exact_proof_match":true,"equation_accepted":true}),
                );
            }
            queries.push(json!({"old_size":m,"new_size":n,"independent_polynomial_match":true,"samples":samples}));
        }
    }
    let mut point_checks = Vec::new();
    for (n, i) in [
        (capacity / 2, 0),
        (capacity, capacity / 2),
        (capacity, capacity - 1),
    ] {
        let start = Instant::now();
        assert!(point_equation(
            &setup,
            roots[n],
            i,
            values[i],
            &archive[n].point_proofs[i]
        ));
        point_checks.push(
            json!({"version":n,"index":i,"equation_ns":start.elapsed().as_nanos(),"accepted":true}),
        );
    }
    println!(
        "{}",
        json!({
            "schema":"ats-projector-prefix-screen-v1","capacity":capacity,"seed":seed,
            "setup_ns":setup_ns,"appends":appends,"queries":queries,"point_checks":point_checks,
            "endpoint_checks":endpoint_checks,
            "public_group_payload_bytes":setup.encoded_group_payload_bytes(),
            "historical_cache_group_payload_bytes":archive.iter().map(EndpointCache::encoded_group_payload_bytes).sum::<usize>(),
            "active_cache_group_payload_bytes":active.encoded_group_payload_bytes(),
            "root_archive_group_payload_bytes":48*roots.len(),"input_field_payload_bytes":32*capacity,
            "prefix_proof_group_bytes":48,"point_proof_group_bytes":48,
            "upstream_revision":"ff90ecce2d79ed1fcbc4573eabd0d30030da0753",
            "timing_scope":"Append includes root calculation, dense update of all N point proofs, prefix-cache rebuild, and copying every historical cache. Setup and input generation excluded. Query batches are warm-cache access versus summing already-preprocessed hSVC proofs; equation checking separate. Two FK reference rebuilds and independent polynomial checks are validation, outside append/query times.",
            "memory_scope":"Encoded payload counts are separate from heap use. Whole-process RSS includes setup generation, all historical caches, active cache, roots, inputs, reference rebuilding and validation.",
            "security_scope":"Public-seed trapdoor fixture generated by upstream benchmark setup; retained prover object contains only public group material. No secure ceremony, erasure assurance, encoding/context verifier or complete adaptive prefix-security reduction. Arithmetic evidence only.",
            "comparison_scope":"hSVC addition-scan and prefix-cache lookup share identical point preprocessing. No matched general-log SOTA comparison; fast lookup requires the charged dense archive."
        })
    );
}
