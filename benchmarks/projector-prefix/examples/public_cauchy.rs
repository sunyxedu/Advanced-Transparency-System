//! Stronger linear-key comparison for the immutable-block screen.
#![forbid(unsafe_code)]
#[path = "support/blocks.rs"]
mod blocks;
#[path = "support/public_cauchy.rs"]
mod cauchy;

use ark_bls12_381::{Bls12_381, Fr};
use ark_ec::{AffineRepr, CurveGroup, pairing::Pairing};
use ark_ff::{PrimeField, Zero};
use ats_projector_prefix_screen::{PublicSetup, point_equation};
use blocks::{Archive, BlockSetup};
use cauchy::PublicCauchy;
use rand::{RngCore, SeedableRng, rngs::StdRng};
use serde_json::json;
use std::{hint::black_box, time::Instant};
use svc_bench::{asvc, hsvc};

fn main() {
    let args: Vec<_> = std::env::args().collect();
    assert_eq!(args.len(), 3, "usage: public_cauchy CAPACITY PUBLIC_SEED");
    let n: usize = args[1].parse().unwrap();
    let seed: u64 = args[2].parse().unwrap();
    assert!(n.is_power_of_two() && (8..=2048).contains(&n));
    let mut rng = StdRng::seed_from_u64(seed);
    let start = Instant::now();
    let public = PublicSetup::fixture(n, &mut rng);
    let fixture_ns = start.elapsed().as_nanos();
    let start = Instant::now();
    let blocks = BlockSetup::new(&public);
    let block_setup_ns = start.elapsed().as_nanos();
    let start = Instant::now();
    let cauchy = PublicCauchy::new(&public);
    let kernel_setup_ns = start.elapsed().as_nanos();
    let values: Vec<_> = (0..n)
        .map(|_| {
            let mut bytes = [0_u8; 32];
            rng.fill_bytes(&mut bytes);
            Fr::from_le_bytes_mod_order(&bytes)
        })
        .collect();
    let mut archive = Archive::new(n);
    for &v in &values {
        archive.append(&public, &blocks, v);
    }
    let mut queries = Vec::new();
    for endpoint in [n / 4, n / 2, n] {
        assert_eq!(
            asvc::commit(
                &public.pk,
                &blocks::natural_values(&blocks, &values, endpoint)
            )
            .commit,
            archive.roots[endpoint]
        );
        for family in ["prefix", "point"] {
            for position in if family == "prefix" {
                [1, endpoint / 3, endpoint - 1]
            } else {
                [0, endpoint / 2, endpoint - 1]
            } {
                let block_work = if family == "prefix" {
                    archive.prefix(&blocks, position, endpoint)
                } else {
                    archive.point(&blocks, position, endpoint)
                };
                let mut samples = Vec::new();
                for sample in 0..3 {
                    let first = (seed as usize + endpoint + position + sample) % 2;
                    let order = [first, 1 - first];
                    let mut times = [0_u128; 2];
                    for method in order {
                        let start = Instant::now();
                        let proof = match (method, family) {
                            (0, "prefix") => {
                                black_box(&archive)
                                    .prefix(&blocks, position, endpoint)
                                    .proof
                            }
                            (0, _) => black_box(&archive).point(&blocks, position, endpoint).proof,
                            (1, "prefix") => cauchy.prefix(
                                &public,
                                &blocks.permutation,
                                black_box(&values),
                                position,
                                endpoint,
                            ),
                            (1, _) => cauchy.point(
                                &public,
                                &blocks.permutation,
                                black_box(&values),
                                position,
                                endpoint,
                            ),
                            _ => unreachable!(),
                        };
                        times[method] = start.elapsed().as_nanos();
                        assert_eq!(black_box(proof), block_work.proof);
                    }
                    let start = Instant::now();
                    let accepted = if family == "prefix" {
                        Bls12_381::multi_pairing(
                            [
                                archive.roots[endpoint],
                                (-archive.roots[position].into_group()).into_affine(),
                                (-block_work.proof.into_group()).into_affine(),
                            ],
                            [blocks.masks[position], public.g2, public.z_g2],
                        )
                        .is_zero()
                    } else {
                        point_equation(
                            &public,
                            archive.roots[endpoint],
                            blocks.permutation[position],
                            values[position],
                            &hsvc::HsvcProof {
                                pi: block_work.proof,
                            },
                        )
                    };
                    let equation_ns = start.elapsed().as_nanos();
                    assert!(accepted);
                    samples.push(json!({"order":order,"blocks_ns":times[0],"public_cauchy_ns":times[1],"equation_ns":equation_ns,"all_match":true,"accepted":accepted}));
                }
                queries.push(json!({"family":family,"position":position,"endpoint":endpoint,"msm_terms":block_work.msm_terms,"blocks":block_work.blocks,"pair_count":block_work.pair_count,"pair_coefficient_visits":block_work.pair_coefficient_visits,"samples":samples}));
            }
        }
    }
    println!(
        "{}",
        json!({
            "schema":"ats-public-cauchy-run-v1","capacity":n,"public_seed":seed,
            "fixture_setup_ns":fixture_ns,"block_setup_ns":block_setup_ns,"kernel_setup_ns":kernel_setup_ns,
            "queries":queries,"root_checks":3,
            "payload":{
                "retained_fixture_group_encoding_bytes":public.encoded_group_payload_bytes(),
                "cauchy_table_field_encoding_bytes":32*(cauchy.kernel.len()+cauchy.spectrum.len()),
                "block_public_g1_encoding_bytes":48*blocks.group_elements(),
                "permuted_mask_g2_encoding_bytes":96*blocks.masks.len(),
                "block_archive_field_encoding_bytes":32*archive.field_elements(),
                "root_encoding_bytes":48*archive.roots.len(),"input_field_encoding_bytes":32*values.len()
            },
            "scope":"Both methods coexist in RSS. The public Cauchy prover reads only original linear group parameters, two derived scalar tables, permutation and records; it does not use the block group bases, field archive or masks. Verification shares permuted G2 masks and roots. Insecure public-seed setup; no complete log or SOTA claim."
        })
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use ark_ff::One;
    #[test]
    fn public_kernel_and_all_small_historical_queries_match() {
        let public = PublicSetup::fixture(4, &mut StdRng::seed_from_u64(1699));
        let blocks = BlockSetup::new(&public);
        let cauchy = PublicCauchy::new(&public);
        let mut counts = (0, 0);
        for encoding in 0..16_u32 {
            let values: Vec<_> = (0..4).map(|i| Fr::from((encoding >> i) & 1)).collect();
            let transformed = cauchy.apply(&public, &values);
            for (k, &got) in transformed.iter().enumerate() {
                let mut expected = Fr::zero();
                for (j, &value) in values.iter().enumerate() {
                    expected += value * cauchy.kernel[(4 + j - k) % 4];
                }
                assert_eq!(got, expected);
            }
            let mut archive = Archive::new(4);
            for &value in &values {
                archive.append(&public, &blocks, value);
            }
            for n in 0..=4 {
                for m in 0..=n {
                    assert_eq!(
                        cauchy.prefix(&public, &blocks.permutation, &values, m, n),
                        archive.prefix(&blocks, m, n).proof
                    );
                    counts.0 += 1;
                }
                for i in 0..n {
                    assert_eq!(
                        cauchy.point(&public, &blocks.permutation, &values, i, n),
                        archive.point(&blocks, i, n).proof
                    );
                    counts.1 += 1;
                }
            }
        }
        assert_eq!(counts, (240, 160));
        assert_eq!(cauchy.kernel[0], Fr::zero());
        use ark_poly::EvaluationDomain;
        for d in 1..4 {
            let h = public.domain.element(d);
            assert_eq!(cauchy.kernel[d], h / (Fr::from(4_u64) * (Fr::one() - h)));
        }
    }
}
