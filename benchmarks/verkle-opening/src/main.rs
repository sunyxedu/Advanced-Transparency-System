//! Actual compressed IPA multiproofs; no trie, log, or prefix protocol.
#![forbid(unsafe_code)]
use ark_ff::PrimeField;
use banderwagon::{Element, Fr};
use ipa_multipoint::{
    crs::CRS,
    lagrange_basis::{LagrangeBasis, PrecomputedWeights},
    multiproof::{MultiPoint, MultiPointProof, ProverQuery, VerifierQuery},
    transcript::Transcript,
};
use rand::{rngs::StdRng, RngCore, SeedableRng};
use serde_json::json;
use std::time::Instant;

const WIDTH: usize = 256;
const PROOF_BYTES: usize = 32 * (2 * 8 + 2);

fn decode(bytes: &[u8]) -> MultiPointProof {
    // This harness only decodes the fixed format for its pinned public width.
    assert_eq!(bytes.len(), PROOF_BYTES);
    MultiPointProof::from_bytes(bytes, WIDTH).unwrap()
}

fn run(seed: u64) {
    assert_eq!(rayon::current_num_threads(), 1);
    let setup_start = Instant::now();
    let crs = CRS::new(WIDTH, b"eth_verkle_oct_2021");
    let weights = PrecomputedWeights::new(WIDTH);
    let setup_ns = setup_start.elapsed().as_nanos();
    // Compare generated, checked points with the dependency's embedded CRS.
    assert_eq!(crs.to_bytes(), CRS::default().to_bytes());
    let mut rng = StdRng::seed_from_u64(seed);
    let mut cases = Vec::new();
    let sizes = if seed % 2 == 0 {
        [1, 8, 64]
    } else {
        [64, 8, 1]
    };
    for q in sizes {
        let mut polynomials = Vec::new();
        let mut commitments: Vec<Element> = Vec::new();
        for _ in 0..q {
            let values = (0..WIDTH)
                .map(|_| {
                    let mut bytes = [0_u8; 32];
                    rng.fill_bytes(&mut bytes);
                    Fr::from_le_bytes_mod_order(&bytes)
                })
                .collect();
            let poly = LagrangeBasis::new(values);
            commitments.push(crs.commit_lagrange_poly(&poly));
            polynomials.push(poly);
        }
        let queries: Vec<_> = (0..q)
            .map(|i| {
                let point = (i * 73 + 17) % WIDTH;
                ProverQuery {
                    commitment: commitments[i],
                    result: polynomials[i].evaluate_in_domain(point),
                    poly: polynomials[i].clone(),
                    point,
                }
            })
            .collect();
        let mut verifier_queries: Vec<VerifierQuery> =
            queries.iter().cloned().map(Into::into).collect();
        let mut rounds = Vec::new();
        for _ in 0..3 {
            let start = Instant::now();
            // Includes the owned-query and public-CRS clones required by this API.
            let proof = MultiPoint::open(
                crs.clone(),
                &weights,
                &mut Transcript::new(b"vt"),
                queries.clone(),
            );
            let prove_ns = start.elapsed().as_nanos();
            let bytes = proof.to_bytes().unwrap();
            assert_eq!(proof.open_proof.L_vec.len(), 8);
            assert_eq!(proof.open_proof.R_vec.len(), 8);
            assert_eq!(bytes.len(), PROOF_BYTES);
            let start = Instant::now();
            let detached = decode(&bytes);
            assert!(detached.check(
                &crs,
                &weights,
                &verifier_queries,
                &mut Transcript::new(b"vt")
            ));
            let decode_verify_ns = start.elapsed().as_nanos();
            assert_eq!(detached, proof);
            verifier_queries[0].result += Fr::from(1_u64);
            assert!(!detached.check(
                &crs,
                &weights,
                &verifier_queries,
                &mut Transcript::new(b"vt")
            ));
            verifier_queries[0].result -= Fr::from(1_u64);
            rounds.push(
                json!({"prove_ns":prove_ns,"decode_verify_ns":decode_verify_ns,
                "proof_bytes":bytes.len(),"verified":true,"changed_value_rejected":true}),
            );
        }
        cases.push(json!({"independent_commitments":q,"queries":q,
            "rounds":rounds,"proof_only_amortized_bytes":PROOF_BYTES as f64/q as f64,
            "claimed_commitment_payload_bytes":32*q,
            "claimed_scalar_payload_bytes":32*q,
            "retained_polynomial_scalar_payload_bytes":32*WIDTH*q,
            "note":"Claim payload excludes positions, framing and root authentication. Polynomial clones and temporaries are additional."}));
    }
    println!(
        "{}",
        json!({"schema":"ats-verkle-opening-screen-v1","seed":seed,
        "width":WIDTH,"rayon_threads":rayon::current_num_threads(),"setup_ns":setup_ns,
        "public_crs_compressed_payload_bytes":32*(WIDTH+1),
        "public_weights_scalar_payload_bytes":32*(4*WIDTH-2),
        "cases":cases,"full_trie_proof":false,"historical_log_protocol":false})
    );
}

fn main() {
    let seed = std::env::args()
        .nth(1)
        .map(|x| x.parse().unwrap())
        .unwrap_or(2100);
    run(seed);
}
