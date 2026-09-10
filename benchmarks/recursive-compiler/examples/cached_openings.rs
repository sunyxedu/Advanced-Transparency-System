//! Public-coin KZG aggregation screen; no Fiat-Shamir or historical log protocol.
#![forbid(unsafe_code)]

use ark_bls12_381::{Bls12_381, Fr, G1Affine, G1Projective, G2Affine};
use ark_ec::{pairing::Pairing, AdditiveGroup, AffineRepr, CurveGroup, VariableBaseMSM};
use ark_ff::{batch_inversion, Field, PrimeField, UniformRand, Zero};
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};
use rand::{rngs::StdRng, SeedableRng};
use serde_json::json;
use std::time::Instant;

type PreparedG2 = <Bls12_381 as Pairing>::G2Prepared;

struct Parameters {
    powers: Vec<G1Affine>,
    verifier: VerifierParameters,
}

struct VerifierParameters {
    g2: PreparedG2,
    tau_g2: PreparedG2,
}

impl Parameters {
    fn fixture(degree: usize, rng: &mut StdRng) -> Self {
        // The public seed makes this trapdoor fixture unsuitable for deployment.
        let tau = nonzero(rng);
        let mut power = Fr::ONE;
        let powers = (0..=degree)
            .map(|_| {
                let point = G1Affine::generator().mul_bigint(power.into_bigint());
                power *= tau;
                point.into_affine()
            })
            .collect();
        Self {
            powers,
            verifier: VerifierParameters {
                g2: G2Affine::generator().into(),
                tau_g2: (G2Affine::generator() * tau).into_affine().into(),
            },
        }
    }

    fn commit(&self, coefficients: &[Fr]) -> G1Affine {
        assert!(coefficients.len() <= self.powers.len());
        msm(&self.powers[..coefficients.len()], coefficients).into_affine()
    }
}

impl VerifierParameters {
    fn equation(&self, left: G1Projective, right: G1Projective) -> bool {
        Bls12_381::multi_pairing(
            [left.into_affine(), (-right).into_affine()],
            [self.g2.clone(), self.tau_g2.clone()],
        )
        .is_zero()
    }
}

#[derive(Clone)]
struct Claim {
    commitment: G1Affine,
    point: Fr,
    value: Fr,
}

fn nonzero(rng: &mut impl rand::RngCore) -> Fr {
    loop {
        let x = Fr::rand(&mut *rng);
        if !x.is_zero() {
            return x;
        }
    }
}

fn msm(points: &[G1Affine], scalars: &[Fr]) -> G1Projective {
    assert_eq!(points.len(), scalars.len());
    G1Projective::msm_unchecked(points, scalars)
}

fn weights(r: Fr, k: usize) -> Vec<Fr> {
    assert!(!r.is_zero());
    let mut power = Fr::ONE;
    (0..k)
        .map(|_| {
            let out = power;
            power *= r;
            out
        })
        .collect()
}

fn evaluation_weights(claims: &[Claim], r: Fr, t: Fr) -> Option<Vec<Fr>> {
    let mut denominators: Vec<_> = claims.iter().map(|c| t - c.point).collect();
    if r.is_zero() || denominators.iter().any(Zero::is_zero) {
        return None;
    }
    batch_inversion(&mut denominators);
    for (w, power) in denominators.iter_mut().zip(weights(r, claims.len())) {
        *w *= power;
    }
    Some(denominators)
}

fn evaluate(f: &[Fr], z: Fr) -> Fr {
    f.iter().rev().fold(Fr::ZERO, |a, b| a * z + b)
}

// Synthetic division, including a separately returned remainder.
fn divide_linear(f: &[Fr], z: Fr) -> (Vec<Fr>, Fr) {
    assert!(f.len() >= 2);
    let mut quotient = vec![Fr::ZERO; f.len() - 1];
    let last = quotient.len() - 1;
    quotient[last] = f[f.len() - 1];
    for i in (1..f.len() - 1).rev() {
        quotient[i - 1] = f[i] + z * quotient[i];
    }
    let remainder = f[0] + z * quotient[0];
    (quotient, remainder)
}

fn encode_claims(claims: &[Claim]) -> Vec<u8> {
    let mut out = (claims.len() as u32).to_le_bytes().to_vec();
    for claim in claims {
        claim.commitment.serialize_compressed(&mut out).unwrap();
        claim.point.serialize_compressed(&mut out).unwrap();
        claim.value.serialize_compressed(&mut out).unwrap();
    }
    assert_eq!(out.len(), 4 + 112 * claims.len());
    out
}

fn decode_claims(bytes: &[u8]) -> Option<Vec<Claim>> {
    let k = u32::from_le_bytes(bytes.get(..4)?.try_into().ok()?) as usize;
    if !(1..=64).contains(&k) || bytes.len() != 4 + 112 * k {
        return None;
    }
    let mut input = &bytes[4..];
    let mut claims = Vec::with_capacity(k);
    for _ in 0..k {
        claims.push(Claim {
            commitment: G1Affine::deserialize_compressed(&mut input).ok()?,
            point: Fr::deserialize_compressed(&mut input).ok()?,
            value: Fr::deserialize_compressed(&mut input).ok()?,
        });
    }
    Some(claims)
}

fn encode_points(points: &[G1Affine]) -> Vec<u8> {
    let mut out = Vec::new();
    for p in points {
        p.serialize_compressed(&mut out).unwrap();
    }
    assert_eq!(out.len(), 48 * points.len());
    out
}

fn decode_points(bytes: &[u8], count: usize) -> Option<Vec<G1Affine>> {
    if bytes.len() != 48 * count {
        return None;
    }
    let mut input = bytes;
    (0..count)
        .map(|_| G1Affine::deserialize_compressed(&mut input).ok())
        .collect()
}

fn verify_aggregate(p: &VerifierParameters, statement: &[u8], proof: &[u8], r: Fr, t: Fr) -> bool {
    let Some(claims) = decode_claims(statement) else {
        return false;
    };
    let Some(points) = decode_points(proof, 2) else {
        return false;
    };
    let Some(w) = evaluation_weights(&claims, r, t) else {
        return false;
    };
    let values: Fr = claims.iter().zip(&w).map(|(c, a)| c.value * a).sum();
    let mut bases: Vec<_> = claims.iter().map(|c| c.commitment).collect();
    bases.extend([points[1], G1Affine::generator()]);
    let mut scalars = w;
    scalars.extend([t, -values]);
    let left = msm(&bases, &scalars) - points[0];
    p.equation(left, points[1].into_group())
}

fn verify_separate_opening_batch(p: &VerifierParameters, statement: &[u8], proof: &[u8]) -> bool {
    let Some(claims) = decode_claims(statement) else {
        return false;
    };
    let Some(points) = decode_points(proof, claims.len()) else {
        return false;
    };
    // Fresh private coefficients, after the complete received batch is fixed.
    let mut rng = rand::rngs::OsRng;
    let w: Vec<_> = claims.iter().map(|_| Fr::rand(&mut rng)).collect();
    let wz: Vec<_> = claims.iter().zip(&w).map(|(c, a)| c.point * a).collect();
    let values: Fr = claims.iter().zip(&w).map(|(c, a)| c.value * a).sum();
    let mut bases: Vec<_> = claims.iter().map(|c| c.commitment).collect();
    bases.extend(&points);
    bases.push(G1Affine::generator());
    let mut scalars = w.clone();
    scalars.extend(wz);
    scalars.push(-values);
    let left = msm(&bases, &scalars);
    p.equation(left, msm(&points, &w))
}

fn direct_first(p: &Parameters, polys: &[Vec<Fr>], claims: &[Claim], r: Fr) -> (Vec<Fr>, G1Affine) {
    let mut d = vec![Fr::ZERO; polys[0].len() - 1];
    for ((f, claim), w) in polys.iter().zip(claims).zip(weights(r, claims.len())) {
        let mut numerator = f.clone();
        numerator[0] -= claim.value;
        let (q, remainder) = divide_linear(&numerator, claim.point);
        assert!(remainder.is_zero());
        for (a, b) in d.iter_mut().zip(q) {
            *a += w * b;
        }
    }
    let commitment = p.commit(&d);
    (d, commitment)
}

fn direct_second(
    p: &Parameters,
    polys: &[Vec<Fr>],
    claims: &[Claim],
    d: &[Fr],
    r: Fr,
    t: Fr,
) -> G1Affine {
    let w = evaluation_weights(claims, r, t).unwrap();
    let mut numerator = vec![Fr::ZERO; polys[0].len()];
    for ((f, claim), w) in polys.iter().zip(claims).zip(w) {
        for (a, b) in numerator.iter_mut().zip(f) {
            *a += w * b;
        }
        numerator[0] -= w * claim.value;
    }
    for (a, b) in numerator.iter_mut().zip(d) {
        *a -= b;
    }
    let (quotient, remainder) = divide_linear(&numerator, t);
    assert!(remainder.is_zero());
    p.commit(&quotient)
}

fn main() {
    let seed: u64 = std::env::args()
        .nth(1)
        .map(|x| x.parse().unwrap())
        .unwrap_or(2200);
    let mut rng = StdRng::seed_from_u64(seed);
    let mut cases = Vec::new();
    for degree in [32, 256] {
        let start = Instant::now();
        let p = Parameters::fixture(degree, &mut rng);
        let setup_ns = start.elapsed().as_nanos();
        let sizes = if seed % 2 == 0 {
            [1, 8, 64]
        } else {
            [64, 8, 1]
        };
        for k in sizes {
            let start = Instant::now();
            let mut polys = Vec::new();
            let mut claims = Vec::new();
            let mut openings = Vec::new();
            for i in 0..k {
                let f: Vec<_> = (0..=degree).map(|_| Fr::rand(&mut rng)).collect();
                let z = Fr::from((i % 4 + 1) as u64);
                let y = evaluate(&f, z);
                let mut numerator = f.clone();
                numerator[0] -= y;
                let (q, remainder) = divide_linear(&numerator, z);
                assert!(remainder.is_zero());
                claims.push(Claim {
                    commitment: p.commit(&f),
                    point: z,
                    value: y,
                });
                openings.push(p.commit(&q));
                polys.push(f);
            }
            let fixture_and_opening_cache_ns = start.elapsed().as_nanos();
            let statement = encode_claims(&claims);
            let ordinary = encode_points(&openings);
            let mut rounds = Vec::new();
            for round in 0..3 {
                // Fresh verifier coins after the claims have been fixed.
                let mut verifier_rng = rand::rngs::OsRng;
                let start = Instant::now();
                let r = nonzero(&mut verifier_rng);
                let first_challenge_ns = start.elapsed().as_nanos();
                let cached_first = (seed as usize + round) % 2 == 0;
                let cached_begin = || {
                    let start = Instant::now();
                    let d = msm(&openings, &weights(r, k)).into_affine();
                    (d, start.elapsed().as_nanos())
                };
                let polynomial_begin = || {
                    let start = Instant::now();
                    let (d, commitment) = direct_first(&p, &polys, &claims, r);
                    (d, commitment, start.elapsed().as_nanos())
                };
                let (cached_d, direct_d) = if cached_first {
                    (cached_begin(), polynomial_begin())
                } else {
                    let direct = polynomial_begin();
                    (cached_begin(), direct)
                };
                assert_eq!(cached_d.0, direct_d.1);
                // The second challenge is drawn only after D has been fixed.
                let start = Instant::now();
                let t = loop {
                    let x = Fr::rand(&mut verifier_rng);
                    if claims.iter().all(|c| c.point != x) {
                        break x;
                    }
                };
                let second_challenge_ns = start.elapsed().as_nanos();
                let cached_finish = || {
                    let start = Instant::now();
                    let pi =
                        msm(&openings, &evaluation_weights(&claims, r, t).unwrap()).into_affine();
                    (pi, start.elapsed().as_nanos())
                };
                let polynomial_finish = || {
                    let start = Instant::now();
                    let pi = direct_second(&p, &polys, &claims, &direct_d.0, r, t);
                    (pi, start.elapsed().as_nanos())
                };
                let (cached_pi, direct_pi) = if cached_first {
                    (cached_finish(), polynomial_finish())
                } else {
                    let direct = polynomial_finish();
                    (cached_finish(), direct)
                };
                assert_eq!(cached_pi.0, direct_pi.0);
                let proof = encode_points(&[cached_d.0, cached_pi.0]);
                let aggregate_check = || {
                    let start = Instant::now();
                    assert!(verify_aggregate(&p.verifier, &statement, &proof, r, t));
                    start.elapsed().as_nanos()
                };
                let ordinary_check = || {
                    let start = Instant::now();
                    assert!(verify_separate_opening_batch(
                        &p.verifier,
                        &statement,
                        &ordinary
                    ));
                    start.elapsed().as_nanos()
                };
                let (aggregate_verify_ns, ordinary_batch_verify_ns) = if cached_first {
                    (aggregate_check(), ordinary_check())
                } else {
                    let ordinary = ordinary_check();
                    (aggregate_check(), ordinary)
                };
                let mut changed = claims.clone();
                changed[0].value += Fr::ONE;
                assert!(!verify_aggregate(
                    &p.verifier,
                    &encode_claims(&changed),
                    &proof,
                    r,
                    t
                ));
                assert!(!verify_aggregate(
                    &p.verifier,
                    &statement,
                    &proof,
                    Fr::ZERO,
                    t
                ));
                assert!(!verify_aggregate(
                    &p.verifier,
                    &statement,
                    &proof,
                    r,
                    claims[0].point
                ));
                assert!(!verify_aggregate(
                    &p.verifier,
                    &statement,
                    &proof[..95],
                    r,
                    t
                ));
                rounds.push(json!({"cached_first":cached_first,
                    "cached_first_round_ns":cached_d.1,"cached_second_round_ns":cached_pi.1,
                    "cached_total_ns":cached_d.1+cached_pi.1,
                    "polynomial_first_round_ns":direct_d.2,"polynomial_second_round_ns":direct_pi.1,
                    "polynomial_total_ns":direct_d.2+direct_pi.1,
                    "aggregate_decode_verify_ns":aggregate_verify_ns,
                    "verifier_challenge_generation_ns":first_challenge_ns+second_challenge_ns,
                    "aggregate_verifier_with_challenges_ns":aggregate_verify_ns+first_challenge_ns+second_challenge_ns,
                    "ordinary_batch_decode_verify_ns":ordinary_batch_verify_ns,
                    "proof_bytes":proof.len(),"exact_proof_match":true,
                    "valid_accepted":true,"changed_value_rejected":true,
                    "zero_r_rejected":true,"excluded_t_rejected":true,"short_proof_rejected":true}));
            }
            cases.push(
                json!({"degree":degree,"claims":k,"distinct_points":k.min(4),
                "setup_ns":setup_ns,"fixture_and_opening_cache_ns":fixture_and_opening_cache_ns,
                "statement_bytes":statement.len(),"ordinary_proof_bytes":ordinary.len(),
                "aggregate_proof_bytes":96,"verifier_challenge_scalar_bytes":64,
                "cached_opening_group_payload_bytes":48*k,
                "polynomial_scalar_payload_bytes":32*(degree+1)*k,
                "public_power_and_g2_payload_bytes":48*(degree+1)+192,
                "detached_verifier_group_payload_bytes":240,"rounds":rounds}),
            );
        }
    }
    println!(
        "{}",
        json!({"schema":"ats-cached-opening-screen-v1","seed":seed,"cases":cases,
        "fiat_shamir":false,"historical_log_protocol":false,
        "security":"Public-seed trapdoor fixture, with fresh OS verifier challenges. Conditional algebraic-model analysis is separate; no deployment setup or unconditional security.",
        "timing":"Paired aggregate construction from cached witnesses versus full coefficient access. Verification decodes statements and proof; aggregate challenge generation is charged separately and in its verifier total, and ordinary batching includes OS coins. Serialization, setup, fixture/cache creation, network rounds and root authentication are excluded from query timings."})
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zero_quotients_and_canonical_input_boundaries() {
        let p = Parameters::fixture(2, &mut StdRng::seed_from_u64(2199));
        let claim = Claim {
            commitment: p.commit(&[Fr::from(7_u64)]),
            point: Fr::from(2_u64),
            value: Fr::from(7_u64),
        };
        let claims = vec![claim.clone(), claim];
        let statement = encode_claims(&claims);
        let proof = encode_points(&[G1Affine::zero(), G1Affine::zero()]);
        let r = Fr::from(3_u64);
        let t = Fr::from(11_u64);
        assert!(verify_aggregate(&p.verifier, &statement, &proof, r, t));
        assert!(verify_separate_opening_batch(
            &p.verifier,
            &statement,
            &proof
        ));
        let mut changed = claims;
        changed[0].value += Fr::ONE;
        assert!(!verify_aggregate(
            &p.verifier,
            &encode_claims(&changed),
            &proof,
            r,
            t
        ));
        assert!(!verify_aggregate(
            &p.verifier,
            &statement[..3],
            &proof,
            r,
            t
        ));
        assert!(!verify_aggregate(
            &p.verifier,
            &encode_claims(&[]),
            &proof,
            r,
            t
        ));
        let mut trailing = proof;
        trailing.push(0);
        assert!(!verify_aggregate(&p.verifier, &statement, &trailing, r, t));
    }
}
