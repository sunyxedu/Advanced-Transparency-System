//! Detached cached KZG aggregation experiment; see docs/DETACHED_OPENING_AGGREGATION.md.
#![forbid(unsafe_code)]

use ark_bls12_381::{Bls12_381, Fr, G1Affine, G1Projective, G2Affine};
use ark_ec::{pairing::Pairing, AdditiveGroup, AffineRepr, CurveGroup, VariableBaseMSM};
use ark_ff::{batch_inversion, Field, PrimeField, UniformRand, Zero};
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};
use rand::{rngs::StdRng, SeedableRng};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::time::Instant;

type PreparedG2 = <Bls12_381 as Pairing>::G2Prepared;

struct Parameters {
    powers: Vec<G1Affine>,
    verifier: VerifierParameters,
}

struct VerifierParameters {
    g2: PreparedG2,
    tau_g2: PreparedG2,
    transcript_key: Vec<u8>,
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
        let tau_g2 = (G2Affine::generator() * tau).into_affine();
        let mut transcript_key = (degree as u32).to_le_bytes().to_vec();
        G1Affine::generator()
            .serialize_compressed(&mut transcript_key)
            .unwrap();
        G2Affine::generator()
            .serialize_compressed(&mut transcript_key)
            .unwrap();
        tau_g2.serialize_compressed(&mut transcript_key).unwrap();
        assert_eq!(transcript_key.len(), 244);
        Self {
            powers,
            verifier: VerifierParameters {
                g2: G2Affine::generator().into(),
                tau_g2: tau_g2.into(),
                transcript_key,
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

const DOMAIN: &[u8] = b"ATS-CACHED-KZG-FS-v1\0";
const MAX_ATTEMPTS: u32 = 256;

// Reject noncanonical field encodings, rather than reducing biased bytes modulo p.
// The counter cap is part of the protocol: exhaustion returns failure.
fn sample_candidate(
    mut candidate: impl FnMut(u32) -> [u8; 32],
    allowed: impl Fn(Fr) -> bool,
) -> Option<(Fr, u32)> {
    for counter in 0..MAX_ATTEMPTS {
        let bytes = candidate(counter);
        if let Ok(x) = Fr::deserialize_compressed(&bytes[..]) {
            if allowed(x) {
                return Some((x, counter + 1));
            }
        }
    }
    None
}

fn challenge(
    key: &VerifierParameters,
    context: &[u8; 32],
    statement: &[u8],
    second: Option<(Fr, G1Affine)>,
    claims: &[Claim],
) -> Option<(Fr, u32)> {
    let mut prefix = Sha256::new();
    prefix.update(DOMAIN);
    prefix.update([u8::from(second.is_some())]);
    prefix.update(&key.transcript_key);
    prefix.update(context);
    prefix.update(statement);
    if let Some((r, d)) = second {
        let mut encoded = Vec::with_capacity(80);
        r.serialize_compressed(&mut encoded).unwrap();
        d.serialize_compressed(&mut encoded).unwrap();
        prefix.update(encoded);
    }
    sample_candidate(
        |counter| {
            let mut hash = prefix.clone();
            hash.update(counter.to_le_bytes());
            hash.finalize().into()
        },
        |x| match second {
            None => !x.is_zero(),
            Some(_) => claims.iter().all(|c| c.point != x),
        },
    )
}

struct Transcript {
    proof: Vec<u8>,
    r: Fr,
    t: Fr,
    attempts: [u32; 2],
}

fn prove_cached(
    key: &VerifierParameters,
    context: &[u8; 32],
    statement: &[u8],
    openings: &[G1Affine],
) -> Option<Transcript> {
    let claims = decode_claims(statement)?;
    if claims.len() != openings.len() {
        return None;
    }
    let (r, a) = challenge(key, context, statement, None, &claims)?;
    let d = msm(openings, &weights(r, claims.len())).into_affine();
    let (t, b) = challenge(key, context, statement, Some((r, d)), &claims)?;
    let pi = msm(openings, &evaluation_weights(&claims, r, t)?).into_affine();
    Some(Transcript {
        proof: encode_points(&[d, pi]),
        r,
        t,
        attempts: [a, b],
    })
}

fn prove_coefficients(
    p: &Parameters,
    context: &[u8; 32],
    statement: &[u8],
    polys: &[Vec<Fr>],
) -> Option<Transcript> {
    let claims = decode_claims(statement)?;
    let (r, a) = challenge(&p.verifier, context, statement, None, &claims)?;
    let (coefficients, d) = direct_first(p, polys, &claims, r);
    let (t, b) = challenge(&p.verifier, context, statement, Some((r, d)), &claims)?;
    let pi = direct_second(p, polys, &claims, &coefficients, r, t);
    Some(Transcript {
        proof: encode_points(&[d, pi]),
        r,
        t,
        attempts: [a, b],
    })
}

// All challenges are derived here; the caller cannot supply r or t.
fn verify_detached(
    key: &VerifierParameters,
    context: &[u8; 32],
    statement: &[u8],
    proof: &[u8],
) -> bool {
    let Some(claims) = decode_claims(statement) else {
        return false;
    };
    let Some(points) = decode_points(proof, 2) else {
        return false;
    };
    let Some((r, _)) = challenge(key, context, statement, None, &claims) else {
        return false;
    };
    let Some((t, _)) = challenge(key, context, statement, Some((r, points[0])), &claims) else {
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
    key.equation(msm(&bases, &scalars) - points[0], points[1].into_group())
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn scalar_hex(x: Fr) -> String {
    let mut bytes = Vec::new();
    x.serialize_compressed(&mut bytes).unwrap();
    hex(&bytes)
}

fn main() {
    let seed: u64 = std::env::args()
        .nth(1)
        .map(|x| x.parse().unwrap())
        .unwrap_or(2300);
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
            let fixture_and_cache_ns = start.elapsed().as_nanos();
            let statement = encode_claims(&claims);
            let ordinary = encode_points(&openings);
            let mut rounds = Vec::new();
            for round in 0..3 {
                // Public application contexts select distinct deterministic transcripts.
                let mut context = [0u8; 32];
                context[..8].copy_from_slice(&seed.to_le_bytes());
                context[8..16].copy_from_slice(&(round as u64).to_le_bytes());
                let cached_first = (seed as usize + round) % 2 == 0;
                let cached = || {
                    let start = Instant::now();
                    let transcript =
                        prove_cached(&p.verifier, &context, &statement, &openings).unwrap();
                    (transcript, start.elapsed().as_nanos())
                };
                let coefficients = || {
                    let start = Instant::now();
                    let transcript = prove_coefficients(&p, &context, &statement, &polys).unwrap();
                    (transcript, start.elapsed().as_nanos())
                };
                let (a, b) = if cached_first {
                    (cached(), coefficients())
                } else {
                    let b = coefficients();
                    (cached(), b)
                };
                assert_eq!(a.0.proof, b.0.proof);
                assert_eq!(a.0.attempts, b.0.attempts);
                let detached = || {
                    let start = Instant::now();
                    assert!(verify_detached(
                        &p.verifier,
                        &context,
                        &statement,
                        &a.0.proof
                    ));
                    start.elapsed().as_nanos()
                };
                let separate = || {
                    let start = Instant::now();
                    assert!(verify_separate_opening_batch(
                        &p.verifier,
                        &statement,
                        &ordinary
                    ));
                    start.elapsed().as_nanos()
                };
                let (detached_ns, separate_ns) = if cached_first {
                    (detached(), separate())
                } else {
                    let separate_ns = separate();
                    (detached(), separate_ns)
                };
                let mut changed = claims.clone();
                changed[0].value += Fr::ONE;
                assert!(!verify_detached(
                    &p.verifier,
                    &context,
                    &encode_claims(&changed),
                    &a.0.proof
                ));
                let mut changed_context = context;
                changed_context[31] ^= 1;
                assert!(!verify_detached(
                    &p.verifier,
                    &changed_context,
                    &statement,
                    &a.0.proof
                ));
                rounds.push(json!({
                    "cached_first":cached_first,"context_hex":hex(&context),
                    "cached_prove_ns":a.1,"coefficient_prove_ns":b.1,
                    "detached_decode_verify_ns":detached_ns,"ordinary_batch_decode_verify_ns":separate_ns,
                    "proof_hex":hex(&a.0.proof),"r_le_hex":scalar_hex(a.0.r),"t_le_hex":scalar_hex(a.0.t),
                    "hash_candidate_attempts":a.0.attempts,"exact_proof_match":true,
                    "accepted":true,"changed_value_rejected":true,"changed_context_rejected":true
                }));
            }
            cases.push(json!({"degree":degree,"claims":k,"distinct_points":k.min(4),
                "setup_ns":setup_ns,"fixture_and_cache_ns":fixture_and_cache_ns,
                "statement_hex":hex(&statement),"transcript_key_hex":hex(&p.verifier.transcript_key),
                "statement_bytes":statement.len(),"proof_bytes":96,"verifier_challenge_wire_bytes":0,
                "context_bytes":32,"verifier_key_bytes":244,
                "ordinary_proof_bytes":ordinary.len(),"cached_opening_bytes":48*k,
                "polynomial_scalar_bytes":32*(degree+1)*k,
                "public_power_and_g2_bytes":48*(degree+1)+192,"rounds":rounds}));
        }
    }
    println!(
        "{}",
        json!({"schema":"ats-detached-opening-screen-v1","seed":seed,"cases":cases,
        "domain_hex":hex(DOMAIN),"max_hash_attempts":MAX_ATTEMPTS,
        "fiat_shamir":true,"historical_log_protocol":false,
        "security":"Public-seed trapdoor fixture. Conditional hash-query algebraic random-oracle analysis; no deployment setup, standard-model theorem or unconditional security.",
        "timing":"Both prover paths include claim decoding, all transcript hashes, arithmetic and proof encoding. Verification includes checked claim/proof decoding, all transcript hashes and pairing work. Setup, fixture/cache creation, input statement encoding, key preparation, networking, root/path authentication and historical maintenance are excluded from query timers."})
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bytes(x: Fr) -> [u8; 32] {
        let mut out = Vec::new();
        x.serialize_compressed(&mut out).unwrap();
        out.try_into().unwrap()
    }

    #[test]
    fn rejection_sampling_is_canonical_bounded_and_excludes_forbidden_points() {
        let candidates = [[255; 32], [0; 32], bytes(Fr::from(3_u64))];
        assert_eq!(
            sample_candidate(|i| candidates[i as usize], |x| !x.is_zero()),
            Some((Fr::from(3_u64), 3))
        );
        assert_eq!(sample_candidate(|_| [255; 32], |_| true), None);
        assert_eq!(sample_candidate(|_| bytes(Fr::ONE), |x| x != Fr::ONE), None);
        assert_eq!(
            sample_candidate(
                |i| bytes(Fr::from(u64::from(i))),
                |x| x != Fr::ZERO && x != Fr::ONE
            ),
            Some((Fr::from(2_u64), 3))
        );
    }

    #[test]
    fn transcript_binding_and_checked_input_boundaries() {
        let p = Parameters::fixture(3, &mut StdRng::seed_from_u64(2299));
        let context = [19; 32];
        let polys = [
            vec![Fr::ONE, Fr::from(2_u64), Fr::from(3_u64)],
            vec![Fr::from(4_u64), Fr::from(5_u64), Fr::from(6_u64)],
        ];
        let claims: Vec<_> = polys
            .iter()
            .enumerate()
            .map(|(i, f)| {
                let point = Fr::from(i as u64 + 1);
                Claim {
                    commitment: p.commit(f),
                    point,
                    value: evaluate(f, point),
                }
            })
            .collect();
        let statement = encode_claims(&claims);
        let openings: Vec<_> = polys
            .iter()
            .zip(&claims)
            .map(|(f, c)| {
                let mut numerator = f.clone();
                numerator[0] -= c.value;
                p.commit(&divide_linear(&numerator, c.point).0)
            })
            .collect();
        let transcript = prove_cached(&p.verifier, &context, &statement, &openings).unwrap();
        assert!(verify_detached(
            &p.verifier,
            &context,
            &statement,
            &transcript.proof
        ));
        assert_eq!(
            transcript.proof,
            prove_coefficients(&p, &context, &statement, &polys)
                .unwrap()
                .proof
        );
        for field in 0..4 {
            let mut changed = claims.clone();
            match field {
                0 => {
                    changed[0].commitment =
                        (changed[0].commitment + G1Affine::generator()).into_affine()
                }
                1 => changed[0].point += Fr::ONE,
                2 => changed[0].value += Fr::ONE,
                _ => changed.reverse(),
            }
            assert!(!verify_detached(
                &p.verifier,
                &context,
                &encode_claims(&changed),
                &transcript.proof
            ));
        }
        assert!(!verify_detached(
            &p.verifier,
            &[20; 32],
            &statement,
            &transcript.proof
        ));
        let mut other_key = Parameters::fixture(3, &mut StdRng::seed_from_u64(2298)).verifier;
        assert!(!verify_detached(
            &other_key,
            &context,
            &statement,
            &transcript.proof
        ));
        other_key.g2 = p.verifier.g2.clone();
        other_key.tau_g2 = p.verifier.tau_g2.clone();
        other_key.transcript_key = p.verifier.transcript_key.clone();
        other_key.transcript_key[..4].copy_from_slice(&4_u32.to_le_bytes());
        assert!(!verify_detached(
            &other_key,
            &context,
            &statement,
            &transcript.proof
        ));
        let points = decode_points(&transcript.proof, 2).unwrap();
        for i in 0..2 {
            let mut changed = points.clone();
            changed[i] = (changed[i] + G1Affine::generator()).into_affine();
            assert!(!verify_detached(
                &p.verifier,
                &context,
                &statement,
                &encode_points(&changed)
            ));
        }
        for bad in [&transcript.proof[..95], &[255; 96][..]] {
            assert!(!verify_detached(&p.verifier, &context, &statement, bad));
        }
        let mut trailing = transcript.proof.clone();
        trailing.push(0);
        assert!(!verify_detached(
            &p.verifier,
            &context,
            &statement,
            &trailing
        ));
        let mut bad_scalar = statement.clone();
        bad_scalar[52..84].fill(255);
        for bad in [
            &statement[..3],
            &bad_scalar,
            &encode_claims(&[]),
            &encode_claims(&vec![claims[0].clone(); 65]),
        ] {
            assert!(!verify_detached(
                &p.verifier,
                &context,
                bad,
                &transcript.proof
            ));
        }
        assert!(prove_cached(&p.verifier, &context, &statement, &openings[..1]).is_none());
    }

    #[test]
    fn zero_witnesses_and_repeated_points_are_valid() {
        let p = Parameters::fixture(2, &mut StdRng::seed_from_u64(2297));
        let claim = Claim {
            commitment: p.commit(&[Fr::from(7_u64)]),
            point: Fr::ONE,
            value: Fr::from(7_u64),
        };
        let statement = encode_claims(&[claim.clone(), claim]);
        let transcript =
            prove_cached(&p.verifier, &[0; 32], &statement, &[G1Affine::zero(); 2]).unwrap();
        assert!(verify_detached(
            &p.verifier,
            &[0; 32],
            &statement,
            &transcript.proof
        ));
    }
}
