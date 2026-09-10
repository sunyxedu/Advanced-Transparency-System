//! Reuse triangular prefix histories for public-coin aggregation. Research only.
#![forbid(unsafe_code)]

use ark_bls12_381::{Bls12_381, Fr, G1Affine, G1Projective, G2Affine, G2Projective};
use ark_ec::{pairing::Pairing, AdditiveGroup, AffineRepr, CurveGroup, VariableBaseMSM};
use ark_ff::{batch_inversion, Field, UniformRand, Zero};
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};
use rand::{rngs::StdRng, SeedableRng};
use serde_json::json;
use std::{collections::BTreeMap, time::Instant};

type PreparedG2 = <Bls12_381 as Pairing>::G2Prepared;

fn msm(points: &[G1Affine], scalars: &[Fr]) -> G1Projective {
    assert_eq!(points.len(), scalars.len());
    G1Projective::msm_unchecked(points, scalars)
}
fn evaluate(f: &[Fr], t: Fr) -> Fr {
    f.iter().rev().fold(Fr::ZERO, |a, b| a * t + b)
}
fn divide(f: &[Fr], z: Fr) -> (Vec<Fr>, Fr) {
    if f.len() == 1 {
        return (vec![], f[0]);
    }
    let mut q = vec![Fr::ZERO; f.len() - 1];
    q[f.len() - 2] = f[f.len() - 1];
    for i in (1..f.len() - 1).rev() {
        q[i - 1] = f[i] + z * q[i];
    }
    let remainder = f[0] + z * q[0];
    (q, remainder)
}
fn multiply_linear(f: &[Fr], z: Fr) -> Vec<Fr> {
    let mut out = vec![Fr::ZERO; f.len() + 1];
    for (i, c) in f.iter().enumerate() {
        out[i] -= z * c;
        out[i + 1] += c;
    }
    out
}
fn difference(a: &[Fr], b: &[Fr]) -> Vec<Fr> {
    assert_eq!(a.len(), b.len());
    a.iter().zip(b).map(|(x, y)| x - y).collect()
}
fn powers(r: Fr, count: usize) -> Vec<Fr> {
    let mut x = Fr::ONE;
    (0..count)
        .map(|_| {
            let out = x;
            x *= r;
            out
        })
        .collect()
}

struct Parameters {
    width: usize,
    powers: Vec<G1Affine>,
    lagrange: Vec<Vec<Fr>>,
    lagrange_points: Vec<G1Affine>,
    updates: Vec<Vec<G1Affine>>,
    verifier: Verifier,
}
struct Verifier {
    width: usize,
    g2: PreparedG2,
    tau_g2: PreparedG2,
    // Pinned prescribed-divisor table, used by the separate-proof comparator.
    divisors: Vec<PreparedG2>,
}
impl Parameters {
    fn fixture(width: usize, rng: &mut StdRng) -> Self {
        assert!(width >= 2);
        // Public fixture seed reveals tau. This is not a deployment ceremony.
        let tau = loop {
            let x = Fr::rand(&mut *rng);
            if (0..width).all(|i| x != Fr::from(i as u64)) {
                break x;
            }
        };
        let scalars = powers(tau, width);
        let points: Vec<_> = scalars
            .iter()
            .map(|s| (G1Affine::generator() * s).into_affine())
            .collect();
        let g2_powers: Vec<_> = scalars
            .iter()
            .map(|s| (G2Affine::generator() * s).into_affine())
            .collect();
        let mut z = vec![Fr::ONE];
        let mut divisor_points = Vec::new();
        for m in 0..width {
            divisor_points.push(
                G2Projective::msm_unchecked(&g2_powers[..z.len()], &z)
                    .into_affine()
                    .into(),
            );
            z = multiply_linear(&z, Fr::from(m as u64));
        }
        let mut lagrange = Vec::new();
        let mut lagrange_points = Vec::new();
        let mut updates = Vec::new();
        // Everything below is derived publicly from polynomial coefficients and powers.
        for j in 0..width {
            let point = Fr::from(j as u64);
            let (mut basis, rem) = divide(&z, point);
            assert!(rem.is_zero());
            let scale = evaluate(&basis, point).inverse().unwrap();
            for c in &mut basis {
                *c *= scale;
            }
            lagrange_points.push(msm(&points, &basis).into_affine());
            let mut row = Vec::new();
            let mut q = basis.clone();
            for m in 1..=j {
                let (next, rem) = divide(&q, Fr::from((m - 1) as u64));
                assert!(rem.is_zero());
                q = next;
                row.push(msm(&points[..q.len()], &q).into_affine());
            }
            lagrange.push(basis);
            updates.push(row);
        }
        Self {
            width,
            powers: points,
            lagrange,
            lagrange_points,
            updates,
            verifier: Verifier {
                width,
                g2: g2_powers[0].into(),
                tau_g2: g2_powers[1].into(),
                divisors: divisor_points,
            },
        }
    }
    fn commit(&self, f: &[Fr]) -> G1Affine {
        msm(&self.powers[..f.len()], f).into_affine()
    }
}

// Exactly the proper (m,n) quotient triangle; no shifted quotients or scalar polynomials.
struct Cache {
    rows: Vec<Vec<G1Affine>>,
}
impl Cache {
    fn get(&self, m: usize, n: usize) -> G1Affine {
        assert!(m >= 1 && m <= n && n < self.rows.len());
        if m == n {
            G1Affine::zero()
        } else {
            self.rows[n][m - 1]
        }
    }
    fn points(&self) -> usize {
        self.rows.iter().map(Vec::len).sum()
    }
}
struct History {
    cache: Cache,
    commitments: Vec<G1Affine>,
    polynomials: Vec<Vec<Fr>>,
}
impl History {
    fn build(p: &Parameters, values: &[Fr]) -> Self {
        assert_eq!(p.width, values.len());
        let mut current = vec![G1Projective::zero(); p.width];
        let mut rows = vec![vec![]];
        let mut commitments = vec![G1Affine::zero()];
        let mut polynomials = vec![vec![Fr::ZERO; p.width]];
        for (j, value) in values.iter().enumerate() {
            for (entry, update) in current[1..=j].iter_mut().zip(&p.updates[j]) {
                *entry += *update * value;
            }
            rows.push(G1Projective::normalize_batch(&current[1..=j]));
            commitments.push((commitments[j] + p.lagrange_points[j] * value).into_affine());
            let mut f = polynomials[j].clone();
            for (c, b) in f.iter_mut().zip(&p.lagrange[j]) {
                *c += *b * value;
            }
            polynomials.push(f);
        }
        let cache = Cache { rows };
        assert_eq!(cache.points(), p.width * (p.width - 1) / 2);
        Self {
            cache,
            commitments,
            polynomials,
        }
    }
}

#[derive(Clone)]
struct Claim {
    old: usize,
    new: usize,
    before: G1Affine,
    after: G1Affine,
}
fn encode_claims(claims: &[Claim]) -> Vec<u8> {
    let mut out = (claims.len() as u32).to_le_bytes().to_vec();
    for c in claims {
        out.extend((c.old as u32).to_le_bytes());
        out.extend((c.new as u32).to_le_bytes());
        c.before.serialize_compressed(&mut out).unwrap();
        c.after.serialize_compressed(&mut out).unwrap();
    }
    assert_eq!(out.len(), 4 + 104 * claims.len());
    out
}
fn decode_claims(bytes: &[u8], width: usize) -> Option<Vec<Claim>> {
    let k = u32::from_le_bytes(bytes.get(..4)?.try_into().ok()?) as usize;
    if !(1..=8).contains(&k) || bytes.len() != 4 + 104 * k {
        return None;
    }
    let mut input = &bytes[4..];
    let mut out = Vec::with_capacity(k);
    for _ in 0..k {
        let old = u32::from_le_bytes(input[..4].try_into().ok()?) as usize;
        let new = u32::from_le_bytes(input[4..8].try_into().ok()?) as usize;
        if old == 0 || old >= new || new > width {
            return None;
        }
        input = &input[8..];
        out.push(Claim {
            old,
            new,
            before: G1Affine::deserialize_compressed(&mut input).ok()?,
            after: G1Affine::deserialize_compressed(&mut input).ok()?,
        });
    }
    Some(out)
}
fn encode_points(points: &[G1Affine]) -> Vec<u8> {
    let mut out = Vec::new();
    for p in points {
        p.serialize_compressed(&mut out).unwrap();
    }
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
fn divisor_values(claims: &[Claim], t: Fr) -> Option<Vec<Fr>> {
    let maximum = claims.iter().map(|c| c.old).max()?;
    let mut values = vec![Fr::ONE; maximum + 1];
    for j in 0..maximum {
        let factor = t - Fr::from(j as u64);
        if factor.is_zero() {
            return None;
        }
        values[j + 1] = values[j] * factor;
    }
    Some(claims.iter().map(|c| values[c.old]).collect())
}
fn first(caches: &[&Cache], claims: &[Claim], r: Fr) -> G1Affine {
    let points: Vec<_> = caches
        .iter()
        .zip(claims)
        .map(|(h, c)| h.get(c.old, c.new))
        .collect();
    msm(&points, &powers(r, claims.len())).into_affine()
}
fn newton_second(caches: &[&Cache], claims: &[Claim], r: Fr, t: Fr) -> Option<G1Affine> {
    let maximum = claims.iter().map(|c| c.old).max()?;
    let mut inverses: Vec<_> = (0..maximum).map(|j| t - Fr::from(j as u64)).collect();
    if inverses.iter().any(Zero::is_zero) || r.is_zero() {
        return None;
    }
    batch_inversion(&mut inverses);
    let mut points = Vec::new();
    let mut scalars = Vec::new();
    for ((cache, c), rpower) in caches.iter().zip(claims).zip(powers(r, claims.len())) {
        let mut weight = rpower;
        for j in (1..=c.old).rev() {
            weight *= inverses[j - 1];
            points.push(cache.get(j, c.new) - cache.get(j, c.old));
            scalars.push(weight);
        }
    }
    Some(msm(&G1Projective::normalize_batch(&points), &scalars).into_affine())
}
fn coefficient_first(
    p: &Parameters,
    hs: &[&History],
    claims: &[Claim],
    r: Fr,
) -> (Vec<Fr>, G1Affine) {
    let mut d = vec![Fr::ZERO; p.width - 1];
    for ((h, c), w) in hs.iter().zip(claims).zip(powers(r, claims.len())) {
        let mut q = difference(&h.polynomials[c.new], &h.polynomials[c.old]);
        for j in 0..c.old {
            let (next, rem) = divide(&q, Fr::from(j as u64));
            assert!(rem.is_zero());
            q = next;
        }
        for (a, b) in d.iter_mut().zip(q) {
            *a += w * b;
        }
    }
    let point = p.commit(&d);
    (d, point)
}
fn coefficient_second(
    p: &Parameters,
    hs: &[&History],
    claims: &[Claim],
    r: Fr,
    t: Fr,
    d: &[Fr],
) -> G1Affine {
    let mut z = divisor_values(claims, t).unwrap();
    batch_inversion(&mut z);
    let mut f = vec![Fr::ZERO; p.width];
    for (((h, c), w), inverse) in hs.iter().zip(claims).zip(powers(r, claims.len())).zip(z) {
        for (out, v) in f
            .iter_mut()
            .zip(difference(&h.polynomials[c.new], &h.polynomials[c.old]))
        {
            *out += w * inverse * v;
        }
    }
    for (a, b) in f.iter_mut().zip(d) {
        *a -= b;
    }
    let (q, rem) = divide(&f, t);
    assert!(rem.is_zero());
    p.commit(&q)
}
fn verify(p: &Verifier, statement: &[u8], proof: &[u8], r: Fr, t: Fr) -> bool {
    if r.is_zero() {
        return false;
    }
    let Some(claims) = decode_claims(statement, p.width) else {
        return false;
    };
    let Some(points) = decode_points(proof, 2) else {
        return false;
    };
    let Some(mut z) = divisor_values(&claims, t) else {
        return false;
    };
    batch_inversion(&mut z);
    let mut bases = Vec::new();
    let mut scalars = Vec::new();
    for ((c, w), inverse) in claims.iter().zip(powers(r, claims.len())).zip(z) {
        bases.extend([c.after, c.before]);
        scalars.extend([w * inverse, -w * inverse]);
    }
    bases.push(points[1]);
    scalars.push(t);
    let left = msm(&bases, &scalars) - points[0];
    Bls12_381::multi_pairing(
        [left.into_affine(), (-points[1].into_group()).into_affine()],
        [p.g2.clone(), p.tau_g2.clone()],
    )
    .is_zero()
}
fn verify_separate(p: &Verifier, statement: &[u8], proof: &[u8]) -> bool {
    let Some(claims) = decode_claims(statement, p.width) else {
        return false;
    };
    let Some(points) = decode_points(proof, claims.len()) else {
        return false;
    };
    let mut rng = rand::rngs::OsRng;
    let weights: Vec<_> = claims.iter().map(|_| Fr::rand(&mut rng)).collect();
    let mut bases = Vec::new();
    let mut scalars = Vec::new();
    let mut buckets: BTreeMap<usize, (Vec<G1Affine>, Vec<Fr>)> = BTreeMap::new();
    for ((c, q), w) in claims.iter().zip(points).zip(weights) {
        bases.extend([c.after, c.before]);
        scalars.extend([w, -w]);
        let bucket = buckets.entry(c.old).or_default();
        bucket.0.push(q);
        bucket.1.push(-w);
    }
    let mut g1 = vec![msm(&bases, &scalars).into_affine()];
    let mut g2 = vec![p.g2.clone()];
    for (m, (points, weights)) in buckets {
        g1.push(msm(&points, &weights).into_affine());
        g2.push(p.divisors[m].clone());
    }
    Bls12_381::multi_pairing(g1, g2).is_zero()
}

fn main() {
    let seed: u64 = std::env::args()
        .nth(1)
        .map(|x| x.parse().unwrap())
        .unwrap_or(2400);
    let mut rng = StdRng::seed_from_u64(seed);
    let mut cases = Vec::new();
    let mut setups = Vec::new();
    let widths = if seed % 2 == 0 { [16, 64] } else { [64, 16] };
    for width in widths {
        let begin = Instant::now();
        let p = Parameters::fixture(width, &mut rng);
        let setup_ns = begin.elapsed().as_nanos();
        let begin = Instant::now();
        let histories: Vec<_> = (0..8)
            .map(|_| {
                History::build(
                    &p,
                    &(0..width).map(|_| Fr::rand(&mut rng)).collect::<Vec<_>>(),
                )
            })
            .collect();
        let history_build_ns = begin.elapsed().as_nanos();
        setups.push(json!({"width":width,"setup_ns":setup_ns,"eight_history_build_ns":history_build_ns,
            "prefix_cache_points_per_history":width*(width-1)/2,"prefix_cache_bytes_per_history":48*width*(width-1)/2,
            "additional_shifted_history_points":0,"all_checkpoint_bytes_per_history":48*(width+1),
            "control_polynomial_bytes_per_history":32*width*(width+1),
            "public_update_table_group_bytes":48*width*(width-1)/2,
            "public_power_and_divisor_payload_bytes":144*width+96*(width-1),
            "public_lagrange_group_bytes":48*width,"public_lagrange_scalar_bytes":32*width*width,
            "aggregate_verifier_group_bytes":240,"separate_verifier_divisor_extra_bytes":96*(width-1)}));
        for (label, old, new) in [
            ("early", 1, width / 4),
            ("middle", width / 4, width / 2),
            ("late", width / 2, width - 1),
            ("adjacent", width - 1, width),
        ] {
            for k in [1_usize, 8] {
                let hs: Vec<_> = histories[..k].iter().collect();
                let caches: Vec<_> = hs.iter().map(|h| &h.cache).collect();
                let claims: Vec<_> = hs
                    .iter()
                    .enumerate()
                    .map(|(i, h)| {
                        let n = new.saturating_sub(i % 3).max(2);
                        let m = old.min(n - 1);
                        Claim {
                            old: m,
                            new: n,
                            before: h.commitments[m],
                            after: h.commitments[n],
                        }
                    })
                    .collect();
                let statement = encode_claims(&claims);
                let mut rounds = Vec::new();
                for round in 0..3 {
                    let mut coins = rand::rngs::OsRng;
                    let begin = Instant::now();
                    let r = loop {
                        let r = Fr::rand(&mut coins);
                        if !r.is_zero() {
                            break r;
                        }
                    };
                    let r_ns = begin.elapsed().as_nanos();
                    let cached_first = (seed as usize + round) % 2 == 0;
                    let cached_begin = || {
                        let b = Instant::now();
                        let d = first(&caches, &claims, r);
                        (d, b.elapsed().as_nanos())
                    };
                    let direct_begin = || {
                        let b = Instant::now();
                        let d = coefficient_first(&p, &hs, &claims, r);
                        (d, b.elapsed().as_nanos())
                    };
                    let (a, b) = if cached_first {
                        (cached_begin(), direct_begin())
                    } else {
                        let b = direct_begin();
                        (cached_begin(), b)
                    };
                    assert_eq!(a.0, b.0 .1);
                    let begin = Instant::now();
                    let t = loop {
                        let t = Fr::rand(&mut coins);
                        if divisor_values(&claims, t).is_some() {
                            break t;
                        }
                    };
                    let t_ns = begin.elapsed().as_nanos();
                    let cached_end = || {
                        let b = Instant::now();
                        let pi = newton_second(&caches, &claims, r, t).unwrap();
                        (pi, b.elapsed().as_nanos())
                    };
                    let direct_end = || {
                        let b2 = Instant::now();
                        let pi = coefficient_second(&p, &hs, &claims, r, t, &b.0 .0);
                        (pi, b2.elapsed().as_nanos())
                    };
                    let (c, d) = if cached_first {
                        (cached_end(), direct_end())
                    } else {
                        let d = direct_end();
                        (cached_end(), d)
                    };
                    assert_eq!(c.0, d.0);
                    let proof = encode_points(&[a.0, c.0]);
                    let begin = Instant::now();
                    let ordinary = encode_points(
                        &caches
                            .iter()
                            .zip(&claims)
                            .map(|(h, c)| h.get(c.old, c.new))
                            .collect::<Vec<_>>(),
                    );
                    let ordinary_query_ns = begin.elapsed().as_nanos();
                    let check = || {
                        let b = Instant::now();
                        assert!(verify(&p.verifier, &statement, &proof, r, t));
                        b.elapsed().as_nanos()
                    };
                    let separate = || {
                        let b = Instant::now();
                        assert!(verify_separate(&p.verifier, &statement, &ordinary));
                        b.elapsed().as_nanos()
                    };
                    let (v, s) = if cached_first {
                        (check(), separate())
                    } else {
                        let s = separate();
                        (check(), s)
                    };
                    let mut changed = claims.clone();
                    changed[0].after = (changed[0].after + G1Affine::generator()).into_affine();
                    assert!(!verify(&p.verifier, &encode_claims(&changed), &proof, r, t));
                    rounds.push(json!({"cached_first":cached_first,"cached_first_ns":a.1,"cached_second_ns":c.1,"cached_total_ns":a.1+c.1,
                        "coefficient_first_ns":b.1,"coefficient_second_ns":d.1,"coefficient_total_ns":b.1+d.1,
                        "aggregate_decode_verify_ns":v,"verifier_coins_ns":r_ns+t_ns,"aggregate_verifier_with_coins_ns":v+r_ns+t_ns,
                        "separate_lookup_encode_ns":ordinary_query_ns,"separate_decode_verify_ns":s,
                        "equal_messages":true,"accepted":true,"changed_commitment_rejected":true}));
                }
                let mut distinct: Vec<_> = claims.iter().map(|c| c.old).collect();
                distinct.sort_unstable();
                distinct.dedup();
                cases.push(json!({"width":width,"label":label,"claims":k,"endpoints":claims.iter().map(|c|[c.old,c.new]).collect::<Vec<_>>(),
                    "sum_prefix_lengths":claims.iter().map(|c|c.old).sum::<usize>(),"maximum_prefix_length":claims.iter().map(|c|c.old).max(),
                    "separate_pairing_terms_after_grouping":distinct.len()+1,"aggregate_pairing_terms":2,
                    "statement_bytes":statement.len(),"aggregate_proof_bytes":96,"verifier_challenge_bytes":64,"separate_proof_bytes":48*k,"rounds":rounds}));
            }
        }
    }
    println!(
        "{}",
        json!({"schema":"ats-newton-prefix-screen-v1","seed":seed,"setups":setups,"cases":cases,
        "fiat_shamir":false,"historical_log_protocol":false,
        "security":"Public-seed trapdoor fixture; fresh OS verifier coins. Conditional algebraic-model argument for prescribed divisibility is separate. No deployment or unconditional security claim.",
        "timing":"Aggregate prover timers read parsed claims and include witness lookup, scalar coefficients, differences, normalization and MSMs. They exclude input/output serialization, setup and historical cache construction. Verification includes checked decoding and scalar divisor evaluation; aggregate challenge generation is separately charged and included in its verifier total. Separate verification groups identical pinned divisors and includes fresh private coins. The separate query timer includes lookup and serialization. No log-path, divisor-table authentication, network or record-byte hashing is timed."})
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn unequal_widths_share_one_opening_key() {
        let small = Parameters::fixture(4, &mut StdRng::seed_from_u64(2397));
        let large = Parameters::fixture(8, &mut StdRng::seed_from_u64(2397));
        assert_eq!(small.powers, large.powers[..4]);
        let a = History::build(&small, &[Fr::ONE; 4]);
        let b = History::build(&large, &(1..=8).map(Fr::from).collect::<Vec<_>>());
        let hs = [&a, &b];
        let caches = [&a.cache, &b.cache];
        let claims = [
            Claim {
                old: 2,
                new: 4,
                before: a.commitments[2],
                after: a.commitments[4],
            },
            Claim {
                old: 5,
                new: 8,
                before: b.commitments[5],
                after: b.commitments[8],
            },
        ];
        let r = Fr::from(7_u64);
        let t = Fr::from(19_u64);
        let d = first(&caches, &claims, r);
        let pi = newton_second(&caches, &claims, r, t).unwrap();
        let (coeff, expected) = coefficient_first(&large, &hs, &claims, r);
        assert_eq!(d, expected);
        assert_eq!(pi, coefficient_second(&large, &hs, &claims, r, t, &coeff));
        assert!(verify(
            &large.verifier,
            &encode_claims(&claims),
            &encode_points(&[d, pi]),
            r,
            t
        ));
    }
    #[test]
    fn exhaustive_small_histories_match_polynomials() {
        let p = Parameters::fixture(4, &mut StdRng::seed_from_u64(2399));
        for bits in 0..16_u64 {
            let h = History::build(
                &p,
                &(0..4)
                    .map(|j| Fr::from((bits >> j) & 1))
                    .collect::<Vec<_>>(),
            );
            for n in 2..=4 {
                for m in 1..n {
                    assert_eq!(h.commitments[n], p.commit(&h.polynomials[n]));
                    let claim = Claim {
                        old: m,
                        new: n,
                        before: h.commitments[m],
                        after: h.commitments[n],
                    };
                    let claims = [claim];
                    let r = Fr::from(5_u64);
                    let t = Fr::from(11_u64);
                    let d = first(&[&h.cache], &claims, r);
                    let (coeff, expected) = coefficient_first(&p, &[&h], &claims, r);
                    assert_eq!(d, expected);
                    let pi = newton_second(&[&h.cache], &claims, r, t).unwrap();
                    assert_eq!(pi, coefficient_second(&p, &[&h], &claims, r, t, &coeff));
                    assert!(verify(
                        &p.verifier,
                        &encode_claims(&claims),
                        &encode_points(&[d, pi]),
                        r,
                        t
                    ));
                    assert!(verify_separate(
                        &p.verifier,
                        &encode_claims(&claims),
                        &encode_points(&[d])
                    ));
                }
            }
        }
    }
    #[test]
    fn proper_prefix_boundaries_and_challenges_are_checked() {
        let p = Parameters::fixture(4, &mut StdRng::seed_from_u64(2398));
        let h = History::build(&p, &[Fr::ONE; 4]);
        let claims = [Claim {
            old: 2,
            new: 4,
            before: h.commitments[2],
            after: h.commitments[4],
        }];
        let r = Fr::from(5_u64);
        let t = Fr::from(11_u64);
        let proof = encode_points(&[
            first(&[&h.cache], &claims, r),
            newton_second(&[&h.cache], &claims, r, t).unwrap(),
        ]);
        let statement = encode_claims(&claims);
        assert!(verify(&p.verifier, &statement, &proof, r, t));
        assert!(!verify(&p.verifier, &statement, &proof, Fr::ZERO, t));
        assert!(!verify(&p.verifier, &statement, &proof, r, Fr::ONE));
        for (m, n) in [(0, 4), (2, 2), (3, 2), (2, 5)] {
            let mut changed = claims.clone();
            changed[0].old = m;
            changed[0].new = n;
            assert!(!verify(&p.verifier, &encode_claims(&changed), &proof, r, t));
        }
        assert!(!verify(&p.verifier, &statement, &proof[..95], r, t));
        let mut trailing = proof.clone();
        trailing.push(0);
        assert!(!verify(&p.verifier, &statement, &trailing, r, t));
        assert!(!verify(&p.verifier, &statement, &[255; 96], r, t));
        let mut changed = decode_points(&proof, 2).unwrap();
        changed[1] = (changed[1] + G1Affine::generator()).into_affine();
        assert!(!verify(
            &p.verifier,
            &statement,
            &encode_points(&changed),
            r,
            t
        ));
        assert!(!verify(&p.verifier, &encode_claims(&[]), &proof, r, t));
    }
}
