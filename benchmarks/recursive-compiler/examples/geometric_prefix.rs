//! Interactive geometric prefix screen; no detached protocol or log backend.
#![forbid(unsafe_code)]

use ark_bls12_381::{Bls12_381, Fr, G1Affine, G1Projective, G2Affine};
use ark_ec::{pairing::Pairing, AdditiveGroup, AffineRepr, CurveGroup, VariableBaseMSM};
use ark_ff::{Field, UniformRand, Zero};
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};
use rand::{rngs::OsRng, rngs::StdRng, SeedableRng};
use serde_json::json;
use std::{hint::black_box, time::Instant};

type Prepared = <Bls12_381 as Pairing>::G2Prepared;

fn ns(start: Instant) -> u64 {
    start.elapsed().as_nanos() as u64
}
fn valid(p: G1Affine) -> bool {
    p.is_on_curve() && p.is_in_correct_subgroup_assuming_on_curve()
}
fn msm(points: &[G1Affine], weights: &[Fr]) -> G1Affine {
    assert_eq!(points.len(), weights.len());
    G1Projective::msm_unchecked(points, weights).into_affine()
}
fn powers(r: Fr, n: usize) -> Vec<Fr> {
    let mut x = Fr::ONE;
    (0..n)
        .map(|_| {
            let out = x;
            x *= r;
            out
        })
        .collect()
}
fn encode(p: G1Affine) -> Vec<u8> {
    let mut bytes = Vec::new();
    p.serialize_compressed(&mut bytes).unwrap();
    bytes
}
fn decode(bytes: &[u8]) -> Option<G1Affine> {
    let mut remaining = bytes;
    let p = G1Affine::deserialize_compressed(&mut remaining).ok()?;
    remaining.is_empty().then_some(p)
}

struct Parameters {
    q: usize,
    g1: Vec<Option<G1Affine>>,
    g2: Vec<G2Affine>,
}

impl Parameters {
    fn fixture(width: usize, rng: &mut StdRng) -> Self {
        let q = width + 1; // The X^2 commitment must stop before the G1 hole.
        let tau = loop {
            let t = Fr::rand(&mut *rng);
            if !t.is_zero() {
                break t;
            }
        };
        let mut power = Fr::ONE;
        let mut g1 = Vec::new();
        let mut g2 = Vec::new();
        for k in 0..=2 * q {
            g1.push((k != q + 1).then(|| (G1Affine::generator() * power).into_affine()));
            if k <= q {
                g2.push((G2Affine::generator() * power).into_affine());
            }
            power *= tau;
        }
        Self { q, g1, g2 }
    }

    fn point(&self, k: usize) -> G1Affine {
        self.g1[k].expect("public arithmetic never reads the missing power")
    }

    fn validate(&self) -> bool {
        let q = self.q;
        if q < 3 || self.g1.len() != 2 * q + 1 || self.g2.len() != q + 1 {
            return false;
        }
        if !self.g1.iter().enumerate().all(|(i, p)| {
            if i == q + 1 {
                p.is_none()
            } else {
                p.is_some_and(|p| valid(p) && !p.is_zero())
            }
        }) || !self.g2.iter().all(|p| {
            p.is_on_curve() && p.is_in_correct_subgroup_assuming_on_curve() && !p.is_zero()
        }) || self.point(0) != G1Affine::generator()
            || self.g2[0] != G2Affine::generator()
        {
            return false;
        }
        let equal = |a: G1Affine, b: G2Affine, c: G1Affine, d: G2Affine| {
            Bls12_381::multi_pairing([a, (-c.into_group()).into_affine()], [b, d]).is_zero()
        };
        (0..q).all(|k| equal(self.point(k + 1), self.g2[0], self.point(k), self.g2[1]))
            && (1..q).all(|k| equal(self.point(0), self.g2[k + 1], self.point(1), self.g2[k]))
            && equal(self.point(q + 2), self.g2[0], self.point(q), self.g2[2])
            && (q + 2..2 * q)
                .all(|k| equal(self.point(k + 1), self.g2[0], self.point(k), self.g2[1]))
    }

    fn verifier(&self) -> Verifier {
        Verifier {
            q: self.q,
            g2: self.g2.clone(),
            fixed: [self.g2[0].into(), self.g2[1].into(), self.g2[self.q].into()],
        }
    }

    fn commit(&self, values: &[Fr]) -> G1Affine {
        assert!(values.len() < self.q);
        msm(
            &(0..values.len())
                .map(|j| self.point(j + 2))
                .collect::<Vec<_>>(),
            values,
        )
    }

    fn coefficient_control(&self, values: &[Fr], m: usize, n: usize, r: Fr) -> G1Affine {
        assert!(0 < m && m < n && n < self.q);
        let mut coefficients = vec![Fr::ZERO; 2 * self.q + 1];
        for (i, weight) in powers(r, m).into_iter().enumerate() {
            for (j, value) in values.iter().enumerate().take(n).skip(m) {
                coefficients[self.q + 1 - i + j] += weight * value;
            }
        }
        assert!(coefficients[self.q + 1].is_zero());
        let (points, scalars): (Vec<_>, Vec<_>) = coefficients
            .into_iter()
            .enumerate()
            .filter(|(_, value)| !value.is_zero())
            .map(|(i, value)| (self.point(i), value))
            .unzip();
        msm(&points, &scalars)
    }
}

struct History {
    width: usize,
    commitments: Vec<G1Affine>,
    ordinary: Vec<Vec<G1Affine>>,
    working: Vec<G1Affine>,
    // Comparison-only monomial quotients: no AGM-free claim for that protocol.
    monomial: Vec<Vec<G1Affine>>,
}

impl History {
    fn new(width: usize) -> Self {
        Self {
            width,
            commitments: vec![G1Affine::zero()],
            ordinary: vec![Vec::new()],
            working: vec![G1Affine::zero(); width],
            monomial: vec![Vec::new()],
        }
    }

    fn append(&mut self, p: &Parameters, value: Fr) {
        let j = self.commitments.len() - 1;
        assert!(j < self.width && self.width < p.q);
        let mut points: Vec<_> = (0..self.width)
            .map(|i| {
                let mut point = self.working[i].into_group();
                if i != j {
                    point += p.point(p.q + 1 - i + j) * value;
                }
                point
            })
            .collect();
        points.push(self.commitments[j].into_group() + p.point(j + 2) * value);
        let mut normalized = G1Projective::normalize_batch(&points);
        self.commitments.push(normalized.pop().unwrap());
        self.ordinary.push(normalized[..j + 1].to_vec());
        self.working = if j + 1 == self.width {
            Vec::new()
        } else {
            normalized
        };
        let mut row = vec![G1Affine::zero()];
        for m in 1..=j {
            let old = self.monomial[j].get(m).copied().unwrap_or_default();
            row.push((old.into_group() + p.point(j - m) * value).into_affine());
        }
        self.monomial.push(row);
    }

    fn statement(&self, m: usize, n: usize) -> Statement {
        Statement {
            m,
            n,
            old: self.commitments[m],
            new: self.commitments[n],
        }
    }

    fn prove(&self, m: usize, n: usize, r: Fr) -> G1Affine {
        assert!(0 < m && m < n && n <= self.width);
        let differences: Vec<_> = (0..m)
            .map(|i| self.ordinary[n][i].into_group() - self.ordinary[m][i])
            .collect();
        msm(&G1Projective::normalize_batch(&differences), &powers(r, m))
    }

    fn monomial(&self, m: usize, n: usize) -> G1Affine {
        (self.monomial[n][m].into_group() - self.monomial[m].get(m).copied().unwrap_or_default())
            .into_affine()
    }
}

#[derive(Clone, Copy)]
struct Statement {
    m: usize,
    n: usize,
    old: G1Affine,
    new: G1Affine,
}

struct Verifier {
    q: usize,
    g2: Vec<G2Affine>,
    fixed: [Prepared; 3], // generator, tau and tau^q; other powers are affine.
}

impl Verifier {
    fn shape(&self, s: Statement) -> bool {
        0 < s.m && s.m < s.n && s.n < self.q && valid(s.old) && valid(s.new)
    }

    fn allowed(&self, r: Fr) -> bool {
        self.g2[0] * r != self.g2[1].into_group()
    }

    fn challenge(&self, s: Statement) -> Fr {
        assert!(self.shape(s)); // The full statement is fixed before sampling.
        loop {
            let r = Fr::rand(&mut OsRng);
            if self.allowed(r) {
                return r;
            }
        }
    }

    fn verify(&self, s: Statement, r: Fr, bytes: &[u8], four_terms: bool) -> bool {
        if !self.shape(s) {
            return false;
        }
        let Some(w) = decode(bytes) else { return false };
        let denominator = self.g2[1].into_group() - self.g2[0] * r;
        if denominator.is_zero() {
            return false;
        }
        let difference = s.new.into_group() - s.old;
        let rm = r.pow([s.m as u64]);
        if four_terms {
            Bls12_381::multi_pairing(
                [
                    difference.into_affine(),
                    (-difference * rm).into_affine(),
                    (-w.into_group()).into_affine(),
                    (w * r).into_affine(),
                ],
                [
                    self.fixed[2].clone(),
                    self.g2[self.q - s.m].into(),
                    self.fixed[1].clone(),
                    self.fixed[0].clone(),
                ],
            )
            .is_zero()
        } else {
            let numerator = self.g2[self.q].into_group() - self.g2[self.q - s.m] * rm;
            Bls12_381::multi_pairing(
                [difference.into_affine(), (-w.into_group()).into_affine()],
                [numerator.into_affine(), denominator.into_affine()],
            )
            .is_zero()
        }
    }

    fn verify_monomial(&self, s: Statement, bytes: &[u8]) -> bool {
        if !self.shape(s) {
            return false;
        }
        let Some(w) = decode(bytes) else {
            return false;
        };
        Bls12_381::multi_pairing(
            [
                (s.new.into_group() - s.old).into_affine(),
                (-w.into_group()).into_affine(),
            ],
            [self.fixed[0].clone(), self.g2[s.m + 2].into()],
        )
        .is_zero()
    }
}

// Coefficient i of each Lagrange interpolation polynomial on the challenges.
// This receives public scalars only, not a setup secret or group representation.
fn coefficient_weights(challenges: &[Fr], i: usize) -> Vec<Fr> {
    assert!(i < challenges.len());
    challenges
        .iter()
        .enumerate()
        .map(|(j, r)| {
            let mut coefficients = vec![Fr::ONE];
            let mut denominator = Fr::ONE;
            for (k, t) in challenges.iter().enumerate() {
                if j == k {
                    continue;
                }
                denominator *= *r - t;
                let mut next = vec![Fr::ZERO; coefficients.len() + 1];
                for (d, c) in coefficients.iter().enumerate() {
                    next[d] -= *c * t;
                    next[d + 1] += c;
                }
                coefficients = next;
            }
            coefficients[i] * denominator.inverse().expect("distinct challenges")
        })
        .collect()
}

fn main() {
    let seed: u64 = std::env::args()
        .nth(1)
        .expect("public seed")
        .parse()
        .unwrap();
    let mut rng = StdRng::seed_from_u64(seed);
    let mut output = Vec::new();
    let widths = if seed % 2 == 0 { [16, 64] } else { [64, 16] };
    for width in widths {
        let start = Instant::now();
        let p = Parameters::fixture(width, &mut rng);
        assert!(p.validate());
        let v = p.verifier();
        let setup_ns = ns(start);
        let values: Vec<_> = (0..width).map(|_| Fr::rand(&mut rng)).collect();
        let mut history = History::new(width);
        let mut insertion_ns = Vec::new();
        for (j, value) in values.iter().enumerate() {
            let start = Instant::now();
            history.append(&p, *value);
            insertion_ns.push(ns(start));
            assert_eq!(history.commitments[j + 1], p.commit(&values[..=j]));
        }
        let mut rounds = Vec::new();
        for (label, m, n) in [
            ("early", 1, width),
            ("middle", width / 2, width),
            ("adjacent", width - 1, width),
            ("historical", width / 4, width / 2),
        ] {
            let s = history.statement(m, n);
            let monomial = encode(history.monomial(m, n));
            for round in 0..3 {
                let start = Instant::now();
                let r = v.challenge(s);
                let challenge_ns = ns(start);
                let start = Instant::now();
                let w = black_box(history.prove(m, n, black_box(r)));
                let prove_ns = ns(start);
                let start = Instant::now();
                let control = black_box(p.coefficient_control(&values, m, n, r));
                let coefficient_ns = ns(start);
                assert_eq!(w, control);
                let bytes = encode(w);
                assert_eq!(bytes.len(), 48);
                let mut verify_ns = [0; 2];
                let order = if seed % 2 == 0 { [0, 1] } else { [1, 0] };
                for which in order {
                    let start = Instant::now();
                    assert!(v.verify(s, r, &bytes, which == 1));
                    verify_ns[which] = ns(start);
                }
                let start = Instant::now();
                let baseline = black_box(encode(history.monomial(m, n)));
                let monomial_query_ns = ns(start);
                assert_eq!(baseline, monomial);
                let start = Instant::now();
                assert!(v.verify_monomial(s, &baseline));
                let monomial_verify_ns = ns(start);
                let mut rb = Vec::new();
                r.serialize_compressed(&mut rb).unwrap();
                rounds.push(json!({"family":label,"m":m,"n":n,"round":round,
                    "challenge_ns":challenge_ns,"prove_ns":prove_ns,"coefficient_ns":coefficient_ns,
                    "verify_two_terms_ns":verify_ns[0],"verify_four_terms_ns":verify_ns[1],
                    "monomial_query_ns":monomial_query_ns,"monomial_verify_ns":monomial_verify_ns,
                    "challenge_hex":rb.iter().map(|b|format!("{b:02x}")).collect::<String>()}));
            }
        }
        let m = width / 2;
        let s = history.statement(m, width);
        let mut challenges = Vec::new();
        while challenges.len() < m {
            let r = v.challenge(s);
            if !challenges.contains(&r) {
                challenges.push(r);
            }
        }
        let witnesses: Vec<_> = challenges
            .iter()
            .map(|r| history.prove(m, width, *r))
            .collect();
        for (r, w) in challenges.iter().zip(&witnesses) {
            assert!(v.verify(s, *r, &encode(*w), false));
        }
        for i in [0, m / 2, m - 1] {
            let extracted = msm(&witnesses, &coefficient_weights(&challenges, i));
            let expected =
                (history.ordinary[width][i].into_group() - history.ordinary[m][i]).into_affine();
            assert_eq!(extracted, expected);
        }
        output.push(json!({"width":width,"q":p.q,"setup_ns":setup_ns,
            "public_g1_points":2*p.q,"public_g2_points":p.q+1,
            "prefix_verifier_g2_points":p.q+1,"prefix_verifier_prepared_fixed_points":3,
            "commitment_history_points":history.commitments.len(),
            "ordinary_history_points":history.ordinary.iter().map(Vec::len).sum::<usize>(),
            "working_points_after_full":history.working.len(),
            "monomial_comparator_history_points":history.monomial.iter().map(Vec::len).sum::<usize>(),
            "monomial_proper_quotients":width*(width-1)/2,
            "control_value_scalars":values.len(),"insertion_ns":insertion_ns,"rounds":rounds,
            "interpolation_transcripts":m,"interpolated_opening_comparisons":3}));
    }
    println!(
        "{}",
        serde_json::to_string_pretty(&json!({"seed":seed,"widths":output,
        "interactive_only":true,"production_setup":false,"sota_claim":false,
        "new_root_backend":false,"all_checks_passed":true}))
        .unwrap()
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formal_geometric_identity_including_zero_challenge() {
        let mut rng = StdRng::seed_from_u64(2703);
        let mut identities = 0;
        for width in [4, 16, 64] {
            let q = width + 1;
            let values: Vec<_> = (0..width).map(|_| Fr::rand(&mut rng)).collect();
            for n in 2..=width {
                for m in 1..n {
                    for r in [Fr::ZERO, Fr::ONE, Fr::from(2), Fr::from(17)] {
                        // W = X^(q+2) (sum_j v_(m+j) X^j)
                        //                 (sum_a r^a X^(m-1-a)).
                        let mut w = vec![Fr::ZERO; 2 * q + 1];
                        for (j, value) in values[m..n].iter().enumerate() {
                            for (a, weight) in powers(r, m).into_iter().enumerate() {
                                w[q + 2 + j + m - 1 - a] += *value * weight;
                            }
                        }
                        assert!(w[q + 1].is_zero());
                        let mut left = vec![Fr::ZERO; 2 * q + 2];
                        for (j, value) in w.iter().enumerate() {
                            left[j] -= r * value;
                            left[j + 1] += value;
                        }
                        let mut right = vec![Fr::ZERO; 2 * q + 2];
                        for (j, value) in values.iter().enumerate().take(n).skip(m) {
                            right[j + 2 + q] += value;
                            right[j + 2 + q - m] -= *value * r.pow([m as u64]);
                        }
                        assert_eq!(left, right);
                        identities += 1;
                    }
                }
            }
        }
        assert_eq!(identities, 8568);
    }

    #[test]
    fn all_binary_histories_and_interpolated_zero_openings() {
        let p = Parameters::fixture(4, &mut StdRng::seed_from_u64(2700));
        assert!(p.validate());
        let v = p.verifier();
        let target = Bls12_381::pairing(p.point(1), p.g2[p.q]);
        let mut comparisons = 0;
        for mask in 0..16 {
            let values: Vec<_> = (0..4).map(|i| Fr::from((mask >> i & 1) as u64)).collect();
            let mut h = History::new(4);
            for (j, value) in values.iter().enumerate() {
                h.append(&p, *value);
                assert_eq!(h.commitments[j + 1], p.commit(&values[..=j]));
            }
            for n in 2..=4 {
                for m in 1..n {
                    let s = h.statement(m, n);
                    let rs: Vec<_> = (0..m).map(|i| Fr::from(i as u64)).collect();
                    assert!(rs.iter().all(|r| v.allowed(*r)));
                    let mut ws = Vec::new();
                    for r in &rs {
                        let w = h.prove(m, n, *r);
                        assert_eq!(w, p.coefficient_control(&values, m, n, *r));
                        assert!(v.verify(s, *r, &encode(w), false));
                        assert!(v.verify(s, *r, &encode(w), true));
                        ws.push(w);
                        comparisons += 1;
                    }
                    for i in 0..m {
                        let y = msm(&ws, &coefficient_weights(&rs, i));
                        assert_eq!(
                            y,
                            (h.ordinary[n][i].into_group() - h.ordinary[m][i]).into_affine()
                        );
                        assert!(Bls12_381::multi_pairing(
                            [
                                (s.new.into_group() - s.old).into_affine(),
                                (-y.into_group()).into_affine()
                            ],
                            [p.g2[p.q - 1 - i], p.g2[0]]
                        )
                        .is_zero());
                    }
                    assert!(v.verify_monomial(s, &encode(h.monomial(m, n))));
                }
            }
            for n in 1..=4 {
                for (i, value) in values.iter().enumerate().take(n) {
                    assert_eq!(
                        Bls12_381::multi_pairing(
                            [
                                h.commitments[n],
                                (-h.ordinary[n][i].into_group()).into_affine()
                            ],
                            [p.g2[p.q - 1 - i], p.g2[0]]
                        ),
                        target * value
                    );
                }
            }
        }
        assert_eq!(comparisons, 160);
    }

    #[test]
    fn malformed_claims_and_encodings_are_rejected() {
        let p = Parameters::fixture(4, &mut StdRng::seed_from_u64(2701));
        let v = p.verifier();
        let mut h = History::new(4);
        for j in 1..=4 {
            h.append(&p, Fr::from(j));
        }
        let s = h.statement(2, 4);
        let r = Fr::from(7);
        let bytes = encode(h.prove(2, 4, r));
        for mode in [false, true] {
            assert!(v.verify(s, r, &bytes, mode));
            let mut trailing = bytes.clone();
            trailing.push(0);
            assert!(!v.verify(s, r, &trailing, mode));
            assert!(!v.verify(s, r, &bytes[..47], mode));
            assert!(!v.verify(Statement { m: 0, ..s }, r, &bytes, mode));
            assert!(!v.verify(Statement { m: 4, ..s }, r, &bytes, mode));
            assert!(!v.verify(Statement { n: 5, ..s }, r, &bytes, mode));
            assert!(!v.verify(
                s,
                r,
                &encode((h.prove(2, 4, r).into_group() + G1Affine::generator()).into_affine()),
                mode
            ));
        }
        let mut bad = Parameters::fixture(4, &mut StdRng::seed_from_u64(2702));
        bad.g1[bad.q + 1] = Some(G1Affine::generator());
        assert!(!bad.validate());
        // An invalid local key exercises the explicit denominator rejection.
        let mut denominator = v;
        denominator.g2[1] = (denominator.g2[0] * r).into_affine();
        assert!(!denominator.verify(s, r, &bytes, false));
        assert!(!denominator.verify(s, r, &bytes, true));
    }
}
