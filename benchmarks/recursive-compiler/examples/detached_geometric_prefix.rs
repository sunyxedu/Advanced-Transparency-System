//! Detached local prefix experiment. Public-seed parameters are insecure.
#![forbid(unsafe_code)]

use ark_bls12_381::{Bls12_381, Fr, G1Affine, G1Projective, G2Affine};
use ark_ec::{pairing::Pairing, AdditiveGroup, AffineRepr, CurveGroup, VariableBaseMSM};
use ark_ff::{Field, PrimeField, UniformRand, Zero};
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};
use rand::{rngs::StdRng, SeedableRng};
use serde_json::json;
use sha2::{Digest, Sha512};
use std::{hint::black_box, time::Instant};

const DOMAIN: &[u8] = b"ATS-GEOMETRIC-PREFIX-FS-v1\0";
const MAX_WIDTH: usize = 256; // Resource limit of this local experiment.
const STATEMENT_BYTES: usize = 32 + 4 + 4 + 48 + 48;

fn ns(start: Instant) -> u64 {
    start.elapsed().as_nanos() as u64
}
fn encode<T: CanonicalSerialize>(p: T) -> Vec<u8> {
    let mut bytes = Vec::new();
    p.serialize_compressed(&mut bytes).unwrap();
    bytes
}
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
fn point(bytes: &[u8]) -> Option<G1Affine> {
    if bytes.len() != 48 {
        return None;
    }
    let mut remaining = bytes;
    let p = G1Affine::deserialize_compressed(&mut remaining).ok()?;
    (remaining.is_empty() && encode(p) == bytes).then_some(p)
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

struct Parameters {
    q: usize,
    g1: Vec<Option<G1Affine>>,
    g2: Vec<G2Affine>,
}
impl Parameters {
    fn fixture(width: usize, rng: &mut StdRng) -> Self {
        assert!((2..=MAX_WIDTH).contains(&width));
        let q = width + 1;
        let tau = loop {
            let t = Fr::rand(&mut *rng);
            if !t.is_zero() {
                break t;
            }
        };
        let mut x = Fr::ONE;
        let mut g1 = Vec::new();
        let mut g2 = Vec::new();
        for k in 0..=2 * q {
            g1.push((k != q + 1).then(|| (G1Affine::generator() * x).into_affine()));
            if k <= q {
                g2.push((G2Affine::generator() * x).into_affine());
            }
            x *= tau;
        }
        Self { q, g1, g2 }
    }
    fn p(&self, k: usize) -> G1Affine {
        self.g1[k].expect("the missing power is never read")
    }
    fn validate(&self) -> bool {
        let q = self.q;
        if !(3..=MAX_WIDTH + 1).contains(&q) || self.g1.len() != 2 * q + 1 || self.g2.len() != q + 1
        {
            return false;
        }
        if !self.g1.iter().enumerate().all(|(k, p)| {
            if k == q + 1 {
                p.is_none()
            } else {
                p.is_some_and(|p| {
                    !p.is_zero() && p.is_on_curve() && p.is_in_correct_subgroup_assuming_on_curve()
                })
            }
        }) || !self.g2.iter().all(|p| {
            !p.is_zero() && p.is_on_curve() && p.is_in_correct_subgroup_assuming_on_curve()
        }) || self.p(0) != G1Affine::generator()
            || self.g2[0] != G2Affine::generator()
        {
            return false;
        }
        let equal = |a: G1Affine, b: G2Affine, c: G1Affine, d: G2Affine| {
            Bls12_381::multi_pairing([a, (-c.into_group()).into_affine()], [b, d]).is_zero()
        };
        (0..q).all(|k| equal(self.p(k + 1), self.g2[0], self.p(k), self.g2[1]))
            && (1..q).all(|k| equal(self.p(0), self.g2[k + 1], self.p(1), self.g2[k]))
            && equal(self.p(q + 2), self.g2[0], self.p(q), self.g2[2])
            && (q + 2..2 * q).all(|k| equal(self.p(k + 1), self.g2[0], self.p(k), self.g2[1]))
    }
    fn encoding(&self) -> Vec<u8> {
        let mut bytes = (self.q as u32).to_le_bytes().to_vec();
        for p in &self.g1 {
            bytes.push(u8::from(p.is_some()));
            if let Some(p) = p {
                bytes.extend(encode(*p));
            }
        }
        for p in &self.g2 {
            bytes.extend(encode(*p));
        }
        assert_eq!(bytes.len(), 194 * self.q + 101);
        bytes
    }
    fn commit(&self, values: &[Fr]) -> G1Affine {
        assert!(values.len() < self.q);
        msm(
            &(0..values.len()).map(|j| self.p(j + 2)).collect::<Vec<_>>(),
            values,
        )
    }
    // Independent expanded coefficient construction; no historical witness reads.
    fn control(&self, values: &[Fr], m: usize, n: usize, r: Fr) -> G1Affine {
        let mut coefficients = vec![Fr::ZERO; 2 * self.q + 1];
        for (i, weight) in powers(r, m).into_iter().enumerate() {
            for (j, value) in values.iter().enumerate().take(n).skip(m) {
                coefficients[self.q + 1 - i + j] += weight * value;
            }
        }
        assert!(coefficients[self.q + 1].is_zero());
        let (ps, cs): (Vec<_>, Vec<_>) = coefficients
            .into_iter()
            .enumerate()
            .filter(|(_, c)| !c.is_zero())
            .map(|(i, c)| (self.p(i), c))
            .unzip();
        msm(&ps, &cs)
    }
}

struct History {
    width: usize,
    commitments: Vec<G1Affine>,
    ordinary: Vec<Vec<G1Affine>>,
    working: Vec<G1Affine>,
}
impl History {
    fn new(width: usize) -> Self {
        Self {
            width,
            commitments: vec![G1Affine::zero()],
            ordinary: vec![Vec::new()],
            working: vec![G1Affine::zero(); width],
        }
    }
    fn append(&mut self, p: &Parameters, value: Fr) {
        let j = self.commitments.len() - 1;
        assert!(j < self.width && self.width < p.q);
        let mut ps: Vec<_> = (0..self.width)
            .map(|i| {
                let mut x = self.working[i].into_group();
                if i != j {
                    x += p.p(p.q + 1 - i + j) * value;
                }
                x
            })
            .collect();
        ps.push(self.commitments[j].into_group() + p.p(j + 2) * value);
        let mut row = G1Projective::normalize_batch(&ps);
        self.commitments.push(row.pop().unwrap());
        self.ordinary.push(row[..j + 1].to_vec());
        self.working = if j + 1 == self.width { Vec::new() } else { row };
    }
    fn statement(&self, context: [u8; 32], m: usize, n: usize) -> Statement {
        Statement {
            context,
            m,
            n,
            old: self.commitments[m],
            new: self.commitments[n],
        }
    }
    fn response(&self, m: usize, n: usize, r: Fr) -> G1Affine {
        assert!(0 < m && m < n && n <= self.width);
        let differences: Vec<_> = (0..m)
            .map(|i| self.ordinary[n][i].into_group() - self.ordinary[m][i])
            .collect();
        msm(&G1Projective::normalize_batch(&differences), &powers(r, m))
    }
    fn prove(&self, v: &Verifier, statement: &[u8]) -> Option<Vec<u8>> {
        let s = v.parse(statement)?;
        if s.n > self.width
            || self.commitments.get(s.m) != Some(&s.old)
            || self.commitments.get(s.n) != Some(&s.new)
        {
            return None;
        }
        let r = v.challenge(statement);
        if !v.allowed(r) {
            return None;
        }
        Some(encode(self.response(s.m, s.n, r)))
    }
}

#[derive(Clone, Copy)]
struct Statement {
    context: [u8; 32],
    m: usize,
    n: usize,
    old: G1Affine,
    new: G1Affine,
}
impl Statement {
    fn encoding(&self) -> Vec<u8> {
        let mut bytes = self.context.to_vec();
        bytes.extend(u32::try_from(self.m).unwrap().to_le_bytes());
        bytes.extend(u32::try_from(self.n).unwrap().to_le_bytes());
        bytes.extend(encode(self.old));
        bytes.extend(encode(self.new));
        assert_eq!(bytes.len(), STATEMENT_BYTES);
        bytes
    }
}

struct Verifier {
    q: usize,
    g2: Vec<G2Affine>,
    prefix: Sha512,
}
impl Verifier {
    fn new(p: &Parameters) -> Option<Self> {
        if !p.validate() {
            return None;
        }
        let mut prefix = Sha512::new();
        prefix.update(DOMAIN);
        prefix.update(p.encoding());
        Some(Self {
            q: p.q,
            g2: p.g2.clone(),
            prefix,
        })
    }
    fn parse(&self, bytes: &[u8]) -> Option<Statement> {
        if bytes.len() != STATEMENT_BYTES {
            return None;
        }
        let m = u32::from_le_bytes(bytes[32..36].try_into().ok()?) as usize;
        let n = u32::from_le_bytes(bytes[36..40].try_into().ok()?) as usize;
        if !(0 < m && m < n && n < self.q) {
            return None;
        }
        Some(Statement {
            context: bytes[..32].try_into().ok()?,
            m,
            n,
            old: point(&bytes[40..88])?,
            new: point(&bytes[88..136])?,
        })
    }
    fn digest(&self, statement: &[u8]) -> [u8; 64] {
        let mut h = self.prefix.clone();
        h.update(statement);
        h.finalize().into()
    }
    fn challenge(&self, statement: &[u8]) -> Fr {
        Fr::from_le_bytes_mod_order(&self.digest(statement))
    }
    fn allowed(&self, r: Fr) -> bool {
        self.g2[0] * r != self.g2[1].into_group()
    }
    fn verify(&self, statement: &[u8], proof: &[u8]) -> bool {
        let Some(s) = self.parse(statement) else {
            return false;
        };
        let Some(w) = point(proof) else {
            return false;
        };
        self.equation(s, self.challenge(statement), w)
    }
    // Internal equation predicate. The detached entry point never accepts caller-supplied r.
    fn equation(&self, s: Statement, r: Fr, w: G1Affine) -> bool {
        let denominator = self.g2[1].into_group() - self.g2[0] * r;
        if denominator.is_zero() {
            return false;
        }
        let numerator = self.g2[self.q].into_group() - self.g2[self.q - s.m] * r.pow([s.m as u64]);
        Bls12_381::multi_pairing(
            [
                (s.new.into_group() - s.old).into_affine(),
                (-w.into_group()).into_affine(),
            ],
            [numerator.into_affine(), denominator.into_affine()],
        )
        .is_zero()
    }
}

fn main() {
    let seed: u64 = std::env::args()
        .nth(1)
        .expect("public seed")
        .parse()
        .unwrap();
    let mut rng = StdRng::seed_from_u64(seed);
    let mut fixtures = Vec::new();
    for width in if seed % 2 == 0 { [16, 64] } else { [64, 16] } {
        let start = Instant::now();
        let p = Parameters::fixture(width, &mut rng);
        let parameter_generation_ns = ns(start);
        let start = Instant::now();
        let v = Verifier::new(&p).expect("valid fixture");
        let verifier_setup_ns = ns(start);
        let key_bytes = p.encoding();
        let values: Vec<_> = (0..width).map(|_| Fr::rand(&mut rng)).collect();
        let mut h = History::new(width);
        let mut append_ns = Vec::new();
        for (j, value) in values.iter().enumerate() {
            let start = Instant::now();
            h.append(&p, *value);
            append_ns.push(ns(start));
            assert_eq!(h.commitments[j + 1], p.commit(&values[..=j]));
        }
        let mut rounds = Vec::new();
        for (family, m, n) in [
            ("early", 1, width),
            ("middle", width / 2, width),
            ("adjacent", width - 1, width),
            ("historical", width / 4, width / 2),
        ] {
            for round in 0_u64..3 {
                let mut context = [0_u8; 32];
                context[..8].copy_from_slice(&seed.to_le_bytes());
                context[8..16].copy_from_slice(&round.to_le_bytes());
                let s = h.statement(context, m, n);
                let statement = s.encoding();
                let start = Instant::now();
                let proof = black_box(h.prove(&v, black_box(&statement))).expect("allowed hash");
                let prove_ns = ns(start);
                let start = Instant::now();
                assert!(v.verify(black_box(&statement), black_box(&proof)));
                let verify_ns = ns(start);
                let start = Instant::now();
                let digest = black_box(v.digest(black_box(&statement)));
                let digest_ns = ns(start);
                let r = Fr::from_le_bytes_mod_order(&digest);
                let start = Instant::now();
                let control = black_box(p.control(&values, m, n, r));
                let coefficient_ns = ns(start);
                assert_eq!(proof, encode(control));
                let mut raw = DOMAIN.to_vec();
                raw.extend(&key_bytes);
                raw.extend(&statement);
                assert_eq!(digest.as_slice(), Sha512::digest(&raw).as_slice());
                rounds.push(json!({"family":family,"m":m,"n":n,"round":round,
                    "prove_ns":prove_ns,"verify_ns":verify_ns,"digest_ns":digest_ns,
                    "coefficient_ns":coefficient_ns,"statement_hex":hex(&statement),
                    "proof_hex":hex(&proof),"hash_hex":hex(&digest),"challenge_hex":hex(&encode(r))}));
            }
        }
        fixtures.push(
            json!({"width":width,"q":p.q,"parameter_generation_ns":parameter_generation_ns,
            "verifier_setup_ns":verifier_setup_ns,"parameter_encoding_hex":hex(&key_bytes),
            "parameter_encoding_bytes":key_bytes.len(),"verifier_g2_points":v.g2.len(),
            "verifier_sha512_state_bytes":std::mem::size_of::<Sha512>(),
            "commitment_history_points":h.commitments.len(),
            "ordinary_history_points":h.ordinary.iter().map(Vec::len).sum::<usize>(),
            "working_points_after_full":h.working.len(),"retained_record_scalars":values.len(),
            "append_ns":append_ns,"rounds":rounds}),
        );
    }
    println!(
        "{}",
        serde_json::to_string_pretty(&json!({"seed":seed,"domain_hex":hex(DOMAIN),
        "field_modulus":Fr::MODULUS.to_string(),"fixtures":fixtures,
        "proof_bytes":48,"statement_bytes":STATEMENT_BYTES,"production_setup":false,
        "new_root_backend":false,"sota_claim":false,"all_checks_passed":true}))
        .unwrap()
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_small_histories_match_coefficient_construction() {
        let p = Parameters::fixture(4, &mut StdRng::seed_from_u64(2800));
        let v = Verifier::new(&p).unwrap();
        let mut proofs = 0;
        for mask in 0_u64..16 {
            let values: Vec<_> = (0..4).map(|i| Fr::from(mask >> i & 1)).collect();
            let mut h = History::new(4);
            for (j, value) in values.iter().enumerate() {
                h.append(&p, *value);
                assert_eq!(h.commitments[j + 1], p.commit(&values[..=j]));
            }
            for n in 2..=4 {
                for m in 1..n {
                    for context in [[0; 32], [1; 32]] {
                        let s = h.statement(context, m, n).encoding();
                        let proof = h.prove(&v, &s).unwrap();
                        assert_eq!(proof, encode(p.control(&values, m, n, v.challenge(&s))));
                        assert!(v.verify(&s, &proof));
                        let mut raw = DOMAIN.to_vec();
                        raw.extend(p.encoding());
                        raw.extend(&s);
                        assert_eq!(v.digest(&s).as_slice(), Sha512::digest(raw).as_slice());
                        proofs += 1;
                    }
                }
            }
        }
        assert_eq!(proofs, 192);
    }

    #[test]
    fn canonical_transcripts_and_fail_closed_validation() {
        let p = Parameters::fixture(4, &mut StdRng::seed_from_u64(2801));
        let v = Verifier::new(&p).unwrap();
        let mut h = History::new(4);
        for j in 1..=4 {
            h.append(&p, Fr::from(j));
        }
        let s = h.statement([9; 32], 2, 4);
        let bytes = s.encoding();
        let proof = h.prove(&v, &bytes).unwrap();
        assert!(v.verify(&bytes, &proof));
        for length in 0..proof.len() {
            assert!(!v.verify(&bytes, &proof[..length]));
        }
        for length in 0..bytes.len() {
            assert!(!v.verify(&bytes[..length], &proof));
        }
        let mut trailing = proof.clone();
        trailing.push(0);
        assert!(!v.verify(&bytes, &trailing));
        let mut trailing = bytes.clone();
        trailing.push(0);
        assert!(!v.verify(&trailing, &proof));
        assert!(!v.verify(&bytes, &[255; 48]));
        let mut invalid = bytes.clone();
        invalid[40..88].fill(255);
        assert!(!v.verify(&invalid, &proof));
        for bad in [
            Statement { m: 0, ..s },
            Statement { m: 4, ..s },
            Statement { n: 5, ..s },
        ] {
            assert!(!v.verify(&bad.encoding(), &proof));
            assert!(h.prove(&v, &bad.encoding()).is_none());
        }
        let changed = Statement {
            context: [8; 32],
            ..s
        }
        .encoding();
        assert_ne!(v.digest(&bytes), v.digest(&changed));
        assert!(!v.verify(&changed, &proof)); // Nonconstant, nonzero fixture only.
        let altered =
            encode((point(&proof).unwrap().into_group() + G1Affine::generator()).into_affine());
        assert!(!v.verify(&bytes, &altered));
        let changed = Statement {
            old: (s.old.into_group() + G1Affine::generator()).into_affine(),
            ..s
        }
        .encoding();
        assert_ne!(v.digest(&bytes), v.digest(&changed));
        assert!(!v.verify(&changed, &proof));
        assert!(h.prove(&v, &changed).is_none());
        let p2 = Parameters::fixture(4, &mut StdRng::seed_from_u64(2802));
        let v2 = Verifier::new(&p2).unwrap();
        assert_ne!(v.digest(&bytes), v2.digest(&bytes));
        assert!(!v2.verify(&bytes, &proof));
        assert!(v.equation(s, Fr::ZERO, h.response(2, 4, Fr::ZERO)));
        // Private predicate only: force the public denominator check with a synthetic key.
        let r = Fr::from(7);
        let mut synthetic = v;
        synthetic.g2[1] = (synthetic.g2[0] * r).into_affine();
        assert!(!synthetic.equation(s, r, G1Affine::zero()));
        let mut bad = p2;
        bad.g1[bad.q + 1] = Some(G1Affine::generator());
        assert!(Verifier::new(&bad).is_none());
        bad.q = usize::MAX;
        assert!(Verifier::new(&bad).is_none());
    }

    #[test]
    fn context_binding_does_not_claim_proof_uniqueness() {
        let p = Parameters::fixture(4, &mut StdRng::seed_from_u64(2803));
        let v = Verifier::new(&p).unwrap();
        for values in [[1_u64, 2, 3, 4], [1, 0, 0, 0]] {
            let mut h = History::new(4);
            for x in values {
                h.append(&p, Fr::from(x));
            }
            let m = if values[1] == 0 { 2 } else { 1 };
            let a = h.statement([0; 32], m, 4).encoding();
            let b = h.statement([1; 32], m, 4).encoding();
            assert_ne!(v.digest(&a), v.digest(&b));
            let proof = h.prove(&v, &a).unwrap();
            assert_eq!(proof, h.prove(&v, &b).unwrap());
            assert!(v.verify(&b, &proof));
        }
    }
}
