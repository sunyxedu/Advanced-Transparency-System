//! Mathematical laboratory: non-hiding KZG constructions on BLS12-381.
//!
//! The standalone `Vector` is not a transparency-log backend. Its opening proves only
//! `f(omega^index) = hash_to_field(value)`. It proves neither append-only evolution
//! nor dictionary completeness. See `docs/ALGEBRAIC.md` before using this module.
//! The standalone vector's setup constructor is explicitly for local experiments.
//! `general_log` separately studies a fixed-capacity hierarchical log candidate;
//! see `docs/GENERAL_LOG_RESEARCH.md` for its additional relation and costs.
use crate::{
    Error, Result, ensure,
    hash::{self, Hash},
};
use ark_bls12_381::{Bls12_381, Fr, G1Affine, G1Projective, G2Affine, G2Projective};
use ark_ec::{AffineRepr, CurveGroup, PrimeGroup, VariableBaseMSM, pairing::Pairing};
use ark_ff::{Field, PrimeField, UniformRand, Zero};
use ark_poly::{EvaluationDomain, Radix2EvaluationDomain};
use ark_serialize::CanonicalSerialize;
use rand::{CryptoRng, RngCore};
use sha2::{Digest, Sha512};

/// Experimental prefix-preserving nodes for the general-log construction study.
/// These nodes are not yet an integrated transparency service.
pub mod prefix;

/// Historical proofs across independently provisioned, immutable epochs.
pub mod epoch_forest;
pub mod forest;
/// Capacity and parameter planning for the completed-child forest.
pub mod forest_schedule;
/// Fixed-capacity general-log candidate; no SOTA or deployment-security claim.
pub mod general_log;

/// Validated public powers for deriving the experimental prefix parameters.
pub mod setup;

pub type Commitment = G1Affine;

#[derive(Debug, Clone)]
pub struct OpeningProof {
    pub witness: G1Affine,
}

impl OpeningProof {
    /// Canonical compressed group encoding; exactly 48 bytes on BLS12-381.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        self.witness
            .serialize_compressed(&mut out)
            .expect("Vec serialization");
        out
    }
}

/// Constant-size public verifier key. No trapdoor is retained in this type.
#[derive(Debug, Clone)]
pub struct VerifierKey {
    capacity: usize,
    omega: Fr,
    g1: G1Affine,
    g2: G2Affine,
    tau_g2: G2Affine,
    context: Hash,
}

impl VerifierKey {
    pub fn capacity(&self) -> usize {
        self.capacity
    }
    pub fn context(&self) -> Hash {
        self.context
    }

    /// Verify a single evaluation, with a caller-authenticated commitment and SRS.
    /// This makes no statement about values at other positions or earlier states.
    pub fn verify_value(
        &self,
        commitment: &Commitment,
        index: usize,
        value: &[u8],
        proof: &OpeningProof,
    ) -> Result<()> {
        ensure(index < self.capacity, "opening index exceeds capacity")?;
        // Affine fields can be constructed by downstream Rust callers: validate
        // even when the values did not pass through a canonical wire decoder.
        ensure(
            valid_g1(commitment) && valid_g1(&proof.witness),
            "invalid G1 point",
        )?;
        let point = self.omega.pow([index as u64]);
        let left = commitment.into_group() - self.g1 * scalar(value);
        let right = self.tau_g2.into_group() - self.g2 * point;
        let check = Bls12_381::multi_pairing(
            [
                left.into_affine(),
                (-proof.witness.into_group()).into_affine(),
            ],
            [self.g2, right.into_affine()],
        );
        ensure(check.is_zero(), "KZG opening mismatch")
    }
}

fn valid_g1(point: &G1Affine) -> bool {
    point.is_on_curve() && point.is_in_correct_subgroup_assuming_on_curve()
}

#[derive(Debug)]
pub struct Parameters {
    verifier: VerifierKey,
    domain: Radix2EvaluationDomain<Fr>,
    monomials: Vec<G1Affine>,
    lagrange: Vec<G1Affine>,
}

impl Parameters {
    /// Local benchmark/test setup ONLY. It is not an MPC ceremony, does not
    /// provide verifiable erasure, and is not a production parameter source.
    /// The capacity is an exact power of two; unsupported sizes are rejected.
    pub fn insecure_test_setup(
        capacity: usize,
        rng: &mut (impl RngCore + CryptoRng),
    ) -> Result<Self> {
        ensure(
            capacity >= 2 && capacity.is_power_of_two() && capacity <= (1 << 20),
            "invalid experimental capacity",
        )?;
        let domain =
            Radix2EvaluationDomain::<Fr>::new(capacity).ok_or(Error("unsupported FFT domain"))?;
        let tau = loop {
            let candidate = Fr::rand(rng);
            if !candidate.is_zero() && candidate.pow([capacity as u64]) != Fr::from(1u64) {
                break candidate;
            }
        };
        let g1 = G1Projective::generator();
        let g2 = G2Projective::generator().into_affine();
        let tau_g2 = (g2 * tau).into_affine();
        let mut power = Fr::from(1u64);
        let mut monomials = Vec::with_capacity(capacity);
        for _ in 0..capacity {
            monomials.push((g1 * power).into_affine());
            power *= tau;
        }
        let lagrange = domain
            .evaluate_all_lagrange_coefficients(tau)
            .into_iter()
            .map(|x| (g1 * x).into_affine())
            .collect();
        let mut encoded = Vec::new();
        monomials
            .serialize_compressed(&mut encoded)
            .expect("Vec serialization");
        tau_g2
            .serialize_compressed(&mut encoded)
            .expect("Vec serialization");
        let context = hash::tagged(
            b"experimental-kzg-srs",
            &[&(capacity as u64).to_be_bytes(), &encoded],
        );
        let verifier = VerifierKey {
            capacity,
            omega: domain.group_gen(),
            g1: g1.into_affine(),
            g2,
            tau_g2,
            context,
        };
        Ok(Self {
            verifier,
            domain,
            monomials,
            lagrange,
        })
    }

    pub fn verifier_key(&self) -> VerifierKey {
        self.verifier.clone()
    }
    pub fn capacity(&self) -> usize {
        self.verifier.capacity
    }

    fn commit_coefficients(&self, coefficients: &[Fr]) -> G1Affine {
        assert!(coefficients.len() <= self.monomials.len());
        G1Projective::msm_unchecked(&self.monomials[..coefficients.len()], coefficients)
            .into_affine()
    }
}

fn scalar(value: &[u8]) -> Fr {
    let mut h = Sha512::new();
    h.update(b"ATS/experimental-kzg/value/v1\0");
    h.update((value.len() as u64).to_be_bytes());
    h.update(value);
    Fr::from_le_bytes_mod_order(&h.finalize())
}

/// Append builder for one fixed-capacity evaluation vector, zero-padded.
/// `append` describes honest local construction, not a verifiable transition.
pub struct Vector<'a> {
    parameters: &'a Parameters,
    values: Vec<Fr>,
    size: usize,
    commitment: G1Projective,
}

impl<'a> Vector<'a> {
    pub fn new(parameters: &'a Parameters) -> Self {
        Self {
            parameters,
            values: vec![Fr::zero(); parameters.capacity()],
            size: 0,
            commitment: G1Projective::zero(),
        }
    }
    pub fn len(&self) -> usize {
        self.size
    }
    pub fn is_empty(&self) -> bool {
        self.size == 0
    }
    pub fn commitment(&self) -> Commitment {
        self.commitment.into_affine()
    }

    /// One scalar multiplication and addition, plus hashing the input bytes.
    pub fn append(&mut self, value: &[u8]) -> Result<usize> {
        ensure(self.size < self.values.len(), "experimental vector full")?;
        let index = self.size;
        let value = scalar(value);
        self.values[index] = value;
        self.commitment += self.parameters.lagrange[index] * value;
        self.size += 1;
        Ok(index)
    }

    /// O(N log N) field work and an N-term MSM; 48-byte proof.
    pub fn prove_value(&self, index: usize) -> Result<OpeningProof> {
        ensure(index < self.size, "unassigned vector position")?;
        let point = self.parameters.domain.element(index);
        let coefficients = self.parameters.domain.ifft(&self.values);
        // Synthetic division by X-point. The remainder equals f(point).
        let mut quotient = vec![Fr::zero(); coefficients.len() - 1];
        let mut carry = *coefficients.last().expect("nonempty domain");
        for i in (1..coefficients.len()).rev() {
            quotient[i - 1] = carry;
            carry = coefficients[i - 1] + point * carry;
        }
        debug_assert_eq!(carry, self.values[index]);
        Ok(OpeningProof {
            witness: self.parameters.commit_coefficients(&quotient),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::{SeedableRng, rngs::StdRng};

    #[test]
    fn openings_bind_values_positions_and_commitments() {
        let p = Parameters::insecure_test_setup(8, &mut StdRng::seed_from_u64(10)).unwrap();
        let mut vector = Vector::new(&p);
        assert!(vector.prove_value(0).is_err());
        let mut values = Vec::new();
        for i in 0..8u8 {
            let value = vec![i; i as usize];
            vector.append(&value).unwrap();
            values.push(value);
        }
        let old = vector.commitment();
        assert!(vector.append(b"overflow").is_err());
        assert_eq!(old, vector.commitment());
        for (i, value) in values.iter().enumerate() {
            let proof = vector.prove_value(i).unwrap();
            let vk = p.verifier_key();
            assert_eq!(proof.to_bytes().len(), 48);
            vk.verify_value(&old, i, value, &proof).unwrap();
            assert!(vk.verify_value(&old, i, b"altered", &proof).is_err());
            assert!(vk.verify_value(&old, (i + 1) % 8, value, &proof).is_err());
            assert!(
                vk.verify_value(&G1Affine::zero(), i, value, &proof)
                    .is_err()
            );
        }
        let coefficients = p.domain.ifft(&vector.values);
        assert_eq!(old, p.commit_coefficients(&coefficients));
        let other = Parameters::insecure_test_setup(8, &mut StdRng::seed_from_u64(11)).unwrap();
        assert!(
            other
                .verifier_key()
                .verify_value(&old, 0, &values[0], &vector.prove_value(0).unwrap())
                .is_err()
        );
        assert!(
            p.verifier_key()
                .verify_value(&old, 8, b"", &vector.prove_value(0).unwrap())
                .is_err()
        );
    }

    #[test]
    fn invalid_capacities_are_rejected() {
        for n in [0, 1, 3, usize::MAX] {
            assert!(Parameters::insecure_test_setup(n, &mut StdRng::seed_from_u64(1)).is_err());
        }
    }
}
