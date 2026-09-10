//! Polynomial-projector arithmetic adapted to the authors' hSVC implementation.
//! This crate has no secure setup ceremony or untrusted proof API.
#![forbid(unsafe_code)]

use ark_bls12_381::{Bls12_381, Fr, G1Affine, G1Projective, G2Affine, G2Projective};
use ark_ec::{AffineRepr, CurveGroup, VariableBaseMSM, pairing::Pairing};
use ark_ff::{Field, One, Zero, batch_inversion};
use ark_poly::{EvaluationDomain, Radix2EvaluationDomain};
use svc_bench::{asvc, hsvc};

pub struct PublicSetup {
    pub pk: asvc::ProvingKey,
    pub lagrange_g2: Vec<G2Affine>,
    pub masks_g2: Vec<G2Affine>,
    pub z_g2: G2Affine,
    pub g2: G2Affine,
    pub diagonal_g1: Vec<G1Affine>,
    pub n: usize,
    pub domain: Radix2EvaluationDomain<Fr>,
}

impl PublicSetup {
    pub fn fixture<R: rand::Rng>(n: usize, rng: &mut R) -> Self {
        let with_tau = asvc::ParametersWithTau::setup(n, rng);
        let auxiliary = hsvc::HsvcParams::from_asvc_params(&with_tau);
        let mut pk = with_tau.params.proving_key;
        let domain = Radix2EvaluationDomain::new(n).unwrap();
        let n_inverse = Fr::from(n as u64).inverse().unwrap();
        let diagonal: Vec<_> = pk
            .update_keys
            .iter()
            .zip(domain.elements())
            .map(|(key, h)| key.ui * (h * n_inverse))
            .collect();
        // The retained public key contains only what the called algorithms use.
        // Generating this fixture still used a secret; this is not a ceremony.
        pk.update_keys = Vec::new();
        let mut masks = vec![G2Projective::zero()];
        for basis in &auxiliary.lagrange_g2 {
            masks.push(*masks.last().unwrap() + basis);
        }
        Self {
            pk,
            lagrange_g2: auxiliary.lagrange_g2,
            masks_g2: G2Projective::normalize_batch(&masks),
            z_g2: auxiliary.t_g2,
            g2: auxiliary.g2,
            diagonal_g1: G1Projective::normalize_batch(&diagonal),
            n,
            domain,
        }
    }

    pub fn encoded_group_payload_bytes(&self) -> usize {
        48 * (self.pk.powers_of_g1.len() + self.pk.l_of_g1.len() + self.diagonal_g1.len())
            + 96 * (self.lagrange_g2.len() + self.masks_g2.len() + 2)
    }
}

pub fn historical_roots(setup: &PublicSetup, values: &[Fr]) -> Vec<G1Affine> {
    assert_eq!(values.len(), setup.n);
    let mut roots = vec![G1Projective::zero()];
    for (basis, value) in setup.pk.l_of_g1.iter().zip(values) {
        roots.push(*roots.last().unwrap() + *basis * value);
    }
    G1Projective::normalize_batch(&roots)
}

#[derive(Clone)]
pub struct EndpointCache {
    pub version: usize,
    pub point_proofs: Vec<hsvc::HsvcProof>,
    pub prefix_proofs: Vec<G1Affine>,
}

impl EndpointCache {
    pub fn empty(setup: &PublicSetup) -> Self {
        Self {
            version: 0,
            point_proofs: vec![
                hsvc::HsvcProof {
                    pi: G1Affine::zero()
                };
                setup.n
            ],
            prefix_proofs: vec![G1Affine::zero()],
        }
    }

    /// Dense public-key update of all N point openings and all prefix sums.
    /// It is linear in capacity; historical copies are additional storage.
    pub fn append(&mut self, setup: &PublicSetup, value: Fr) {
        let j = self.version;
        assert!(j < setup.n && self.point_proofs.len() == setup.n);
        let roots: Vec<_> = setup.domain.elements().collect();
        let n_inverse = Fr::from(setup.n as u64).inverse().unwrap();
        let c_j = roots[j] * n_inverse;
        let mut inverses: Vec<_> = roots.iter().map(|h| *h - roots[j]).collect();
        // Zero is left zero by batch inversion; its diagonal uses a separate key.
        batch_inversion(&mut inverses);
        let mut changed = Vec::with_capacity(setup.n);
        for (i, point) in self.point_proofs.iter().enumerate() {
            let delta = if i == j {
                setup.diagonal_g1[i] * value
            } else {
                let c_i = roots[i] * n_inverse;
                setup.pk.l_of_g1[i] * (value * c_j * inverses[i])
                    - setup.pk.l_of_g1[j] * (value * c_i * inverses[i])
            };
            changed.push(point.pi.into_group() + delta);
        }
        self.point_proofs = G1Projective::normalize_batch(&changed)
            .into_iter()
            .map(|pi| hsvc::HsvcProof { pi })
            .collect();
        self.version += 1;
        let mut prefixes = vec![G1Projective::zero()];
        for point in &self.point_proofs[..self.version] {
            prefixes.push(*prefixes.last().unwrap() + point.pi);
        }
        self.prefix_proofs = G1Projective::normalize_batch(&prefixes);
    }

    pub fn build(setup: &PublicSetup, values: &[Fr], version: usize) -> Self {
        assert!(version <= setup.n && values.len() == setup.n);
        let mut padded = values.to_vec();
        padded[version..].fill(Fr::zero());
        let kzg = asvc::prove_all_fk(&setup.pk, &padded);
        let points = hsvc::proofs_from_asvc_fk(&kzg, setup.n, setup.domain.group_gen);
        let mut prefixes = vec![G1Projective::zero()];
        for point in &points[..version] {
            prefixes.push(*prefixes.last().unwrap() + point.pi);
        }
        Self {
            version,
            point_proofs: points,
            prefix_proofs: G1Projective::normalize_batch(&prefixes),
        }
    }

    pub fn prefix(&self, old_size: usize) -> G1Affine {
        assert!(old_size <= self.version);
        self.prefix_proofs[old_size]
    }

    pub fn encoded_group_payload_bytes(&self) -> usize {
        48 * (self.point_proofs.len() + self.prefix_proofs.len())
    }
}

/// Direct coefficient multiplication and exact division by X^N-1.
/// The caller supplies actual vectors; no security claim for untrusted roots.
pub fn direct_quotient(setup: &PublicSetup, old: &[Fr], new: &[Fr], m: usize) -> Option<Vec<Fr>> {
    assert!(m <= setup.n && old.len() == setup.n && new.len() == setup.n);
    let old_coefficients = setup.domain.ifft(old);
    let new_coefficients = setup.domain.ifft(new);
    let mask: Vec<_> = (0..setup.n)
        .map(|i| if i < m { Fr::one() } else { Fr::zero() })
        .collect();
    let mask_coefficients = setup.domain.ifft(&mask);
    let mut product = vec![Fr::zero(); 2 * setup.n - 1];
    // Schoolbook multiplication is independent of the upstream group FFT path.
    for (i, a) in new_coefficients.iter().enumerate() {
        for (j, b) in mask_coefficients.iter().enumerate() {
            product[i + j] += *a * b;
        }
    }
    for (coefficient, old_coefficient) in product.iter_mut().zip(old_coefficients) {
        *coefficient -= old_coefficient;
    }
    let mut quotient = vec![Fr::zero(); setup.n - 1];
    for k in (setup.n..product.len()).rev() {
        let coefficient = product[k];
        quotient[k - setup.n] = coefficient;
        product[k] = Fr::zero();
        product[k - setup.n] += coefficient;
    }
    product.iter().all(Zero::is_zero).then_some(quotient)
}

pub fn commit_quotient(setup: &PublicSetup, quotient: &[Fr]) -> G1Affine {
    G1Projective::msm(&setup.pk.powers_of_g1[..quotient.len()], quotient)
        .unwrap()
        .into_affine()
}

/// Pairing identity only; context and subgroup/encoding validation are absent.
pub fn prefix_equation(
    setup: &PublicSetup,
    old: G1Affine,
    new: G1Affine,
    m: usize,
    proof: G1Affine,
) -> bool {
    assert!(m <= setup.n);
    Bls12_381::multi_pairing(
        [
            new,
            (-old.into_group()).into_affine(),
            (-proof.into_group()).into_affine(),
        ],
        [setup.masks_g2[m], setup.g2, setup.z_g2],
    )
    .is_zero()
}

pub fn point_equation(
    setup: &PublicSetup,
    root: G1Affine,
    index: usize,
    value: Fr,
    proof: &hsvc::HsvcProof,
) -> bool {
    let difference = (root.into_group() - setup.pk.powers_of_g1[0] * value).into_affine();
    Bls12_381::multi_pairing(
        [difference, (-proof.pi.into_group()).into_affine()],
        [setup.lagrange_g2[index], setup.z_g2],
    )
    .is_zero()
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::{SeedableRng, rngs::StdRng};

    #[test]
    fn every_small_history_projector_matches_independent_polynomial_division() {
        let setup = PublicSetup::fixture(4, &mut StdRng::seed_from_u64(1599));
        let mut prefixes = 0;
        let mut points = 0;
        for encoding in 0..16_u32 {
            let values: Vec<_> = (0..4).map(|i| Fr::from((encoding >> i) & 1)).collect();
            let roots = historical_roots(&setup, &values);
            let mut incremental = EndpointCache::empty(&setup);
            for n in 0..=4 {
                let cache = EndpointCache::build(&setup, &values, n);
                assert_eq!(cache.prefix_proofs, incremental.prefix_proofs);
                assert!(
                    cache
                        .point_proofs
                        .iter()
                        .zip(&incremental.point_proofs)
                        .all(|(a, b)| a.pi == b.pi)
                );
                let mut new = values.clone();
                new[n..].fill(Fr::zero());
                for m in 0..=n {
                    let mut old = values.clone();
                    old[m..].fill(Fr::zero());
                    let q = direct_quotient(&setup, &old, &new, m).unwrap();
                    assert_eq!(commit_quotient(&setup, &q), cache.prefix(m));
                    assert!(prefix_equation(
                        &setup,
                        roots[m],
                        roots[n],
                        m,
                        cache.prefix(m)
                    ));
                    prefixes += 1;
                    // Polynomial remainder tests cover every preserved position,
                    // and distinguish old-padding requirements from suffix freedom.
                    for i in 0..4 {
                        let mut changed_old = old.clone();
                        changed_old[i] += Fr::one();
                        assert!(direct_quotient(&setup, &changed_old, &new, m).is_none());
                        let mut changed_new = new.clone();
                        changed_new[i] += Fr::one();
                        assert_eq!(
                            direct_quotient(&setup, &old, &changed_new, m).is_none(),
                            i < m
                        );
                    }
                }
                for (i, value) in values.iter().enumerate().take(n) {
                    assert!(point_equation(
                        &setup,
                        roots[n],
                        i,
                        *value,
                        &cache.point_proofs[i]
                    ));
                    points += 1;
                }
                if n < 4 {
                    incremental.append(&setup, values[n]);
                }
            }
        }
        assert_eq!(prefixes, 240);
        assert_eq!(points, 160);
    }
}
