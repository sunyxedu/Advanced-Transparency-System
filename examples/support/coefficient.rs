//! Local arithmetic screening for a coefficient-prefix proposal. This is not a
//! log backend. Its prefix argument adds an Algebraic Group Model restriction;
//! see docs/COEFFICIENT_PREFIX.md. Public-seed parameters are insecure fixtures.
use ark_bls12_381::{Bls12_381, Fr, G1Affine, G1Projective, G2Affine};
use ark_ec::{
    AffineRepr, CurveGroup, VariableBaseMSM,
    pairing::{Pairing, PairingOutput},
};
use ark_ff::{UniformRand, Zero};
use ats::{Error, Result};
use rand::{CryptoRng, RngCore};

fn require(ok: bool, message: &'static str) -> Result<()> {
    if ok { Ok(()) } else { Err(Error(message)) }
}

fn valid(p: G1Affine) -> bool {
    p.is_on_curve() && p.is_in_correct_subgroup_assuming_on_curve()
}

pub struct Parameters {
    bound: usize,
    g1: Vec<Option<G1Affine>>,
    g2: Vec<G2Affine>,
}

impl Parameters {
    /// Generate only the punctured arrays. This fixture does not import or
    /// publish a complete same-secret SRS, but its public seed still reveals tau.
    pub fn insecure_test_setup(bound: usize, rng: &mut (impl RngCore + CryptoRng)) -> Result<Self> {
        require((2..=256).contains(&bound), "unsupported coefficient bound")?;
        let tau = loop {
            let t = Fr::rand(rng);
            if !t.is_zero() {
                break t;
            }
        };
        Ok(Self::from_secret(bound, tau))
    }

    fn from_secret(bound: usize, tau: Fr) -> Self {
        let mut power = Fr::from(1u64);
        let mut g1 = Vec::with_capacity(2 * bound + 1);
        let mut g2 = Vec::with_capacity(bound + 1);
        for exponent in 0..=2 * bound {
            g1.push((exponent != bound + 1).then(|| (G1Affine::generator() * power).into_affine()));
            if exponent <= bound {
                g2.push((G2Affine::generator() * power).into_affine());
            }
            power *= tau;
        }
        Self { bound, g1, g2 }
    }

    fn power(&self, exponent: usize) -> G1Affine {
        self.g1[exponent].expect("honest arithmetic cannot request the missing power")
    }

    /// Check algebraic consistency only. Unknown-secret generation, erasure,
    /// and absence of other same-secret public parameters remain external.
    pub fn validate(&self) -> Result<()> {
        let q = self.bound;
        require(
            (2..=256).contains(&q) && self.g1.len() == 2 * q + 1 && self.g2.len() == q + 1,
            "invalid coefficient parameter dimensions",
        )?;
        require(
            self.g1.iter().enumerate().all(|(i, p)| {
                if i == q + 1 {
                    p.is_none()
                } else {
                    p.is_some_and(|p| valid(p) && !p.is_zero())
                }
            }),
            "invalid punctured G1 powers",
        )?;
        require(
            self.g2.iter().all(|p| {
                p.is_on_curve() && p.is_in_correct_subgroup_assuming_on_curve() && !p.is_zero()
            }),
            "invalid coefficient G2 powers",
        )?;
        require(
            self.power(0) == G1Affine::generator() && self.g2[0] == G2Affine::generator(),
            "noncanonical coefficient generators",
        )?;
        let equation = |a: G1Affine, b: G2Affine, c: G1Affine, d: G2Affine| {
            Bls12_381::multi_pairing([a, (-c.into_group()).into_affine()], [b, d]).is_zero()
        };
        for i in 0..q {
            require(
                equation(self.power(i + 1), self.g2[0], self.power(i), self.g2[1]),
                "inconsistent low G1 powers",
            )?;
        }
        for i in 1..q {
            require(
                equation(self.power(0), self.g2[i + 1], self.power(1), self.g2[i]),
                "inconsistent G2 powers",
            )?;
        }
        require(
            equation(self.power(q + 2), self.g2[0], self.power(q), self.g2[2]),
            "inconsistent bridge across omitted power",
        )?;
        for i in q + 2..2 * q {
            require(
                equation(self.power(i + 1), self.g2[0], self.power(i), self.g2[1]),
                "inconsistent high G1 powers",
            )?;
        }
        Ok(())
    }

    pub fn point_counts(&self) -> (usize, usize) {
        (self.g1.len() - 1, self.g2.len())
    }

    pub fn verifier(&self, width: usize) -> Result<Verifier> {
        require(
            width > 0 && width <= self.bound,
            "invalid coefficient width",
        )?;
        Ok(Verifier {
            width,
            bound: self.bound,
            g2: self.g2.clone(),
            target: Bls12_381::pairing(self.power(1), self.g2[self.bound]),
        })
    }

    /// Only the necessary commitment update: no record hashing, history cache,
    /// proof updates, checkpoint encoding, or parameter validation is timed here.
    pub fn append_commitment(
        &self,
        current: G1Affine,
        index: usize,
        value: Fr,
    ) -> Result<G1Affine> {
        require(index < self.bound, "coefficient capacity exceeded")?;
        Ok((current.into_group() + self.power(index + 1) * value).into_affine())
    }

    pub fn commit(&self, values: &[Fr]) -> Result<G1Affine> {
        require(values.len() <= self.bound, "coefficient capacity exceeded")?;
        let bases: Vec<_> = (1..=values.len()).map(|i| self.power(i)).collect();
        Ok(G1Projective::msm_unchecked(&bases, values).into_affine())
    }

    pub fn open(&self, values: &[Fr], index: usize) -> Result<G1Affine> {
        require(
            index < values.len() && values.len() <= self.bound,
            "invalid coefficient position",
        )?;
        let mut bases = Vec::with_capacity(values.len() - 1);
        let mut scalars = Vec::with_capacity(values.len() - 1);
        for (j, v) in values.iter().enumerate() {
            if j != index {
                bases.push(self.power(self.bound + 1 - index + j));
                scalars.push(*v);
            }
        }
        Ok(G1Projective::msm_unchecked(&bases, &scalars).into_affine())
    }

    pub fn prefix_quotient(&self, values: &[Fr], old: usize) -> Result<Option<G1Affine>> {
        require(
            old <= values.len() && values.len() <= self.bound,
            "invalid coefficient prefix",
        )?;
        if old == 0 || old == values.len() {
            return Ok(None);
        }
        let bases: Vec<_> = (0..values.len() - old).map(|i| self.power(i)).collect();
        Ok(Some(
            G1Projective::msm_unchecked(&bases, &values[old..]).into_affine(),
        ))
    }
}

pub struct Verifier {
    width: usize,
    bound: usize,
    g2: Vec<G2Affine>,
    target: PairingOutput<Bls12_381>,
}

impl Verifier {
    fn checkpoint(&self, size: usize, c: G1Affine) -> Result<()> {
        require(
            size <= self.width && valid(c) && (size != 0 || c.is_zero()),
            "invalid coefficient checkpoint",
        )
    }

    pub fn verify_opening(
        &self,
        size: usize,
        c: G1Affine,
        index: usize,
        value: Fr,
        witness: G1Affine,
    ) -> Result<()> {
        self.checkpoint(size, c)?;
        require(
            index < size && valid(witness),
            "invalid coefficient opening",
        )?;
        require(
            Bls12_381::multi_pairing(
                [c, (-witness.into_group()).into_affine()],
                [self.g2[self.bound - index], self.g2[0]],
            ) == self.target * value,
            "coefficient opening mismatch",
        )
    }

    pub fn verify_prefix(
        &self,
        old: usize,
        new: usize,
        a: G1Affine,
        b: G1Affine,
        proof: Option<G1Affine>,
    ) -> Result<()> {
        self.checkpoint(old, a)?;
        self.checkpoint(new, b)?;
        require(old <= new, "coefficient rollback")?;
        if old == 0 || old == new {
            return require(
                proof.is_none() && (old == 0 || a == b),
                "noncanonical coefficient prefix",
            );
        }
        let q = proof.ok_or(Error("missing coefficient quotient"))?;
        require(valid(q), "invalid coefficient quotient")?;
        require(
            Bls12_381::multi_pairing(
                [
                    (b.into_group() - a).into_affine(),
                    (-q.into_group()).into_affine(),
                ],
                [self.g2[0], self.g2[old + 1]],
            )
            .is_zero(),
            "coefficient prefix mismatch",
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ark_ff::Field;
    use rand::{SeedableRng, rngs::StdRng};

    #[test]
    fn punctured_power_validation_checks_the_gap_and_both_groups() {
        let p = Parameters::from_secret(4, Fr::from(7u64));
        p.validate().unwrap();
        assert_eq!(p.point_counts(), (8, 5));
        for exponent in [0, 1, 2, 4, 6, 8] {
            let mut bad = Parameters::from_secret(4, Fr::from(7u64));
            bad.g1[exponent] =
                Some((bad.power(exponent).into_group() + G1Affine::generator()).into_affine());
            assert!(bad.validate().is_err());
        }
        let mut bad = Parameters::from_secret(4, Fr::from(7u64));
        bad.g1[5] = Some(G1Affine::generator());
        assert!(bad.validate().is_err());
        let mut bad = Parameters::from_secret(4, Fr::from(7u64));
        bad.g1[2] = None;
        assert!(bad.validate().is_err());
        let mut bad = Parameters::from_secret(4, Fr::from(7u64));
        bad.g1[2] = Some(G1Affine::new_unchecked(
            Default::default(),
            Default::default(),
        ));
        assert!(bad.validate().is_err());
        let mut bad = Parameters::from_secret(4, Fr::from(7u64));
        bad.g2[2] = (bad.g2[2].into_group() + G2Affine::generator()).into_affine();
        assert!(bad.validate().is_err());
        let mut bad = Parameters::from_secret(4, Fr::from(7u64));
        bad.g2.pop();
        assert!(bad.validate().is_err());
        assert!(p.verifier(0).is_err() && p.verifier(5).is_err());
        assert!(Parameters::insecure_test_setup(257, &mut StdRng::seed_from_u64(3001)).is_err());
    }

    #[test]
    fn every_small_history_matches_independent_field_polynomials() {
        let tau = Fr::from(19u64);
        let p = Parameters::from_secret(8, tau);
        p.validate().unwrap();
        assert!(p.g1[9].is_none());
        let mut rng = StdRng::seed_from_u64(3002);
        for width in [2, 4, 8] {
            let vk = p.verifier(width).unwrap();
            for mode in 0..3 {
                let values: Vec<Fr> = (0..width)
                    .map(|_| match mode {
                        0 => Fr::zero(),
                        1 => Fr::from(1u64),
                        _ => Fr::rand(&mut rng),
                    })
                    .collect();
                let mut checkpoints = vec![G1Affine::zero()];
                for (j, v) in values.iter().enumerate() {
                    let c = p.append_commitment(checkpoints[j], j, *v).unwrap();
                    assert_eq!(c, p.commit(&values[..=j]).unwrap());
                    let scalar: Fr = values[..=j]
                        .iter()
                        .enumerate()
                        .map(|(k, v)| *v * tau.pow([(k + 1) as u64]))
                        .sum();
                    assert_eq!(c, (G1Affine::generator() * scalar).into_affine());
                    checkpoints.push(c);
                }
                for n in 1..=width {
                    for i in 0..n {
                        let w = p.open(&values[..n], i).unwrap();
                        let scalar: Fr = values[..n]
                            .iter()
                            .enumerate()
                            .filter(|(j, _)| *j != i)
                            .map(|(j, v)| *v * tau.pow([(9 - i + j) as u64]))
                            .sum();
                        assert_eq!(w, (G1Affine::generator() * scalar).into_affine());
                        vk.verify_opening(n, checkpoints[n], i, values[i], w)
                            .unwrap();
                    }
                    for m in 0..=n {
                        let proof = p.prefix_quotient(&values[..n], m).unwrap();
                        if let Some(q) = proof {
                            let scalar: Fr = values[m..n]
                                .iter()
                                .enumerate()
                                .map(|(j, v)| *v * tau.pow([j as u64]))
                                .sum();
                            assert_eq!(q, (G1Affine::generator() * scalar).into_affine());
                        }
                        vk.verify_prefix(m, n, checkpoints[m], checkpoints[n], proof)
                            .unwrap();
                    }
                }
            }
        }
        let values = [
            Fr::from(2u64),
            Fr::from(3u64),
            Fr::from(5u64),
            Fr::from(7u64),
        ];
        let vk = p.verifier(4).unwrap();
        let (a, b, w, q) = (
            p.commit(&values[..2]).unwrap(),
            p.commit(&values).unwrap(),
            p.open(&values, 0).unwrap(),
            p.prefix_quotient(&values, 2).unwrap(),
        );
        drop(p);
        vk.verify_opening(4, b, 0, values[0], w).unwrap();
        vk.verify_prefix(2, 4, a, b, q).unwrap();
    }

    #[test]
    fn changed_prefixes_and_malformed_claims_are_rejected() {
        let p = Parameters::from_secret(8, Fr::from(19u64));
        let vk = p.verifier(4).unwrap();
        let values = [
            Fr::from(2u64),
            Fr::from(3u64),
            Fr::from(5u64),
            Fr::from(7u64),
        ];
        let a = p.commit(&values[..2]).unwrap();
        let b = p.commit(&values).unwrap();
        let q = p.prefix_quotient(&values, 2).unwrap();
        let w = p.open(&values, 0).unwrap();
        let mut changed = values;
        changed[0] += Fr::from(1u64);
        let bad = p.commit(&changed).unwrap();
        assert!(vk.verify_prefix(2, 4, a, bad, q).is_err());
        assert!(vk.verify_prefix(2, 4, a, b, None).is_err());
        assert!(vk.verify_prefix(4, 2, b, a, q).is_err());
        assert!(vk.verify_prefix(4, 4, b, b, q).is_err());
        assert!(vk.verify_prefix(4, 4, b, bad, None).is_err());
        assert!(vk.verify_prefix(0, 4, a, b, None).is_err());
        assert!(vk.verify_opening(4, b, 0, changed[0], w).is_err());
        assert!(vk.verify_opening(4, b, 4, values[0], w).is_err());
        assert!(vk.verify_opening(5, b, 0, values[0], w).is_err());
        let invalid = G1Affine::new_unchecked(Default::default(), Default::default());
        assert!(vk.verify_opening(4, b, 0, values[0], invalid).is_err());
        assert!(vk.verify_prefix(2, 4, a, b, Some(invalid)).is_err());
        assert!(p.append_commitment(b, 8, values[0]).is_err());
        assert!(p.open(&values, 4).is_err());
        assert!(p.prefix_quotient(&values, 5).is_err());
    }

    #[test]
    fn symbolic_missing_coefficient_survives_arbitrary_high_terms() {
        // Check the core exact coefficient identity in the AGM argument. These
        // representations are not extracted from arbitrary real-world provers.
        let mut rng = StdRng::seed_from_u64(3003);
        for q in 2..=32 {
            for m in 1..q {
                let mut quotient: Vec<_> = (0..2 * q - m).map(|_| Fr::rand(&mut rng)).collect();
                quotient[q - m] = Fr::zero(); // D must also omit X^(q+1).
                let mut d = vec![Fr::zero(); 2 * q + 1];
                d[m + 1..].copy_from_slice(&quotient);
                assert!(d[q + 1].is_zero());
                for i in 0..m {
                    let mut w: Vec<_> = (0..=2 * q).map(|_| Fr::rand(&mut rng)).collect();
                    w[q + 1] = Fr::zero();
                    let delta = Fr::from((i + 1) as u64);
                    // At X^(q+1), R = X^(q-i)D-W-delta X^(q+1).
                    let coefficient = d[i + 1] - w[q + 1] - delta;
                    assert_eq!(coefficient, -delta);
                    assert!(!coefficient.is_zero());
                }
            }
        }
        // Equality at one secret point is not a formal polynomial identity.
        let tau = Fr::from(19u64);
        let residual = [-tau, Fr::from(1u64)];
        assert!(!residual[1].is_zero());
        assert!((residual[0] + residual[1] * tau).is_zero());
    }
}
