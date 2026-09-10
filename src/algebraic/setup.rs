//! Checked public powers for the experimental integer-domain construction.
//!
//! Algebraic checks cannot authenticate a ceremony or establish trapdoor erasure.
//! Callers must establish the provenance and setup distribution separately.
use super::*;

/// Monomial powers whose generators, subgroups, and consecutive relations agree.
/// Private fields prevent mutation after validation. This is not a ceremony proof.
#[derive(Debug, Clone)]
pub struct PublicPowers {
    g1: Vec<G1Affine>,
    g2: Vec<G2Affine>,
}

impl PublicPowers {
    /// Validate all supplied points and power relations deterministically.
    /// The laboratory supports degrees 1..=256 and canonical BLS12-381 generators.
    /// Authentication and an unknown, appropriately sampled trapdoor are external
    /// requirements; these checks do not establish either property.
    pub fn from_points(g1: Vec<G1Affine>, g2: Vec<G2Affine>) -> Result<Self> {
        ensure(
            g1.len() == g2.len() && (2..=257).contains(&g1.len()),
            "unsupported public-powers dimensions",
        )?;
        ensure(
            g1[0] == G1Affine::generator() && g2[0] == G2Affine::generator(),
            "noncanonical public-powers generators",
        )?;
        ensure(
            g1.iter().all(|p| valid_g1(p) && !p.is_zero())
                && g2.iter().all(|p| {
                    p.is_on_curve() && p.is_in_correct_subgroup_assuming_on_curve() && !p.is_zero()
                }),
            "invalid public-powers point",
        )?;
        for i in 0..g1.len() - 1 {
            ensure(
                Bls12_381::multi_pairing(
                    [g1[i + 1], (-g1[i].into_group()).into_affine()],
                    [g2[0], g2[1]],
                )
                .is_zero(),
                "inconsistent G1 powers",
            )?;
            // At i=0 this is the same cross-group equation just checked above.
            if i != 0 {
                ensure(
                    Bls12_381::multi_pairing(
                        [g1[0], (-g1[1].into_group()).into_affine()],
                        [g2[i + 1], g2[i]],
                    )
                    .is_zero(),
                    "inconsistent G2 powers",
                )?;
            }
        }
        Ok(Self { g1, g2 })
    }

    /// Reproducible local experiments only. A public seed reveals the trapdoor.
    /// Generation satisfies the relations by construction; use `from_points`
    /// when receiving powers from another source.
    pub fn insecure_test_setup(
        degree: usize,
        rng: &mut (impl RngCore + CryptoRng),
    ) -> Result<Self> {
        ensure(
            (1..=256).contains(&degree),
            "unsupported public-powers degree",
        )?;
        let secret = loop {
            let candidate = Fr::rand(rng);
            if (0..=degree).all(|i| candidate != Fr::from(i as u64)) {
                break candidate;
            }
        };
        let mut exponent = Fr::from(1u64);
        let mut g1 = Vec::with_capacity(degree + 1);
        let mut g2 = Vec::with_capacity(degree + 1);
        for _ in 0..=degree {
            g1.push((G1Affine::generator() * exponent).into_affine());
            g2.push((G2Affine::generator() * exponent).into_affine());
            exponent *= secret;
        }
        Ok(Self { g1, g2 })
    }

    pub fn degree(&self) -> usize {
        self.g1.len() - 1
    }

    pub fn g1_powers(&self) -> &[G1Affine] {
        &self.g1
    }

    pub fn g2_powers(&self) -> &[G2Affine] {
        &self.g2
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::{SeedableRng, rngs::StdRng};

    #[test]
    fn imported_powers_check_dimensions_points_and_both_recurrences() {
        let p = PublicPowers::insecure_test_setup(4, &mut StdRng::seed_from_u64(1201)).unwrap();
        PublicPowers::from_points(p.g1.clone(), p.g2.clone()).unwrap();
        assert!(PublicPowers::from_points(Vec::new(), Vec::new()).is_err());
        assert!(PublicPowers::from_points(p.g1[..3].to_vec(), p.g2.clone()).is_err());
        let mut bad = p.g1.clone();
        bad[0] = p.g1[1];
        assert!(PublicPowers::from_points(bad, p.g2.clone()).is_err());
        let mut bad = p.g1.clone();
        bad[2] = G1Affine::zero();
        assert!(PublicPowers::from_points(bad, p.g2.clone()).is_err());
        let mut bad = p.g1.clone();
        bad[2] = G1Affine::new_unchecked(Default::default(), Default::default());
        assert!(PublicPowers::from_points(bad, p.g2.clone()).is_err());
        let mut bad = p.g1.clone();
        bad[3] = (bad[3].into_group() + G1Affine::generator()).into_affine();
        assert!(PublicPowers::from_points(bad, p.g2.clone()).is_err());
        let mut bad = p.g2.clone();
        bad[3] = (bad[3].into_group() + G2Affine::generator()).into_affine();
        assert!(PublicPowers::from_points(p.g1.clone(), bad).is_err());
        let other = PublicPowers::insecure_test_setup(4, &mut StdRng::seed_from_u64(1202)).unwrap();
        assert!(PublicPowers::from_points(p.g1, other.g2).is_err());
    }
}
