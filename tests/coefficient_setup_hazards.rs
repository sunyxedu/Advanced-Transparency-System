//! Counterexamples for a proposed coefficient-commitment integration, not attacks
//! on the implemented KZG log or correctly instantiated Pointproofs. These helpers
//! are test-only and expose no alternate protocol/verifier in the library.
#![cfg(feature = "algebraic")]

use ark_bls12_381::{Bls12_381, Fr, G1Affine, G1Projective, G2Affine};
use ark_ec::{AffineRepr, CurveGroup, pairing::Pairing};
use ark_ff::{PrimeField, Zero};
use ats::algebraic::setup::PublicPowers;
use rand::{SeedableRng, rngs::StdRng};
use sha2::{Digest, Sha512};

struct Punctured {
    bound: usize,
    g1: Vec<Option<G1Affine>>,
    g2: Vec<G2Affine>,
}

impl Punctured {
    fn from_complete(source: &PublicPowers, bound: usize) -> Self {
        assert!(source.degree() >= 2 * bound);
        let mut g1: Vec<_> = source.g1_powers()[..=2 * bound]
            .iter()
            .copied()
            .map(Some)
            .collect();
        g1[bound + 1] = None;
        Self {
            bound,
            g1,
            g2: source.g2_powers()[..=bound].to_vec(),
        }
    }

    fn power(&self, exponent: usize) -> G1Affine {
        self.g1[exponent].expect("a valid construction cannot read the missing power")
    }

    fn commit(&self, values: &[Fr]) -> G1Affine {
        assert!(values.len() <= self.bound);
        values
            .iter()
            .enumerate()
            .fold(G1Projective::zero(), |sum, (i, v)| {
                sum + self.power(i + 1) * v
            })
            .into_affine()
    }

    fn open(&self, values: &[Fr], index: usize) -> G1Affine {
        assert!(index < values.len() && values.len() <= self.bound);
        values
            .iter()
            .enumerate()
            .filter(|(j, _)| *j != index)
            .fold(G1Projective::zero(), |sum, (j, v)| {
                sum + self.power(self.bound + 1 - index + j) * v
            })
            .into_affine()
    }

    fn verify(&self, commitment: G1Affine, index: usize, value: Fr, witness: G1Affine) -> bool {
        if index >= self.bound || !valid(commitment) || !valid(witness) {
            return false;
        }
        // Additive-group spelling of e(C,[tau^(q-index)]_2) =
        // e(witness,g2) * e([tau]_1,[tau^q]_2)^value, for zero-based index.
        Bls12_381::multi_pairing(
            [
                commitment,
                (-witness.into_group()).into_affine(),
                (-self.power(1).into_group() * value).into_affine(),
            ],
            [self.g2[self.bound - index], self.g2[0], self.g2[self.bound]],
        )
        .is_zero()
    }

    fn verify_divisibility(
        &self,
        old: G1Affine,
        new: G1Affine,
        exponent: usize,
        quotient: G1Affine,
    ) -> bool {
        if exponent >= self.g2.len() || !valid(old) || !valid(new) || !valid(quotient) {
            return false;
        }
        Bls12_381::multi_pairing(
            [
                (new.into_group() - old).into_affine(),
                (-quotient.into_group()).into_affine(),
            ],
            [self.g2[0], self.g2[exponent]],
        )
        .is_zero()
    }
}

fn valid(point: G1Affine) -> bool {
    point.is_on_curve() && point.is_in_correct_subgroup_assuming_on_curve()
}

fn message(label: &str) -> Fr {
    Fr::from_le_bytes_mod_order(&Sha512::digest(label.as_bytes()))
}

fn source() -> PublicPowers {
    let p = PublicPowers::insecure_test_setup(8, &mut StdRng::seed_from_u64(2901)).unwrap();
    // Passing this validator is appropriate for the existing KZG primitive. It
    // does not imply compatibility with a primitive that must omit one power.
    PublicPowers::from_points(p.g1_powers().to_vec(), p.g2_powers().to_vec()).unwrap()
}

// No seed, secret exponent, or logarithm is an input to this counterexample.
fn change_opened_value(witness: G1Affine, old: Fr, new: Fr, exposed: G1Affine) -> G1Affine {
    (witness.into_group() + exposed * (old - new)).into_affine()
}

#[test]
fn complete_power_reuse_breaks_the_proposed_coefficient_binding() {
    let complete = source();
    let p = Punctured::from_complete(&complete, 4);
    let values: Vec<_> = (0..4).map(|i| message(&format!("record-{i}"))).collect();
    let commitment = p.commit(&values);
    assert!(p.g1[p.bound + 1].is_none());
    let exposed = complete.g1_powers()[p.bound + 1];
    for (index, old) in values.iter().enumerate() {
        let honest = p.open(&values, index);
        let changed = message(&format!("different-record-{index}"));
        assert_ne!(*old, changed);
        assert!(p.verify(commitment, index, *old, honest));
        assert!(!p.verify(commitment, index, changed, honest));
        let forged = change_opened_value(honest, *old, changed, exposed);
        assert!(valid(forged));
        assert!(p.verify(commitment, index, changed, forged));
    }
}

#[test]
fn separately_puncturing_two_widths_with_the_same_secret_is_insufficient() {
    let complete = source();
    let small = Punctured::from_complete(&complete, 2);
    let large = Punctured::from_complete(&complete, 4);
    assert!(small.g1[3].is_none());
    assert!(large.g1[5].is_none());
    // The second setup itself reveals the first setup's missing power.
    let exposed = large.power(3);
    let values = [message("first"), message("second")];
    let commitment = small.commit(&values);
    let honest = small.open(&values, 0);
    let changed = message("edited first");
    assert_ne!(values[0], changed);
    assert!(small.verify(commitment, 0, values[0], honest));
    assert!(!small.verify(commitment, 0, changed, honest));
    let forged = change_opened_value(honest, values[0], changed, exposed);
    assert!(small.verify(commitment, 0, changed, forged));
}

#[test]
fn prefix_divisor_must_account_for_the_missing_constant_coefficient() {
    let p = Punctured::from_complete(&source(), 4);
    for preserved in 1..p.bound {
        let old: Vec<_> = (0..preserved)
            .map(|i| message(&format!("old-{i}")))
            .collect();
        let mut rewritten = old.clone();
        let position = preserved - 1;
        rewritten[position] = message("rewritten final old record");
        rewritten.push(message("new record"));
        let delta = rewritten[position] - old[position];
        assert!(!delta.is_zero());
        let old_c = p.commit(&old);
        let new_c = p.commit(&rewritten);
        // All ordinary openings are honest and never read the missing power.
        assert!(p.verify(old_c, position, old[position], p.open(&old, position)));
        assert!(p.verify(
            new_c,
            position,
            rewritten[position],
            p.open(&rewritten, position)
        ));
        // D(X) = delta*X^m + appended*X^(m+1). Dividing by X^m
        // wrongly accepts the changed final old record using public powers 0,1.
        let wrong_q = (p.power(0) * delta + p.power(1) * rewritten[preserved]).into_affine();
        assert!(p.verify_divisibility(old_c, new_c, preserved, wrong_q));
        assert!(!p.verify_divisibility(old_c, new_c, preserved + 1, wrong_q));
        // Correct honest extension uses X^(m+1), since record zero is the
        // coefficient of X rather than the constant coefficient.
        let mut extension = old.clone();
        extension.push(rewritten[preserved]);
        let honest_q = (p.power(0) * extension[preserved]).into_affine();
        assert!(p.verify_divisibility(old_c, p.commit(&extension), preserved + 1, honest_q));
    }
}
