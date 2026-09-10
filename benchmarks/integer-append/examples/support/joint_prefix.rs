//! Honest shared-witness transcript arithmetic, not a cryptographic verifier.
//! Parameters and challenges supplied here are not certified or authenticated.

use super::dual_history::{Digest, Pair, balanced};
use num_bigint::BigUint;

pub struct Params {
    pub modulus: BigUint,
    pub rep_a: BigUint,
    pub rep_d: BigUint,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Transcript {
    pub z: BigUint,
    pub q_rep: BigUint,
    pub q_u: BigUint,
    pub q_c: BigUint,
    pub r_a: BigUint,
    pub r_d: BigUint,
}

fn representation(a: &BigUint, d: &BigUint, params: &Params) -> BigUint {
    (params.rep_a.modpow(a, &params.modulus) * params.rep_d.modpow(d, &params.modulus))
        % &params.modulus
}

pub fn materialized(
    items: &[Pair],
    old: &Digest,
    params: &Params,
    challenge: &BigUint,
) -> (Transcript, u64) {
    assert!(*challenge >= BigUint::from(2_u8));
    let pair = balanced(items);
    let bits = pair.bits();
    // The first message is computed before using the supplied challenge.
    let z = representation(&pair.product, &pair.derivative, params);
    let q_a = &pair.product / challenge;
    let q_d = &pair.derivative / challenge;
    (
        Transcript {
            z,
            q_rep: representation(&q_a, &q_d, params),
            q_u: old.universe.modpow(&q_a, &params.modulus),
            q_c: (old.commitment.modpow(&q_a, &params.modulus)
                * old.universe.modpow(&q_d, &params.modulus))
                % &params.modulus,
            r_a: &pair.product % challenge,
            r_d: &pair.derivative % challenge,
        },
        bits,
    )
}

pub fn streamed(items: &[Pair], old: &Digest, params: &Params, challenge: &BigUint) -> Transcript {
    assert!(*challenge >= BigUint::from(2_u8));
    let modulus = &params.modulus;
    let initial = Digest {
        universe: params.rep_d.clone(),
        commitment: params.rep_a.clone(),
    };
    // First pass computes h_a^P h_d^D before the response pass.
    let z = items
        .iter()
        .fold(initial, |state, item| state.append(item, modulus))
        .commitment;
    let mut transcript = Transcript {
        z,
        q_rep: BigUint::from(1_u8),
        q_u: BigUint::from(1_u8),
        q_c: BigUint::from(1_u8),
        r_a: BigUint::from(1_u8),
        r_d: BigUint::from(0_u8),
    };
    let mut rep_d_to_q_a = BigUint::from(1_u8);
    for item in items {
        let a_temporary = &transcript.r_a * &item.product;
        let d_temporary = &transcript.r_d * &item.product + &transcript.r_a * &item.derivative;
        let carry_a = &a_temporary / challenge;
        let carry_d = &d_temporary / challenge;
        let advance = |state: &BigUint, power: &BigUint, a: &BigUint, d: &BigUint| {
            (state.modpow(&item.product, modulus)
                * power.modpow(&item.derivative, modulus)
                * a.modpow(&carry_a, modulus)
                * d.modpow(&carry_d, modulus))
                % modulus
        };
        // Both mixed rows must use the old quotient-product powers.
        transcript.q_rep = advance(
            &transcript.q_rep,
            &rep_d_to_q_a,
            &params.rep_a,
            &params.rep_d,
        );
        transcript.q_c = advance(
            &transcript.q_c,
            &transcript.q_u,
            &old.commitment,
            &old.universe,
        );
        rep_d_to_q_a = (rep_d_to_q_a.modpow(&item.product, modulus)
            * params.rep_d.modpow(&carry_a, modulus))
            % modulus;
        transcript.q_u = (transcript.q_u.modpow(&item.product, modulus)
            * old.universe.modpow(&carry_a, modulus))
            % modulus;
        transcript.r_a = a_temporary % challenge;
        transcript.r_d = d_temporary % challenge;
    }
    transcript
}

/// Three algebraic equations only. This is deliberately not a wire verifier.
pub fn equations(
    transcript: &Transcript,
    old: &Digest,
    new: &Digest,
    params: &Params,
    challenge: &BigUint,
) -> bool {
    let modulus = &params.modulus;
    *challenge >= BigUint::from(2_u8)
        && transcript.r_a < *challenge
        && transcript.r_d < *challenge
        && (transcript.q_rep.modpow(challenge, modulus)
            * representation(&transcript.r_a, &transcript.r_d, params))
            % modulus
            == transcript.z
        && (transcript.q_u.modpow(challenge, modulus)
            * old.universe.modpow(&transcript.r_a, modulus))
            % modulus
            == new.universe
        && (transcript.q_c.modpow(challenge, modulus)
            * old.commitment.modpow(&transcript.r_a, modulus)
            * old.universe.modpow(&transcript.r_d, modulus))
            % modulus
            == new.commitment
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_small_prefix_matches_direct_cofactor_transcripts() {
        let mut histories = 0;
        let mut comparisons = 0;
        for length in 0..=4_u32 {
            for encoding in 0..4_u32.pow(length) {
                histories += 1;
                let mut remaining = encoding;
                let items: Vec<_> = (0..length as usize)
                    .map(|i| {
                        let item = Pair {
                            product: BigUint::from([3_u32, 5, 7, 11][i]),
                            derivative: BigUint::from(remaining % 4),
                        };
                        remaining /= 4;
                        item
                    })
                    .collect();
                for modulus in [35_u32, 101, 257] {
                    let params = Params {
                        modulus: BigUint::from(modulus),
                        rep_a: BigUint::from(2_u8),
                        rep_d: BigUint::from(3_u8),
                    };
                    let mut roots = vec![Digest::empty(&BigUint::from(2_u8), &params.modulus)];
                    for item in &items {
                        roots.push(roots.last().unwrap().append(item, &params.modulus));
                    }
                    for m in 0..roots.len() {
                        for n in m..roots.len() {
                            let suffix = &items[m..n];
                            // Independent cofactor construction, without the product rule.
                            let a: BigUint = suffix.iter().map(|x| &x.product).product();
                            let d: BigUint = suffix
                                .iter()
                                .enumerate()
                                .map(|(i, x)| {
                                    &x.derivative
                                        * suffix
                                            .iter()
                                            .enumerate()
                                            .filter(|(j, _)| *j != i)
                                            .map(|(_, y)| &y.product)
                                            .product::<BigUint>()
                                })
                                .sum();
                            for ell in [2_u32, 3, 13, 257] {
                                let ell = BigUint::from(ell);
                                let actual = streamed(suffix, &roots[m], &params, &ell);
                                let expected = Transcript {
                                    z: representation(&a, &d, &params),
                                    q_rep: representation(&(&a / &ell), &(&d / &ell), &params),
                                    q_u: roots[m].universe.modpow(&(&a / &ell), &params.modulus),
                                    q_c: (roots[m]
                                        .commitment
                                        .modpow(&(&a / &ell), &params.modulus)
                                        * roots[m].universe.modpow(&(&d / &ell), &params.modulus))
                                        % &params.modulus,
                                    r_a: &a % &ell,
                                    r_d: &d % &ell,
                                };
                                assert_eq!(actual, expected);
                                assert_eq!(
                                    materialized(suffix, &roots[m], &params, &ell).0,
                                    expected
                                );
                                assert!(equations(&actual, &roots[m], &roots[n], &params, &ell));
                                let mut noncanonical = actual;
                                noncanonical.r_a += &ell;
                                assert!(!equations(
                                    &noncanonical,
                                    &roots[m],
                                    &roots[n],
                                    &params,
                                    &ell
                                ));
                                comparisons += 1;
                            }
                        }
                    }
                }
            }
        }
        assert_eq!(histories, 341);
        assert_eq!(comparisons, 55_068);
    }
}
