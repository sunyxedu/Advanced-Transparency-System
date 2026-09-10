//! Exact streamed quotient arithmetic, independent of a cryptographic protocol.

use num_bigint::BigUint;

#[derive(Debug, PartialEq, Eq)]
pub struct Response {
    pub witness: BigUint,
    pub remainder: BigUint,
}

/// Returns (base^floor(product(factors)/challenge) mod modulus,
/// product(factors) mod challenge), without retaining the full product.
pub fn streamed<'a>(
    factors: impl IntoIterator<Item = &'a BigUint>,
    base: &BigUint,
    challenge: &BigUint,
    modulus: &BigUint,
) -> Response {
    assert!(challenge > &BigUint::from(1_u8));
    assert!(modulus > &BigUint::from(1_u8));
    let mut witness = BigUint::from(1_u8);
    let mut remainder = BigUint::from(1_u8);
    for factor in factors {
        let next = &remainder * factor;
        let carry = &next / challenge;
        remainder = next % challenge;
        witness = (witness.modpow(factor, modulus) * base.modpow(&carry, modulus)) % modulus;
    }
    Response { witness, remainder }
}

/// Reference computation, including construction of the full product.
pub fn materialized(
    factors: &[BigUint],
    base: &BigUint,
    challenge: &BigUint,
    modulus: &BigUint,
) -> (Response, u64) {
    assert!(challenge > &BigUint::from(1_u8));
    assert!(modulus > &BigUint::from(1_u8));
    let product: BigUint = factors.iter().product();
    let bits = product.bits();
    let quotient = &product / challenge;
    (
        Response {
            witness: base.modpow(&quotient, modulus),
            remainder: product % challenge,
        },
        bits,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_small_stream_and_prefix_matches_exact_integer_division() {
        // Composite challenges and nonunit bases are intentional: this is an
        // integer identity, not an RSA/prime-challenge security assertion.
        let mut checks = 0;
        for length in 0..=4_u32 {
            for code in 0..5_u32.pow(length) {
                let mut digits = code;
                let factors: Vec<BigUint> = (0..length)
                    .map(|_| {
                        let digit = digits % 5;
                        digits /= 5;
                        BigUint::from(digit)
                    })
                    .collect();
                for modulus in [8_u32, 17, 35] {
                    for challenge in [2_u32, 3, 4, 11] {
                        let (base, ell, modulus) = (
                            BigUint::from(2_u8),
                            BigUint::from(challenge),
                            BigUint::from(modulus),
                        );
                        let direct = materialized(&factors, &base, &ell, &modulus).0;
                        let result = streamed(&factors, &base, &ell, &modulus);
                        assert_eq!(result, direct);
                        let product: BigUint = factors.iter().product();
                        assert_eq!(
                            (result.witness.modpow(&ell, &modulus)
                                * base.modpow(&result.remainder, &modulus))
                                % &modulus,
                            base.modpow(&product, &modulus)
                        );
                        checks += 1;
                    }
                }
            }
        }
        assert_eq!(checks, 9_372);
    }
}
