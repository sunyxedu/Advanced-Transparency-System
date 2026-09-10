//! Arithmetic screen for greedy sum-of-squares witnesses, not a range proof.
//! The recursive square root is an independent Rust implementation of the
//! published Zimmermann algorithm described in the GNU MP square-root manual:
//! https://gmplib.org/manual/Square-Root-Algorithm

#![forbid(unsafe_code)]

use num_bigint::BigUint;
use num_integer::Integer;

/// Return (s, r) with n = s^2 + r and 0 <= r < 2s+1.
///
/// No timing or secrecy guarantee is supplied by this research implementation.
pub fn sqrt_rem(n: &BigUint) -> (BigUint, BigUint) {
    sqrt_rem_inner::<64>(n)
}

fn sqrt_rem_inner<const BASE_BITS: u64>(n: &BigUint) -> (BigUint, BigUint) {
    let bits = n.bits();
    if bits <= BASE_BITS {
        let value = n.iter_u64_digits().next().unwrap_or(0);
        let root = value.isqrt();
        return (BigUint::from(root), BigUint::from(value - root * root));
    }

    let quarter = bits.div_ceil(4);
    // Zero or two padding bits put the top part in [b/4,b), b=2^quarter.
    let padding = ((4 - bits % 4) % 4) & !1;
    let normalized = n << padding;
    let mask = (BigUint::from(1_u8) << quarter) - 1_u8;
    let high = &normalized >> (2 * quarter);
    let middle = (&normalized >> quarter) & &mask;
    let low = &normalized & &mask;
    let (high_root, high_remainder) = sqrt_rem_inner::<BASE_BITS>(&high);
    let numerator = (high_remainder << quarter) + middle;
    let (quotient, residual) = numerator.div_rem(&(&high_root << 1_u8));
    let mut root = (high_root << quarter) + &quotient;
    let positive = (residual << quarter) + low;
    let squared_quotient = &quotient * &quotient;
    let remainder = if positive < squared_quotient {
        let corrected = positive + (&root << 1_u8) - 1_u8 - squared_quotient;
        root -= 1_u8;
        corrected
    } else {
        positive - squared_quotient
    };

    if padding == 0 {
        (root, remainder)
    } else {
        // Undo n -> 4n without another large squaring. If root=2s+t,
        // n-s^2 = s*t + (remainder+t^2)/4, with t in {0,1}.
        let odd = root.bit(0);
        root >>= 1_u8;
        let remainder = if odd {
            &root + ((remainder + 1_u8) >> 2_u8)
        } else {
            remainder >> 2_u8
        };
        (root, remainder)
    }
}

/// Both modes choose the same greedy square at every step.
pub fn decompose(n: &BigUint, recursive: bool) -> Vec<BigUint> {
    let mut remaining = n.clone();
    let mut roots = Vec::new();
    while remaining.bits() != 0 {
        let (root, remainder) = if recursive {
            sqrt_rem(&remaining)
        } else {
            let root = remaining.sqrt();
            let remainder = remaining - &root * &root;
            (root, remainder)
        };
        roots.push(root);
        remaining = remainder;
    }
    roots
}

#[cfg(test)]
mod tests {
    use super::*;

    fn check(n: &BigUint) {
        let expected = n.sqrt();
        for (root, remainder) in [sqrt_rem(n), sqrt_rem_inner::<8>(n)] {
            assert_eq!(root, expected);
            assert_eq!(&root * &root + &remainder, *n);
            assert!(remainder < (&root << 1_u8) + 1_u8);
        }
    }

    #[test]
    fn square_roots_cover_exhaustive_small_values_and_large_boundaries() {
        // The eight-bit base case forces recursive normalization/correction in
        // this exhaustive interval; production uses the 64-bit base case.
        for value in 0_u64..=65_535 {
            check(&BigUint::from(value));
        }
        for bits in 64_u64..=512 {
            let power = BigUint::from(1_u8) << bits;
            for root in [&power - 1_u8, power.clone(), &power + 1_u8] {
                let square = &root * &root;
                for n in [&square - 1_u8, square.clone(), &square + 1_u8] {
                    check(&n);
                }
            }
            check(&(&power - 1_u8));
            check(&power);
            check(&(&power + 1_u8));
        }
    }

    #[test]
    fn greedy_decomposition_has_exact_sum_and_linear_packed_witness_size() {
        let mut state = 0x4c91_065e_a847_32d1_u64;
        for bytes in [1_usize, 8, 9, 31, 32, 33, 127, 128, 129, 1024] {
            for _ in 0..16 {
                let data: Vec<_> = (0..bytes)
                    .map(|_| {
                        state ^= state << 13;
                        state ^= state >> 7;
                        state ^= state << 17;
                        state as u8
                    })
                    .collect();
                let n = BigUint::from_bytes_le(&data);
                let recursive = decompose(&n, true);
                assert_eq!(recursive, decompose(&n, false));
                assert_eq!(recursive.iter().map(|s| s * s).sum::<BigUint>(), n);
                let bits = n.bits();
                let length = recursive.len() as u64;
                let ceil_log = if bits <= 1 {
                    0
                } else {
                    u64::BITS - (bits - 1).leading_zeros()
                };
                assert!(length <= u64::from(ceil_log) + 4);
                assert!(recursive.iter().map(BigUint::bits).sum::<u64>() <= bits + 2 * length);
            }
        }
        assert!(decompose(&BigUint::from(0_u8), true).is_empty());
    }
}
