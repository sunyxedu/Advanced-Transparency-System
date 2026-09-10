//! Exact, small rational-arithmetic checks for docs/RATIONAL_PREFIX_RELATION.md
//! and docs/COEFFICIENT_WINDOWS.md.
//! These fixtures implement no commitment, extractor, or cryptographic verifier.

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
struct Fraction {
    numerator: i128,
    denominator: i128,
}

fn gcd(mut a: i128, mut b: i128) -> i128 {
    assert!(a >= 0 && b > 0);
    while b != 0 {
        (a, b) = (b, a % b);
    }
    a
}

impl Fraction {
    fn new(numerator: i128, denominator: i128) -> Self {
        assert!(denominator > 0);
        let divisor = gcd(numerator.abs(), denominator);
        Self {
            numerator: numerator / divisor,
            denominator: denominator / divisor,
        }
    }

    fn add(self, other: Self) -> Self {
        Self::new(
            self.numerator * other.denominator + other.numerator * self.denominator,
            self.denominator * other.denominator,
        )
    }

    fn subtract(self, other: Self) -> Self {
        self.add(Self::new(-other.numerator, other.denominator))
    }

    fn scale(self, value: i128) -> Self {
        Self::new(self.numerator * value, self.denominator)
    }

    fn residue(self, prime: i128) -> i128 {
        let denominator = self.denominator.rem_euclid(prime);
        let inverse = (1..prime)
            .find(|&candidate| candidate * denominator % prime == 1)
            .expect("fixture denominator must be invertible");
        self.numerator.rem_euclid(prime) * inverse % prime
    }
}

fn valuation(mut value: i128, prime: i128) -> u32 {
    assert_ne!(value, 0);
    value = value.abs();
    let mut result = 0;
    while value % prime == 0 {
        value /= prime;
        result += 1;
    }
    result
}

fn encode(coefficients: &[Fraction], base: i128) -> Fraction {
    coefficients
        .iter()
        .rev()
        .fold(Fraction::new(0, 1), |sum, &coefficient| {
            sum.scale(base).add(coefficient)
        })
}

#[test]
fn bounded_rational_lifts_preserve_prefix_soundness_over_the_field() {
    for (prime, magnitude, denominator_bound, exponent, length) in [
        (3_i128, 2_i128, 2_i128, 3_u32, 2_u32),
        (5, 4, 2, 3, 2),
        (2, 1, 3, 5, 3),
    ] {
        let base = prime.pow(exponent);
        assert!(2 * magnitude * denominator_bound.pow(2) < base);
        let mut alphabet = Vec::new();
        for denominator in 1..=denominator_bound {
            if denominator % prime != 0 {
                for numerator in -magnitude * denominator..=magnitude * denominator {
                    alphabet.push(Fraction::new(numerator, denominator));
                }
            }
        }
        alphabet.sort_unstable();
        alphabet.dedup();
        let vectors: Vec<_> = (0..alphabet.len().pow(length))
            .map(|mut index| {
                let coefficients: Vec<_> = (0..length)
                    .map(|_| {
                        let coefficient = alphabet[index % alphabet.len()];
                        index /= alphabet.len();
                        coefficient
                    })
                    .collect();
                assert_eq!(index, 0);
                let encoded = encode(&coefficients, base);
                let residues: Vec<_> = coefficients
                    .iter()
                    .map(|coefficient| coefficient.residue(prime))
                    .collect();
                (coefficients, encoded, residues)
            })
            .collect();
        for (old, old_encoded, old_residues) in &vectors {
            for (new, new_encoded, new_residues) in &vectors {
                let difference = new_encoded.subtract(*old_encoded);
                let first = old.iter().zip(new).position(|(a, b)| a != b);
                if let Some(position) = first {
                    let coefficient_difference = new[position].subtract(old[position]);
                    assert_ne!(coefficient_difference.denominator % prime, 0);
                    let low_valuation = valuation(coefficient_difference.numerator, prime);
                    assert!(low_valuation < exponent);
                    assert_ne!(difference.denominator % prime, 0);
                    assert_eq!(
                        valuation(difference.numerator, prime),
                        exponent * position as u32 + low_valuation
                    );
                } else {
                    assert_eq!(difference.numerator, 0);
                }
                for prefix in 0..=length as usize {
                    let quotient = Fraction::new(
                        difference.numerator,
                        difference.denominator * base.pow(prefix as u32),
                    );
                    if quotient.denominator < base {
                        assert_eq!(old_residues[..prefix], new_residues[..prefix]);
                        if let Some(position) = first.filter(|&position| position < prefix) {
                            assert_eq!(position + 1, prefix);
                            assert_eq!(old_residues[position], new_residues[position]);
                        }
                    }
                }
            }
        }
    }

    // The implication is not an equivalence for arbitrary rational/integer
    // lifts: [-1,0] and [2,0] agree modulo 3, but their length-two quotient
    // has denominator 243, larger than the base 27.
    let old = [Fraction::new(-1, 1), Fraction::new(0, 1)];
    let new = [Fraction::new(2, 1), Fraction::new(0, 1)];
    assert!(
        old.iter()
            .zip(new)
            .all(|(a, b)| a.residue(3) == b.residue(3))
    );
    let difference = encode(&new, 27).subtract(encode(&old, 27));
    assert_eq!(
        Fraction::new(difference.numerator, difference.denominator * 27 * 27).denominator,
        243
    );

    // Omitting a coefficient-size condition permits a base carry that changes
    // a field coefficient while preserving the exact encoded rational number.
    let carried = [Fraction::new(25, 2), Fraction::new(-1, 2)];
    assert_eq!(encode(&carried, 25), Fraction::new(0, 1));
    assert_eq!(carried[0].residue(5), 0);
    assert_ne!(carried[1].residue(5), 0);
    assert!(2 * 13 * 2_i128.pow(2) >= 25);

    // Even within the sufficient bound, rational field coefficients are not
    // the ordinary integer radix digits. A positional adapter must preserve
    // one interpretation instead of mixing these two representations.
    let rational_coefficients = [Fraction::new(1, 2), Fraction::new(1, 2)];
    let encoded = encode(&rational_coefficients, 25);
    assert_eq!(encoded, Fraction::new(13, 1));
    assert!(2 * 2_i128.pow(2) < 25);
    assert_eq!(rational_coefficients[1].residue(5), 3);
    assert_eq!(encoded.numerator / 25, 0);
}

#[test]
fn published_scale_has_room_for_the_sufficient_coefficient_bound() {
    // Integer-only checks of the exponent inequality used in the note. These
    // do not select cryptographic parameters or test an extraction theorem.
    for security in 64_u64..=512 {
        for dimension in 4_u64..=security / 4 {
            let log_ceiling = (2 * dimension).next_power_of_two().ilog2() as u64;
            let needed = 2 + dimension + 16 * dimension * dimension + 2 * security * log_ceiling;
            assert!((5 * dimension - 1) * security > needed);
        }
    }
    // The stated lower limit on the security parameter is part of this
    // sufficient estimate; the same estimate fails at this smaller boundary.
    let (security, dimension) = (16_u64, 4_u64);
    let needed = 2 + dimension + 16 * dimension * dimension + 2 * security * 3;
    assert!((5 * dimension - 1) * security <= needed);
}

#[test]
fn coefficient_windows_and_prefix_relations_authenticate_the_same_field_values() {
    for (prime, magnitude, denominator_bound, exponent, length) in [
        (3_i128, 2_i128, 2_i128, 3_u32, 3_u32),
        (5, 4, 2, 3, 2),
        (2, 1, 3, 5, 3),
    ] {
        let base = prime.pow(exponent);
        assert!(magnitude >= prime - 1);
        assert!(base > 2 * magnitude * denominator_bound.pow(2));
        let mut alphabet = Vec::new();
        for denominator in 1..=denominator_bound {
            if denominator % prime != 0 {
                for numerator in -magnitude * denominator..=magnitude * denominator {
                    alphabet.push(Fraction::new(numerator, denominator));
                }
            }
        }
        alphabet.sort_unstable();
        alphabet.dedup();
        let vectors: Vec<_> = (0..alphabet.len().pow(length))
            .map(|mut index| {
                let coefficients: Vec<_> = (0..length)
                    .map(|_| {
                        let coefficient = alphabet[index % alphabet.len()];
                        index /= alphabet.len();
                        coefficient
                    })
                    .collect();
                let encoded = encode(&coefficients, base);
                (coefficients, encoded)
            })
            .collect();

        let mut auxiliary_windows = Vec::new();
        for (coefficients, encoded) in &vectors {
            for size in 0..=length {
                let sum = (base.pow(size) - 1) / (base - 1);
                let in_extent = encoded.numerator.abs() <= magnitude * sum * encoded.denominator;
                let is_truncated = coefficients[size as usize..]
                    .iter()
                    .all(|coefficient| coefficient.numerator == 0);
                assert_eq!(in_extent, is_truncated);
            }
            for position in 0..length as usize {
                let place = base.pow(position as u32);
                let radius = magnitude * (place - 1) / (base - 1);
                for &claimed in &alphabet {
                    let offset = encoded.subtract(claimed.scale(place));
                    let in_window = offset.numerator.abs() <= radius * offset.denominator;
                    let expected = coefficients[position] == claimed
                        && coefficients[position + 1..]
                            .iter()
                            .all(|coefficient| coefficient.numerator == 0);
                    assert_eq!(in_window, expected);
                    if in_window
                        && claimed.denominator == 1
                        && (0..prime).contains(&claimed.numerator)
                    {
                        auxiliary_windows.push((position, claimed.numerator, *encoded));
                    }
                }
            }
        }

        // Compose the two arithmetic statements over the same coefficient
        // interpretation, with every candidate auxiliary vector in the fixture.
        for (target, target_encoded) in &vectors {
            for &(position, claimed, auxiliary_encoded) in &auxiliary_windows {
                let difference = target_encoded.subtract(auxiliary_encoded);
                let quotient = Fraction::new(
                    difference.numerator,
                    difference.denominator * base.pow(position as u32 + 1),
                );
                if quotient.denominator < base {
                    assert_eq!(target[position].residue(prime), claimed);
                }
            }

            // Honest canonical logs always have an auxiliary prefix and an
            // integer quotient satisfying the interval and prefix statements.
            if target.iter().all(|coefficient| {
                coefficient.denominator == 1 && (0..prime).contains(&coefficient.numerator)
            }) {
                for position in 0..length as usize {
                    let place = base.pow(position as u32);
                    let prefix = encode(&target[..=position], base);
                    let offset = prefix.subtract(target[position].scale(place));
                    let radius = magnitude * (place - 1) / (base - 1);
                    assert!(offset.numerator.abs() <= radius * offset.denominator);
                    let difference = target_encoded.subtract(prefix);
                    assert_eq!(
                        Fraction::new(difference.numerator, difference.denominator * place * base)
                            .denominator,
                        1
                    );
                }
            }
        }
    }
}

fn power_and_sum_mod(base: u128, mut length: u32, modulus: u128) -> (u128, u128) {
    assert!(modulus >= 2);
    let (mut power, mut sum) = (1, 0);
    let (mut block_power, mut block_sum) = (base % modulus, 1);
    while length != 0 {
        if length & 1 != 0 {
            sum = (sum + power * block_sum) % modulus;
            power = power * block_power % modulus;
        }
        block_sum = block_sum * (1 + block_power) % modulus;
        block_power = block_power * block_power % modulus;
        length >>= 1;
    }
    (power, sum)
}

#[test]
fn window_parameters_have_a_division_free_modular_evaluation() {
    // Includes composite moduli and noninvertible base-1. This is arithmetic
    // circuit evaluation only, not a modular proof or challenge sampler.
    for modulus in 2_u128..=32 {
        for base in 0_u128..=40 {
            let (mut power, mut sum) = (1, 0);
            for length in 0..=64 {
                assert_eq!(power_and_sum_mod(base, length, modulus), (power, sum));
                sum = (sum + power) % modulus;
                power = power * base % modulus;
            }
        }
    }
    // Here base-1 is zero modulo 3, so the usual quotient formula cannot
    // be evaluated using a modular inverse. The geometric sum is still valid.
    assert_eq!(power_and_sum_mod(25, 64, 3), (1, 1));
}
