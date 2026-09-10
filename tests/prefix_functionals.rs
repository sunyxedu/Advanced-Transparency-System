//! Exact field, ring, and integer checks for docs/PREFIX_FUNCTIONALS.md,
//! docs/INTEGER_PREFIX_RELATION.md, and docs/INTEGER_DIGIT_RELATION.md.
//! All checks use only tiny arithmetic fixtures.
//! No commitment, proof verifier, cryptographic randomness, or security parameters.

const Q: u64 = 5;

fn add(a: u64, b: u64) -> u64 {
    (a + b) % Q
}

fn sub(a: u64, b: u64) -> u64 {
    (a + Q - b) % Q
}

fn mul(a: u64, b: u64) -> u64 {
    (a * b) % Q
}

fn bit(index: usize, dimension: usize, coordinate: usize) -> usize {
    (index >> (dimension - coordinate - 1)) & 1
}

fn factor(value: u64, binary: usize) -> u64 {
    if binary == 0 { sub(1, value) } else { value }
}

fn basis(index: usize, point: &[u64]) -> u64 {
    point.iter().enumerate().fold(1, |acc, (j, &x)| {
        mul(acc, factor(x, bit(index, point.len(), j)))
    })
}

#[derive(Clone, Copy)]
struct Term {
    fixed_length: usize,
    fixed_bits: usize,
    weight: u64,
}

// A compact query description shares the original point. Expanding every query
// point into its own vector would instead use quadratic space in the dimension.
fn prefix_terms(prefix: usize, point: &[u64]) -> Vec<Term> {
    let dimension = point.len();
    let capacity = 1 << dimension;
    assert!(prefix <= capacity);
    if prefix == capacity {
        return vec![Term {
            fixed_length: 0,
            fixed_bits: 0,
            weight: 1,
        }];
    }
    let mut terms = Vec::new();
    let mut equal_weight = 1;
    for (j, &x) in point.iter().enumerate() {
        let prefix_bit = bit(prefix, dimension, j);
        if prefix_bit == 1 {
            terms.push(Term {
                fixed_length: j + 1,
                fixed_bits: (prefix >> (dimension - j)) << 1,
                weight: mul(equal_weight, sub(1, x)),
            });
        }
        equal_weight = mul(equal_weight, factor(x, prefix_bit));
    }
    terms
}

fn query_basis(index: usize, point: &[u64], term: Term) -> u64 {
    (0..point.len()).fold(1, |acc, j| {
        let coordinate = if j < term.fixed_length {
            bit(term.fixed_bits, term.fixed_length, j) as u64
        } else {
            point[j]
        };
        mul(acc, factor(coordinate, bit(index, point.len(), j)))
    })
}

// Multilinear extension of the Boolean predicate index < prefix. The two state
// weights are equal-so-far and already-less; an already-greater branch is dropped.
fn mask_extension(prefix: usize, point: &[u64]) -> u64 {
    let capacity = 1 << point.len();
    assert!(prefix <= capacity);
    if prefix == capacity {
        return 1;
    }
    let mut equal = 1;
    let mut less = 0;
    for (j, &x) in point.iter().enumerate() {
        let prefix_bit = bit(prefix, point.len(), j);
        if prefix_bit == 1 {
            less = add(less, mul(equal, sub(1, x)));
        }
        equal = mul(equal, factor(x, prefix_bit));
    }
    less
}

fn all_points(dimension: usize) -> Vec<Vec<u64>> {
    (0..Q.pow(dimension as u32))
        .map(|mut encoded| {
            (0..dimension)
                .map(|_| {
                    let x = encoded % Q;
                    encoded /= Q;
                    x
                })
                .collect()
        })
        .collect()
}

#[test]
fn compact_prefix_queries_and_two_state_mask_match_every_basis_coefficient() {
    for dimension in 0..=4 {
        let capacity = 1 << dimension;
        for point in all_points(dimension) {
            for prefix in 0..=capacity {
                let terms = prefix_terms(prefix, &point);
                assert_eq!(
                    terms.len(),
                    if prefix == capacity {
                        1
                    } else {
                        prefix.count_ones() as usize
                    }
                );
                let mut expected_mask = 0;
                for index in 0..capacity {
                    let expected = if index < prefix {
                        basis(index, &point)
                    } else {
                        0
                    };
                    let actual = terms.iter().fold(0, |acc, &term| {
                        add(acc, mul(term.weight, query_basis(index, &point, term)))
                    });
                    assert_eq!(actual, expected);
                    expected_mask = add(expected_mask, expected);
                }
                assert_eq!(mask_extension(prefix, &point), expected_mask);
            }
        }
    }
}

#[test]
fn a_masked_functional_is_neither_one_point_query_nor_a_product_of_extensions() {
    let point = [2, 2];
    let prefix = 3;
    let weights: [u64; 4] = std::array::from_fn(|i| if i < prefix { basis(i, &point) } else { 0 });
    // Every scaled two-variable evaluation vector has matrix rank at most one.
    // This masked query has rank two, so no such single evaluation represents it.
    let determinant = sub(mul(weights[0], weights[3]), mul(weights[1], weights[2]));
    assert_ne!(determinant, 0);
    for query in all_points(2) {
        for scale in 0..Q {
            let candidate: [u64; 4] = std::array::from_fn(|i| mul(scale, basis(i, &query)));
            assert_ne!(candidate, weights);
            assert_eq!(
                sub(
                    mul(candidate[0], candidate[3]),
                    mul(candidate[1], candidate[2])
                ),
                0
            );
        }
    }

    // A change outside the preserved prefix must contribute zero. Multiplying
    // the two extensions at a non-Boolean point gives a different polynomial.
    let suffix_change_extension = basis(3, &point);
    let masked_extension = 0;
    assert_ne!(
        mul(suffix_change_extension, mask_extension(prefix, &point)),
        masked_extension
    );
}

#[test]
fn fixed_field_polynomials_obey_the_zero_bound_but_ring_cardinality_is_insufficient() {
    // Exhaust every binary coefficient vector through dimension three, each
    // prefix, and every field challenge. The general theorem is in the note.
    for dimension in 1..=3 {
        let capacity = 1 << dimension;
        let points = all_points(dimension);
        let basis_rows: Vec<Vec<_>> = points
            .iter()
            .map(|point| (0..capacity).map(|i| basis(i, point)).collect())
            .collect();
        for coefficients in 0_usize..(1 << capacity) {
            for prefix in 1..=capacity {
                if coefficients & ((1 << prefix) - 1) == 0 {
                    continue;
                }
                let zeros = basis_rows
                    .iter()
                    .filter(|row| {
                        (0..prefix).fold(0, |acc, i| {
                            add(acc, mul(((coefficients >> i) & 1) as u64, row[i]))
                        }) == 0
                    })
                    .count();
                assert!(zeros * Q as usize <= dimension * points.len());
            }
        }
    }

    // In R=F_5 x F_5, the nonzero degree-one polynomial (1,0)*X has
    // five roots among 25 inputs, not at most one. This is a generic ring
    // example; it is not a claim about any cited protocol's challenge rules.
    let mut roots = 0;
    for first in 0..Q {
        for second in 0..Q {
            let product = (mul(1, first), mul(0, second));
            if product == (0, 0) {
                roots += 1;
            }
        }
    }
    assert_eq!(roots, Q);
    assert!(roots > 1);

    // The diagonal challenge set {(u,u)} has unit pairwise differences. For
    // every nonzero degree-at-most-one polynomial over the product ring, it
    // restores the degree/|S| bound, with |S|=5 rather than |R|=25.
    for a0 in 0..Q {
        for b0 in 0..Q {
            for a1 in 0..Q {
                for b1 in 0..Q {
                    if (a0, b0, a1, b1) == (0, 0, 0, 0) {
                        continue;
                    }
                    let diagonal_roots = (0..Q)
                        .filter(|&u| (add(a0, mul(a1, u)), add(b0, mul(b1, u))) == (0, 0))
                        .count();
                    assert!(diagonal_roots <= 1);
                }
            }
        }
    }
}

fn gcd(mut a: u128, mut b: u128) -> u128 {
    while b != 0 {
        (a, b) = (b, a % b);
    }
    a
}

fn canonical_digits(mut index: u128, q: u128, length: usize) -> Vec<u128> {
    let result = (0..length)
        .map(|_| {
            let digit = index % q;
            index /= q;
            digit
        })
        .collect();
    assert_eq!(index, 0);
    result
}

fn integer_encoding(digits: &[u128], base: u128) -> u128 {
    digits
        .iter()
        .rev()
        .fold(0, |encoded, &digit| encoded * base + digit)
}

#[test]
fn prime_power_encoding_has_an_exact_bounded_denominator_prefix_criterion() {
    // All vector pairs, all prefixes, and several prime-power bases. This
    // checks integer/rational identities, not group commitments or extraction.
    for (q, length) in [(3_u128, 4_usize), (5, 3)] {
        let vectors: Vec<_> = (0..q.pow(length as u32))
            .map(|i| canonical_digits(i, q, length))
            .collect();
        for exponent in 1..=3 {
            let base = q.pow(exponent);
            for old in &vectors {
                for new in &vectors {
                    let difference =
                        integer_encoding(old, base).abs_diff(integer_encoding(new, base));
                    for prefix in 0..=length {
                        let divisor = base.pow(prefix as u32);
                        let denominator = divisor / gcd(difference, divisor);
                        let first_difference = old.iter().zip(new).position(|(a, b)| a != b);
                        let expected_denominator = first_difference
                            .map_or(1, |j| base.pow(prefix.saturating_sub(j) as u32));
                        assert_eq!(denominator, expected_denominator);
                        assert_eq!(denominator < base, old[..prefix] == new[..prefix]);
                        if denominator < base {
                            assert_eq!(denominator, 1);
                        }
                    }
                }
            }
            // The strict threshold is tight: a discrepancy immediately before
            // the boundary gives reduced denominator exactly equal to the base.
            for prefix in 1..=length {
                let difference = base.pow((prefix - 1) as u32);
                let divisor = base.pow(prefix as u32);
                assert_eq!(divisor / gcd(difference, divisor), base);
            }
        }
    }

    // An arbitrary base greater than the digit modulus is insufficient for
    // this particular threshold: 2/10 has denominator 5 < 10 although the
    // first canonical F_5 digit changed. The prime-power hypothesis matters.
    let arbitrary_base = 10;
    let changed_first_digit = 2;
    let denominator = arbitrary_base / gcd(changed_first_digit, arbitrary_base);
    assert_eq!(denominator, 5);
    assert!(denominator < arbitrary_base);
}

#[test]
fn bounded_rational_tails_force_exact_digits_at_the_sharp_threshold() {
    // Prime alphabets, a composite alphabet, and non-prime-power bases. The
    // positional spacing argument does not require the prefix lemma's base.
    for q in 2_u128..=5 {
        for base in [q, q * q, q * q * q, 2 * q + 1] {
            let limit = (base / q) as i128;
            for index in 0..q.pow(3) {
                let digits = canonical_digits(index, q, 3);
                let encoded = integer_encoding(&digits, base) as i128;
                for (position, &actual) in digits.iter().enumerate() {
                    let place = base.pow(position as u32) as i128;
                    let upper_place = place * base as i128;
                    let actual_tail = encoded / upper_place;
                    let actual_low = encoded % place;
                    for claimed in 0..q as i128 {
                        let mut accepted = false;
                        for denominator in 1..=limit {
                            // Every potentially valid tail U lies within one
                            // of the true integer tail because q <= base. This
                            // enumerates all rational U with reduced denominator
                            // <= limit that could satisfy the low-part range.
                            let center = actual_tail * denominator;
                            for numerator in center - denominator..=center + denominator {
                                let low_numerator = (encoded - claimed * place) * denominator
                                    - upper_place * numerator;
                                if (0..place * denominator).contains(&low_numerator) {
                                    accepted = true;
                                    assert_eq!(claimed, actual as i128);
                                    assert_eq!(numerator, actual_tail * denominator);
                                    assert_eq!(low_numerator, actual_low * denominator);
                                }
                            }
                        }
                        assert_eq!(accepted, claimed == actual as i128);
                    }
                }
            }

            // One larger allowed denominator already admits a wrong digit
            // for the zero encoding, even while the exact rational equation
            // and low-part range hold. No cryptographic verifier is involved.
            let denominator = limit + 1;
            let claimed = base as i128 / denominator;
            assert!((1..q as i128).contains(&claimed));
            for position in 0..3 {
                let place = base.pow(position) as i128;
                let low_numerator = place * (base as i128 % denominator);
                assert!((0..place * denominator).contains(&low_numerator));
                // U=-1/denominator has exactly the stated reduced denominator.
                assert_eq!(
                    low_numerator + claimed * place * denominator - place * base as i128,
                    0
                );
                // The same boundary failure persists for a nonnegative tail:
                // E=base^(i+1), U=(denominator-1)/denominator, and actual digit 0.
                let upper_place = place * base as i128;
                assert_eq!(
                    low_numerator + claimed * place * denominator + upper_place * (denominator - 1),
                    upper_place * denominator
                );
            }
        }
    }
}
