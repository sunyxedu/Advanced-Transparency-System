//! Exact, small integer checks for docs/LATTICE_RESEARCH.md.
//! These are algebra/cost-model fixtures, not lattice parameters, a commitment
//! scheme, a cryptographic verifier, or an implementation of a cited paper.

const COEFFICIENTS: [[i64; 4]; 3] = [[2, -3, 5, 1], [-4, 2, 1, -5], [3, 1, -2, 4]];

fn recompute(state: &[i64; 4]) -> [i64; 3] {
    COEFFICIENTS.map(|row| row.iter().zip(state).map(|(a, x)| a * x).sum())
}

fn replace(state: &mut [i64; 4], witness: &mut [i64; 3], index: usize, value: i64) {
    let difference = value - state[index];
    for (row, coordinate) in witness.iter_mut().enumerate() {
        *coordinate += COEFFICIENTS[row][index] * difference;
    }
    state[index] = value;
}

#[test]
fn fixed_integer_linear_witnesses_depend_on_state_not_edit_count() {
    let coordinate_bounds = COEFFICIENTS.map(|row| row.iter().map(|v| v.abs()).sum::<i64>());
    for mut encoding in 0..3_u64.pow(4) {
        let target = std::array::from_fn(|_| {
            let value = (encoding % 3) as i64 - 1;
            encoding /= 3;
            value
        });
        let expected = recompute(&target);
        for reverse in [false, true] {
            let mut state = [0; 4];
            let mut witness = [0; 3];
            // Each path makes 256 changes before reaching the same target.
            // Even all-one/all-minus-one states remain inside one fixed bound.
            for cycle in 0..32 {
                for step in 0..4 {
                    let index = if reverse { 3 - step } else { step };
                    let value = if cycle % 2 == 0 { 1 } else { -1 };
                    replace(&mut state, &mut witness, index, value);
                    replace(&mut state, &mut witness, index, target[index]);
                    assert_eq!(witness, recompute(&state));
                    for (coordinate, bound) in witness.iter().zip(coordinate_bounds) {
                        assert!(coordinate.abs() <= bound);
                    }
                }
            }
            assert_eq!(state, target);
            assert_eq!(witness, expected);
        }
    }

    // A residue-class difference is not necessarily the required integer lift.
    // Both changes have the same image modulo q, but only the signed change
    // returns this fixed integer witness to its canonical value.
    let q = 17;
    let column = [2_i64, -4, 3];
    let initial = column;
    let old = 1;
    let new = 0;
    let signed_difference = new - old;
    let exact = std::array::from_fn(|i| initial[i] + signed_difference * column[i]);
    let residue_update = initial.map(|v| v + (q - 1) * v);
    assert_eq!(exact, [0; 3]);
    assert_eq!(residue_update.map(|v| v.rem_euclid(q)), exact);
    assert_ne!(residue_update, exact);
}

fn digits(mut value: i64, base: i64, width: usize) -> Vec<i64> {
    let out = (0..width)
        .map(|_| {
            let digit = value % base;
            value /= base;
            digit
        })
        .collect();
    assert_eq!(value, 0);
    out
}

fn weighted_image(values: &[i64], modulus: i64) -> i64 {
    values
        .iter()
        .enumerate()
        .map(|(j, v)| (j * j + 3 * j + 3) as i64 * v)
        .sum::<i64>()
        .rem_euclid(modulus)
}

#[test]
fn canonical_digit_differences_handle_carries_and_modular_wraps() {
    for modulus in [17_i64, 97, 257] {
        for base in [2_i64, 3, 4, 8] {
            let mut width = 1;
            let mut capacity = base;
            while capacity < modulus {
                width += 1;
                capacity *= base;
            }
            for old in 0..modulus {
                let old_digits = digits(old, base, width);
                for new in 0..modulus {
                    let new_digits = digits(new, base, width);
                    let difference: Vec<_> = new_digits
                        .iter()
                        .zip(&old_digits)
                        .map(|(new, old)| new - old)
                        .collect();
                    assert!(difference.iter().all(|v| v.abs() < base));
                    // Independent reconstruction of the scalar change over Z.
                    let exact_change: i64 = difference
                        .iter()
                        .enumerate()
                        .map(|(j, v)| v * base.pow(j as u32))
                        .sum();
                    assert_eq!(exact_change, new - old);
                    let incremental = (weighted_image(&old_digits, modulus)
                        + weighted_image(&difference, modulus))
                    .rem_euclid(modulus);
                    assert_eq!(incremental, weighted_image(&new_digits, modulus));
                }
            }
        }
    }

    // A digit map is not an additive homomorphism. With these fixed weights,
    // treating a 7 -> 8 carry as addition of the digits of 1 changes the image.
    let old = digits(7, 2, 5);
    let new = digits(8, 2, 5);
    let naive_delta = digits(1, 2, 5);
    assert_ne!(
        (weighted_image(&old, 17) + weighted_image(&naive_delta, 17)).rem_euclid(17),
        weighted_image(&new, 17)
    );
}

#[test]
fn independent_local_quadratic_costs_obey_the_depth_bound() {
    // Enumerate every positive integer composition of each total bit depth.
    // A part a corresponds to arity 2^a, not an empirical PCS proof size.
    for total in 1_u64..=16 {
        let mut minima = vec![u64::MAX; total as usize + 1];
        for cuts in 0..1_u64 << (total - 1) {
            let mut run = 1;
            let mut height = 1;
            let mut cost = 0;
            for gap in 0..total - 1 {
                if cuts & (1 << gap) != 0 {
                    cost += run * run;
                    run = 1;
                    height += 1;
                } else {
                    run += 1;
                }
            }
            cost += run * run;
            assert!(height * cost >= total * total);
            minima[height as usize] = minima[height as usize].min(cost);
        }
        for height in 1..=total {
            let quotient = total / height;
            let remainder = total % height;
            let balanced_cost =
                (height - remainder) * quotient * quotient + remainder * (quotient + 1).pow(2);
            assert_eq!(minima[height as usize], balanced_cost);
        }
    }
}
