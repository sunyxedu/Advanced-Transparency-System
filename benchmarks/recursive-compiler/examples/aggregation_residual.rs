//! Exhaustive scalar model over F_17; no cryptographic group or verifier.
#![forbid(unsafe_code)]
use serde_json::json;
use std::collections::BTreeMap;

const P: u64 = 17;
type Poly = Vec<u64>;

fn sub(a: u64, b: u64) -> u64 {
    (a + P - b) % P
}
fn inverse(a: u64) -> u64 {
    assert!(a > 0 && a < P);
    (1..P).find(|b| a * b % P == 1).unwrap()
}
fn trim(mut a: Poly) -> Poly {
    while a.last() == Some(&0) {
        a.pop();
    }
    a
}
fn add_scaled(a: &[u64], b: &[u64], scale: u64) -> Poly {
    let mut out = a.to_vec();
    out.resize(a.len().max(b.len()), 0);
    for (x, y) in out.iter_mut().zip(b) {
        *x = (*x + scale * y) % P;
    }
    trim(out)
}
fn multiply(a: &[u64], b: &[u64]) -> Poly {
    if a.is_empty() || b.is_empty() {
        return vec![];
    }
    let mut out = vec![0; a.len() + b.len() - 1];
    for (i, x) in a.iter().enumerate() {
        for (j, y) in b.iter().enumerate() {
            out[i + j] = (out[i + j] + x * y) % P;
        }
    }
    trim(out)
}
fn evaluate(a: &[u64], t: u64) -> u64 {
    a.iter().rev().fold(0, |acc, x| (acc * t + x) % P)
}
fn quotient(a: &[u64], z: u64) -> Poly {
    let mut remainder = trim(a.to_vec());
    let mut q = vec![0; remainder.len().saturating_sub(1)];
    while remainder.len() > 1 {
        let degree = remainder.len() - 1;
        let leading = remainder[degree];
        q[degree - 1] = leading;
        remainder[degree] = 0;
        remainder[degree - 1] = (remainder[degree - 1] + z * leading) % P;
        remainder = trim(remainder);
    }
    assert!(remainder.is_empty());
    trim(q)
}

fn main() {
    let degree_bound = 2_usize;
    let mut cases = Vec::new();
    let mut identities = 0_u64;
    let mut residuals = 0_u64;
    for (name, points, errors, expected_cancellations) in [
        (
            "same_point_quadratic_cancellation",
            [2, 2, 2],
            [1, 0, 16],
            2,
        ),
        ("two_points_linear_cancellation", [2, 2, 5], [1, 16, 0], 1),
        ("three_distinct_points", [2, 5, 8], [1, 16, 1], 0),
        ("valid_claims", [2, 5, 8], [0, 0, 0], 16),
    ] {
        let polynomials: Vec<Poly> = (0..3).map(|i| vec![i + 2, 3 * i + 1, 2 * i + 3]).collect();
        let values: Vec<_> = polynomials
            .iter()
            .zip(points)
            .zip(errors)
            .map(|((f, z), e)| sub(evaluate(f, z), e))
            .collect();
        let quotients: Vec<_> = polynomials
            .iter()
            .zip(points)
            .map(|(f, z)| {
                let mut numerator = f.clone();
                numerator[0] = sub(numerator[0], evaluate(f, z));
                quotient(&numerator, z)
            })
            .collect();
        let unique: Vec<_> = points
            .into_iter()
            .collect::<std::collections::BTreeSet<_>>()
            .into_iter()
            .collect();
        let vanishing = unique
            .iter()
            .fold(vec![1], |a, z| multiply(&a, &[P - z, 1]));
        let denominators: Vec<_> = points.iter().map(|z| quotient(&vanishing, *z)).collect();
        let test_points: Vec<_> = (0..P).filter(|t| !unique.contains(t)).collect();
        let mut cancellations = 0;
        let mut zero_residuals = 0;
        let mut nonzero_residuals = 0;
        let mut maximum_nonzero_roots = 0;
        for r in 1..P {
            let weights = [1, r, r * r % P];
            let mut buckets = BTreeMap::new();
            let mut qbar = vec![];
            let mut error_polynomial = vec![];
            for i in 0..3 {
                let error = weights[i] * errors[i] % P;
                let bucket = buckets.entry(points[i]).or_insert(0);
                *bucket = (*bucket + error) % P;
                qbar = add_scaled(&qbar, &quotients[i], weights[i]);
                error_polynomial = add_scaled(&error_polynomial, &denominators[i], error);
            }
            let cancelled = buckets.values().all(|x| *x == 0);
            cancellations += usize::from(cancelled);
            assert_eq!(error_polynomial.is_empty(), cancelled);
            // Exhaust every possible degree-at-most-two first-message polynomial.
            for a in 0..P {
                for b in 0..P {
                    for c in 0..P {
                        let d = trim(vec![a, b, c]);
                        let difference = add_scaled(&d, &qbar, P - 1);
                        let residual = add_scaled(
                            &multiply(&vanishing, &difference),
                            &error_polynomial,
                            P - 1,
                        );
                        let identically_zero = residual.is_empty();
                        assert_eq!(identically_zero, cancelled && d == qbar);
                        assert!(residual.len() <= degree_bound + unique.len() + 1);
                        let mut roots = 0;
                        for t in &test_points {
                            let rational = (0..3).fold(0, |acc, i| {
                                let term =
                                    weights[i] * sub(evaluate(&polynomials[i], *t), values[i]) % P
                                        * inverse(sub(*t, points[i]))
                                        % P;
                                (acc + term) % P
                            });
                            let direct =
                                evaluate(&vanishing, *t) * sub(evaluate(&d, *t), rational) % P;
                            let polynomial = evaluate(&residual, *t);
                            assert_eq!(polynomial, direct);
                            roots += usize::from(polynomial == 0);
                            identities += 1;
                        }
                        if identically_zero {
                            assert_eq!(roots, test_points.len());
                            zero_residuals += 1;
                        } else {
                            assert!(roots < residual.len());
                            nonzero_residuals += 1;
                            maximum_nonzero_roots = maximum_nonzero_roots.max(roots);
                        }
                        residuals += 1;
                    }
                }
            }
        }
        assert_eq!(cancellations, expected_cancellations);
        if errors.iter().any(|e| *e != 0) {
            assert!(cancellations <= 2);
        }
        cases.push(
            json!({"name":name,"claims":3,"distinct_points":unique.len(),
            "r_cancellation_events":cancellations,"r_choices":16,
            "zero_residuals":zero_residuals,"nonzero_residuals":nonzero_residuals,
            "maximum_roots_of_nonzero_residual":maximum_nonzero_roots,
            "degree_bound":degree_bound,"coarse_residual_degree_bound":degree_bound+unique.len(),
            "allowed_t_choices":test_points.len()}),
        );
    }
    println!(
        "{}",
        json!({"schema":"ats-aggregation-residual-model-v1","field_prime":P,
        "cases":cases,"residual_polynomials_checked":residuals,
        "rational_polynomial_identities_checked":identities,
        "cryptographic_security_test":false,"performance_benchmark":false})
    );
}
