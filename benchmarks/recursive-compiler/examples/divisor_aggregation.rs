//! Higher-degree cached aggregation identities and span ranks over F_17.
#![forbid(unsafe_code)]
use serde_json::json;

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

fn prefix(m: usize) -> Poly {
    (0..m).fold(vec![1], |a, j| multiply(&a, &[sub(0, j as u64), 1]))
}
fn rank(mut rows: Vec<Poly>, width: usize) -> usize {
    for row in &mut rows {
        row.resize(width, 0);
    }
    let mut pivot = 0;
    for column in 0..width {
        let Some(found) = (pivot..rows.len()).find(|i| rows[*i][column] != 0) else {
            continue;
        };
        rows.swap(pivot, found);
        let factor = inverse(rows[pivot][column]);
        for entry in &mut rows[pivot] {
            *entry = *entry * factor % P;
        }
        let normalized = rows[pivot].clone();
        for (i, row) in rows.iter_mut().enumerate() {
            if i != pivot {
                let factor = row[column];
                for (a, b) in row.iter_mut().zip(&normalized) {
                    *a = sub(*a, factor * b % P);
                }
            }
        }
        pivot += 1;
    }
    pivot
}
fn divided_difference(z: &[u64], t: u64) -> Poly {
    let mut shifted = z.to_vec();
    shifted[0] = sub(shifted[0], evaluate(z, t));
    quotient(&shifted, t)
}

fn main() {
    let mut rank_cases = Vec::new();
    let mut honest_identities = 0_u64;
    for m in [1_usize, 2, 3, 5, 8] {
        for family in 0..3 {
            let z = match family {
                0 => prefix(m),
                1 => {
                    let mut z = vec![0; m + 1];
                    z[0] = P - 1;
                    z[m] = 1;
                    z
                }
                _ => {
                    let mut z: Poly = (0..m).map(|j| ((j * j + 3 * j + 2) as u64) % P).collect();
                    z.push(1);
                    z
                }
            };
            let allowed: Vec<_> = (0..P).filter(|t| evaluate(&z, *t) != 0).collect();
            let h: Vec<_> = allowed.iter().map(|t| divided_difference(&z, *t)).collect();
            assert!(allowed.len() >= m);
            assert_eq!(rank(h.clone(), m), m);
            for code in 0..64_usize {
                let degree = code % 5;
                let mut q: Poly = (0..=degree)
                    .map(|j| ((code * 7 + j * j + 3 * j + 1) as u64) % P)
                    .collect();
                q[degree] = (code % 16 + 1) as u64;
                let f = multiply(&q, &z);
                for (t, h) in allowed.iter().zip(&h) {
                    // Honest k=1 first message d=q. The scalar test constructs Pi in two ways.
                    let inv = inverse(evaluate(&z, *t));
                    let numerator = add_scaled(&add_scaled(&[], &f, inv), &q, P - 1);
                    let direct = quotient(&numerator, *t);
                    let shifted_cache = add_scaled(&[], &multiply(&q, h), inv);
                    assert_eq!(direct, shifted_cache);
                    assert_eq!(multiply(&direct, &[sub(0, *t), 1]), numerator);
                    assert!(h.len() == m); // Monic Z implies deg h=m-1 for every t.
                    honest_identities += 1;
                }
            }
            rank_cases.push(json!({"divisor_degree":m,"family":family,
                "allowed_points":allowed.len(),"divided_difference_span_rank":m}));
        }
    }
    let mut residual_cases = Vec::new();
    let mut identities = 0_u64;
    let mut residuals = 0_u64;
    for family in 0..4 {
        let degrees = if family == 0 { [3, 3, 3] } else { [1, 2, 3] };
        let divisors: Vec<_> = degrees.iter().map(|m| prefix(*m)).collect();
        let a = prefix(3);
        // All divisors divide A. Build A/Z without polynomial long division.
        let complements: Vec<_> = degrees
            .iter()
            .map(|m| (*m..3).fold(vec![1], |acc, j| multiply(&acc, &[sub(0, j as u64), 1])))
            .collect();
        let remainders: Vec<Poly> = match family {
            0 => vec![vec![1], vec![], vec![P - 1]],
            1 => vec![
                vec![1],
                vec![],
                add_scaled(&[], &multiply(&[P - 1, 1], &[P - 2, 1]), P - 1),
            ],
            2 => vec![vec![1], vec![2, 3], vec![4, 5, 6]],
            _ => vec![vec![], vec![], vec![]],
        };
        let qs: Vec<Poly> = (0..3).map(|i| vec![i + 2, 3 * i + 1, 2 * i + 3]).collect();
        let fs: Vec<_> = (0..3)
            .map(|i| add_scaled(&multiply(&qs[i], &divisors[i]), &remainders[i], 1))
            .collect();
        let mut cancellations = 0;
        let mut zeros = 0;
        let mut max_roots = 0;
        for r in 1..P {
            let weights = [1, r, r * r % P];
            let mut error = vec![];
            let mut qbar = vec![];
            for i in 0..3 {
                error = add_scaled(
                    &error,
                    &multiply(&remainders[i], &complements[i]),
                    weights[i],
                );
                qbar = add_scaled(&qbar, &qs[i], weights[i]);
            }
            assert!(error.len() <= 3);
            let cancelled = error.is_empty();
            cancellations += usize::from(cancelled);
            // Exhaust degree-at-most-two D representations, a subset of the degree-five key bound.
            for code in 0..P.pow(3) {
                let d = trim(vec![code % P, (code / P) % P, (code / (P * P)) % P]);
                let residual =
                    add_scaled(&multiply(&a, &add_scaled(&d, &qbar, P - 1)), &error, P - 1);
                assert_eq!(residual.is_empty(), cancelled && d == qbar);
                let mut roots = 0;
                for t in 3..P {
                    let rational = (0..3).fold(0, |sum, i| {
                        (sum + weights[i] * evaluate(&fs[i], t) % P
                            * inverse(evaluate(&divisors[i], t)))
                            % P
                    });
                    assert_eq!(
                        evaluate(&residual, t),
                        evaluate(&a, t) * sub(evaluate(&d, t), rational) % P
                    );
                    roots += usize::from(evaluate(&residual, t) == 0);
                    identities += 1;
                }
                if residual.is_empty() {
                    zeros += 1;
                } else {
                    assert!(roots < residual.len());
                    max_roots = max_roots.max(roots);
                }
                residuals += 1;
            }
        }
        if family < 3 {
            assert!(cancellations <= 2);
        } else {
            assert_eq!(cancellations, 16);
        }
        if family < 2 {
            assert_eq!(cancellations, 2);
        }
        residual_cases.push(json!({"family":family,"divisor_degrees":degrees,
            "r_cancellations":cancellations,"zero_residuals":zeros,"maximum_nonzero_roots":max_roots}));
    }
    println!(
        "{}",
        json!({"schema":"ats-divisor-aggregation-model-v1","field_prime":P,
        "rank_cases":rank_cases,"honest_quotient_identities":honest_identities,
        "residual_cases":residual_cases,"residual_polynomials":residuals,
        "rational_polynomial_identities":identities,
        "cryptographic_security_test":false,"performance_benchmark":false})
    );
}
