//! Exact polynomial diagnostics for historical projector composition.
//! No group setup, untrusted proof interface or cryptographic benchmark.
#![forbid(unsafe_code)]
use ark_bls12_381::Fr;
use ark_ff::{Field, One, PrimeField, Zero};
use ark_poly::{EvaluationDomain, Radix2EvaluationDomain};
use rand::{RngCore, SeedableRng, rngs::StdRng};
use serde_json::json;

type Poly = Vec<Fr>;

fn trim(mut p: Poly) -> Poly {
    while p.len() > 1 && p.last().unwrap().is_zero() {
        p.pop();
    }
    if p.is_empty() {
        p.push(Fr::zero());
    }
    p
}

fn plus(a: &[Fr], b: &[Fr], sign: Fr) -> Poly {
    let mut result = vec![Fr::zero(); a.len().max(b.len())];
    for (out, value) in result.iter_mut().zip(a) {
        *out += value;
    }
    for (out, value) in result.iter_mut().zip(b) {
        *out += *value * sign;
    }
    trim(result)
}

fn multiply(a: &[Fr], b: &[Fr]) -> Poly {
    let mut result = vec![Fr::zero(); a.len() + b.len() - 1];
    for (i, x) in a.iter().enumerate() {
        for (j, y) in b.iter().enumerate() {
            result[i + j] += *x * y;
        }
    }
    trim(result)
}

fn exact_quotient(mut p: Poly, n: usize) -> Poly {
    let mut q = vec![Fr::zero(); p.len().saturating_sub(n).max(1)];
    for k in (n..p.len()).rev() {
        let value = p[k];
        q[k - n] = value;
        p[k - n] += value;
        p[k] = Fr::zero();
    }
    assert!(p.iter().all(Zero::is_zero));
    trim(q)
}

fn rank(columns: &[&[Fr]], rows: usize) -> usize {
    let mut matrix = vec![vec![Fr::zero(); columns.len()]; rows];
    for (j, column) in columns.iter().enumerate() {
        for (i, value) in column.iter().enumerate() {
            matrix[i][j] = *value;
        }
    }
    let mut pivot_row = 0;
    for column in 0..columns.len() {
        let Some(found) = (pivot_row..rows).find(|&i| !matrix[i][column].is_zero()) else {
            continue;
        };
        matrix.swap(found, pivot_row);
        let inverse = matrix[pivot_row][column].inverse().unwrap();
        for value in &mut matrix[pivot_row][column..] {
            *value *= inverse;
        }
        let pivot = matrix[pivot_row].clone();
        for (i, row) in matrix.iter_mut().enumerate() {
            if i == pivot_row {
                continue;
            }
            let scale = row[column];
            for (value, p) in row[column..].iter_mut().zip(&pivot[column..]) {
                *value -= scale * p;
            }
        }
        pivot_row += 1;
    }
    pivot_row
}

fn inspect(n: usize, bit_reversed: bool, exhaustive: bool) -> serde_json::Value {
    let domain = Radix2EvaluationDomain::<Fr>::new(n).unwrap();
    let permutation: Vec<_> = (0..n)
        .map(|i| {
            if bit_reversed {
                i.reverse_bits() >> (usize::BITS - n.trailing_zeros())
            } else {
                i
            }
        })
        .collect();
    let mut masks = Vec::new();
    for m in 0..=n {
        let mut values = vec![Fr::zero(); n];
        for &i in &permutation[..m] {
            values[i] = Fr::one();
        }
        masks.push(trim(domain.ifft(&values)));
    }
    let mut z = vec![Fr::zero(); n + 1];
    z[0] = -Fr::one();
    z[n] = Fr::one();
    let mut mask_quotients = vec![vec![vec![Fr::zero()]; n + 1]; n + 1];
    let mut rank_checks = 0;
    for l in 1..n {
        for m in l + 1..n {
            mask_quotients[l][m] = exact_quotient(
                plus(&multiply(&masks[l], &masks[m]), &masks[l], -Fr::one()),
                n,
            );
            assert_eq!(rank(&[&masks[m], &z], n + 1), 2);
            assert_eq!(rank(&[&masks[l], &masks[m], &z], n + 1), 3);
            rank_checks += 1;
        }
    }
    let histories = if exhaustive { 1_usize << n } else { 4 };
    let mut rng = StdRng::seed_from_u64(1800 + n as u64);
    let mut composition_checks = 0;
    let mut pointwise_mask_checks = 0;
    let mut direct_prefix_checks = 0;
    for encoding in 0..histories {
        let values: Vec<_> = (0..n)
            .map(|i| {
                if exhaustive {
                    Fr::from(((encoding >> i) & 1) as u64)
                } else {
                    let mut bytes = [0_u8; 32];
                    rng.fill_bytes(&mut bytes);
                    Fr::from_le_bytes_mod_order(&bytes)
                }
            })
            .collect();
        let mut polynomials = Vec::new();
        for version in 0..=n {
            let mut natural = vec![Fr::zero(); n];
            for i in 0..version {
                natural[permutation[i]] = values[i];
            }
            polynomials.push(trim(domain.ifft(&natural)));
        }
        // This cubic-size table is a small diagnostic fixture, not a server archive.
        let mut quotients = vec![vec![vec![Fr::zero()]; n + 1]; n + 1];
        for endpoint in 0..=n {
            for m in 0..=endpoint {
                quotients[m][endpoint] = exact_quotient(
                    plus(
                        &multiply(&polynomials[endpoint], &masks[m]),
                        &polynomials[m],
                        -Fr::one(),
                    ),
                    n,
                );
                assert!(quotients[m][endpoint].len() < n);
                direct_prefix_checks += 1;
            }
        }
        for l in 1..n {
            for m in l + 1..n {
                for endpoint in m + 1..=n {
                    let multiplied = multiply(&masks[l], &quotients[m][endpoint]);
                    let correction = multiply(&polynomials[endpoint], &mask_quotients[l][m]);
                    let composed = plus(
                        &plus(&multiplied, &quotients[l][m], Fr::one()),
                        &correction,
                        -Fr::one(),
                    );
                    assert_eq!(composed, quotients[l][endpoint]);
                    composition_checks += 1;
                }
            }
        }
    }
    // Independent value-domain check of the strict-mask separation used in the proof.
    for l in 1..n {
        let evaluated_l = domain.fft(&masks[l]);
        for mask_m in masks.iter().take(n).skip(l + 1) {
            let evaluated_m = domain.fft(mask_m);
            assert_eq!(
                (evaluated_l[permutation[0]], evaluated_m[permutation[0]]),
                (Fr::one(), Fr::one())
            );
            assert_eq!(
                (evaluated_l[permutation[l]], evaluated_m[permutation[l]]),
                (Fr::zero(), Fr::one())
            );
            pointwise_mask_checks += 1;
        }
    }
    json!({"capacity":n,"bit_reversed":bit_reversed,"histories":histories,"exhaustive_binary":exhaustive,
        "rank_checks":rank_checks,"pointwise_mask_checks":pointwise_mask_checks,
        "composition_checks":composition_checks,"direct_prefix_checks":direct_prefix_checks,"all_match":true})
}

fn main() {
    let mut rows = Vec::new();
    for n in [4, 8, 16, 32] {
        for bit_reversed in [false, true] {
            rows.push(inspect(n, bit_reversed, n <= 8));
        }
    }
    println!(
        "{}",
        json!({"schema":"ats-projector-composition-diagnostic-v1","rows":rows,
        "scope":"Exact polynomial identities and a rank obstruction to record-independent scalar-linear proof recombination. No claim against data-dependent algorithms or other proof primitives. Uses scalar fields only, no setup secret, group prover, production verifier or performance comparison."})
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn exhaustive_small_composition_and_rank_separation() {
        for bit_reversed in [false, true] {
            let result = inspect(4, bit_reversed, true);
            assert_eq!(result["composition_checks"], 64);
            assert_eq!(result["rank_checks"], 3);
            assert_eq!(result["direct_prefix_checks"], 240);
        }
    }
}
