//! Exact symbolic cache coverage, not a cryptographic or performance benchmark.
#![forbid(unsafe_code)]

use ark_bls12_381::Fr;
use ark_ff::PrimeField;
use serde_json::json;
use std::cmp::Ordering;

const P: u64 = 7;
type Poly = Vec<u64>;

fn inverse(a: u64) -> u64 {
    assert!(a > 0 && a < P);
    (1..P).find(|b| a * b % P == 1).unwrap()
}

fn evaluate(a: &[u64], x: u64) -> u64 {
    a.iter().rev().fold(0, |acc, c| (acc * x + c) % P)
}

fn multiply(a: &[u64], b: &[u64]) -> Poly {
    let mut result = vec![0; a.len() + b.len() - 1];
    for (i, x) in a.iter().enumerate() {
        for (j, y) in b.iter().enumerate() {
            result[i + j] = (result[i + j] + x * y) % P;
        }
    }
    result
}

// Synthetic division of Z(X)-Z(t). The constant subtraction affects only
// the remainder, so the quotient recurrence starts with Z itself.
fn target(z: &[u64], q: &[u64], t: u64) -> Poly {
    let value = evaluate(z, t);
    assert_ne!(value, 0);
    let m = z.len() - 1;
    let mut h = vec![0; m];
    h[m - 1] = z[m];
    for j in (1..m).rev() {
        h[j - 1] = (z[j] + t * h[j]) % P;
    }
    let scale = inverse(value);
    for coefficient in &mut h {
        *coefficient = *coefficient * scale % P;
    }
    multiply(q, &h)
}

fn rank(mut rows: Vec<Poly>) -> usize {
    let width = rows.iter().map(Vec::len).max().unwrap_or(0);
    for row in &mut rows {
        row.resize(width, 0);
    }
    let mut pivot = 0;
    for column in 0..width {
        let Some(found) = (pivot..rows.len()).find(|i| rows[*i][column] != 0) else {
            continue;
        };
        rows.swap(pivot, found);
        let scale = inverse(rows[pivot][column]);
        for value in &mut rows[pivot] {
            *value = *value * scale % P;
        }
        let normalized = rows[pivot].clone();
        for (i, row) in rows.iter_mut().enumerate() {
            if i != pivot {
                let factor = row[column];
                for (value, base) in row.iter_mut().zip(&normalized) {
                    *value = (*value + P - factor * base % P) % P;
                }
            }
        }
        pivot += 1;
    }
    pivot
}

fn coefficients(mut code: u64, width: usize) -> Poly {
    (0..width)
        .map(|_| {
            let digit = code % P;
            code /= P;
            digit
        })
        .collect()
}

fn independence_screen() -> serde_json::Value {
    let mut polynomials = 0_u64;
    let mut fixtures = 0_u64;
    let mut queries = 0_u64;
    let mut subsets = 0_u64;
    let mut identity_checks = 0_u64;
    for m in 1..=4_usize {
        for code in 0..P.pow(m as u32) {
            let mut z = coefficients(code, m);
            z.push(1);
            polynomials += 1;
            for q in [vec![1], vec![2, 0, 1]] {
                let mut values = Vec::new();
                for t in 0..P {
                    let zt = evaluate(&z, t);
                    if zt == 0 {
                        continue;
                    }
                    let value = target(&z, &q, t);
                    // Check the defining polynomial identity independently.
                    let lhs: Poly = multiply(&value, &[(P - t) % P, 1])
                        .into_iter()
                        .map(|x| x * zt % P)
                        .collect();
                    let mut shifted = z.clone();
                    shifted[0] = (shifted[0] + P - zt) % P;
                    assert_eq!(lhs, multiply(&q, &shifted));
                    identity_checks += 1;
                    values.push(value);
                }
                fixtures += 1;
                queries += values.len() as u64;
                for mask in 1_u64..(1_u64 << values.len()) {
                    let size = mask.count_ones() as usize;
                    if size > m {
                        continue;
                    }
                    let selected: Vec<_> = values
                        .iter()
                        .enumerate()
                        .filter(|(i, _)| mask & (1 << i) != 0)
                        .map(|(_, value)| value.clone())
                        .collect();
                    assert_eq!(rank(selected), size);
                    subsets += 1;
                }
            }
        }
    }
    json!({
        "field": P, "all_monic_degrees": [1, 2, 3, 4],
        "quotients": [[1], [2, 0, 1]], "monic_polynomials": polynomials,
        "fixtures": fixtures, "valid_challenge_evaluations": queries,
        "defining_polynomial_identities": identity_checks,
        "independent_nonempty_subsets": subsets
    })
}

fn covered(cache: &[Poly], queries: &[Poly]) -> usize {
    let dimension = rank(cache.to_vec());
    queries
        .iter()
        .filter(|value| {
            let mut rows = cache.to_vec();
            rows.push((*value).clone());
            rank(rows) == dimension
        })
        .count()
}

fn subspace_screen() -> serde_json::Value {
    // X^3-2 has no roots in F_7. Use a nonconstant multiplier as well.
    let z = vec![5, 0, 0, 1];
    let q = vec![2, 0, 1];
    let queries: Vec<_> = (0..P).map(|t| target(&z, &q, t)).collect();
    assert_eq!(rank(queries.clone()), 3);
    let mut cache = Vec::new();
    for code in 1..P.pow(3) {
        let point = coefficients(code, 3);
        if point.iter().find(|x| **x != 0) == Some(&1) {
            cache.push(multiply(&q, &point));
        }
    }
    let projective_points = cache.len();
    assert_eq!(projective_points, 57);
    // Include directions outside the q * degree-below-three target span.
    cache.extend([vec![1], vec![0, 1]]);
    let mut single_max = 0;
    let mut pair_max = 0;
    let mut pair_checks = 0;
    for i in 0..cache.len() {
        let count = covered(&[cache[i].clone()], &queries);
        assert!(count <= 1);
        single_max = single_max.max(count);
        for j in 0..i {
            let count = covered(&[cache[i].clone(), cache[j].clone()], &queries);
            assert!(count <= 2);
            pair_max = pair_max.max(count);
            pair_checks += 1;
        }
    }
    // Full target lookup is a rank-three, ONE-input evaluator. This is the
    // deliberate control against inferring per-query work from rank alone.
    for query in &queries {
        assert_eq!(covered(std::slice::from_ref(query), &queries), 1);
    }
    let mut sampled_subsets = 0;
    let mut sampled_covered = 0;
    for i in 0..queries.len() {
        for j in 0..i {
            let count = covered(&[queries[i].clone(), queries[j].clone()], &queries);
            assert_eq!(count, 2);
            sampled_subsets += 1;
            sampled_covered += count;
        }
    }
    // Each target belongs to exactly six sampled pairs of the seven slots.
    assert_eq!(sampled_subsets, 21);
    assert_eq!(sampled_covered, queries.len() * (queries.len() - 1));
    json!({
        "monic": z, "quotient": q, "challenge_count": queries.len(),
        "target_rank": 3, "projective_cache_directions": projective_points,
        "additional_outside_directions": 2,
        "single_subspaces_checked": cache.len(), "single_max_covered": single_max,
        "pair_subspaces_checked": pair_checks, "pair_max_covered": pair_max,
        "full_target_lookup_cells": queries.len(), "lookup_inputs_per_query": 1,
        "sampling_subsets": sampled_subsets, "sampling_coverage_sum": sampled_covered
    })
}

// Small exact nonnegative-integer helper for binomial inequalities. No floats
// determine the reported bound. Each operation has a u64 operand.
#[derive(Clone, Debug, Eq, PartialEq)]
struct Natural(Vec<u64>);

impl Natural {
    fn word(value: u64) -> Self {
        Self(vec![value])
    }

    fn normalize(&mut self) {
        while self.0.len() > 1 && self.0.last() == Some(&0) {
            self.0.pop();
        }
    }

    fn multiply(&mut self, value: u64) {
        let mut carry = 0_u128;
        for limb in &mut self.0 {
            let product = u128::from(*limb) * u128::from(value) + carry;
            *limb = product as u64;
            carry = product >> 64;
        }
        if carry != 0 {
            self.0.push(carry as u64);
        }
        self.normalize();
    }

    fn divide_exact(&mut self, value: u64) {
        assert_ne!(value, 0);
        let mut remainder = 0_u128;
        for limb in self.0.iter_mut().rev() {
            let numerator = (remainder << 64) | u128::from(*limb);
            *limb = (numerator / u128::from(value)) as u64;
            remainder = numerator % u128::from(value);
        }
        assert_eq!(remainder, 0);
        self.normalize();
    }

    fn subtract_word(&mut self, value: u64) {
        let (low, mut borrow) = self.0[0].overflowing_sub(value);
        self.0[0] = low;
        for limb in self.0.iter_mut().skip(1) {
            if !borrow {
                break;
            }
            let (next, next_borrow) = limb.overflowing_sub(1);
            *limb = next;
            borrow = next_borrow;
        }
        assert!(!borrow);
        self.normalize();
    }

    fn compare(&self, other: &Self) -> Ordering {
        self.0
            .len()
            .cmp(&other.0.len())
            .then_with(|| self.0.iter().rev().cmp(other.0.iter().rev()))
    }

    fn hex(&self) -> String {
        let mut words = self.0.iter().rev();
        let mut result = format!("0x{:x}", words.next().unwrap());
        for word in words {
            result.push_str(&format!("{word:016x}"));
        }
        result
    }
}

fn binomial(n: u64, k: u64) -> Natural {
    assert!(k <= n);
    let mut value = Natural::word(1);
    for i in 1..=k.min(n - k) {
        value.multiply(n - i + 1);
        value.divide_exact(i);
    }
    value
}

fn inequality_sides(k: &Natural, m: u64, cells: u64, reads: u64) -> (Natural, Natural) {
    assert!(0 < reads && reads < m && cells >= m - 1);
    let mut left = k.clone();
    for i in 1..=reads {
        left.multiply(m - i);
        left.divide_exact(i);
    }
    let mut right = binomial(cells, reads);
    right.multiply(m - 1);
    (left, right)
}

fn minimum_not_excluded(k: &Natural, m: u64, cells: u64) -> u64 {
    assert!(m >= 2 && cells >= m);
    for reads in 1..m {
        let (left, right) = inequality_sides(k, m, cells, reads);
        if left.compare(&right) != Ordering::Greater {
            return reads;
        }
    }
    m
}

fn concrete_bounds() -> Vec<serde_json::Value> {
    let mut rows = Vec::new();
    for m in [15_u64, 63, 255, 1023] {
        for exponent in 1..=3_u32 {
            let cells = m.pow(exponent);
            let mut challenges = Natural(Fr::MODULUS.0.to_vec());
            challenges.subtract_word(m);
            let lower = minimum_not_excluded(&challenges, m, cells);
            let (left, right) = inequality_sides(&challenges, m, cells, lower - 1);
            assert_eq!(left.compare(&right), Ordering::Greater);
            let passing_sides = if lower < m {
                let (next_left, next_right) = inequality_sides(&challenges, m, cells, lower);
                assert_ne!(next_left.compare(&next_right), Ordering::Greater);
                Some(json!({"left_hex": next_left.hex(), "right_hex": next_right.hex()}))
            } else {
                None
            };
            rows.push(json!({
                "degree_m": m, "cells_s": cells, "cell_exponent": exponent,
                "challenge_count_hex": challenges.hex(),
                "necessary_worst_case_input_count": lower,
                "last_excluded_input_count": lower - 1,
                "last_excluded_left_hex": left.hex(),
                "last_excluded_right_hex": right.hex(),
                "first_not_excluded_sides": passing_sides,
                "is_construction_or_achievability_claim": false
            }));
        }
    }
    rows
}

fn main() {
    println!(
        "{}",
        serde_json::to_string_pretty(&json!({
            "kind": "exact symbolic linear cache coverage; no cryptographic benchmark",
            "independence": independence_screen(),
            "subspaces": subspace_screen(),
            "concrete_field_modulus_hex": Natural(Fr::MODULUS.0.to_vec()).hex(),
            "concrete_bounds": concrete_bounds()
        }))
        .unwrap()
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_integer_arithmetic_and_binomials() {
        for n in 1..=30_u64 {
            let mut sum = 0;
            for k in 0..=n {
                let value = binomial(n, k);
                assert_eq!(value.0.len(), 1);
                assert_eq!(value, binomial(n, n - k));
                sum += value.0[0];
            }
            assert_eq!(sum, 1 << n);
        }
        let mut large = Natural(vec![0, 0, 1]);
        large.subtract_word(1);
        assert_eq!(large, Natural(vec![u64::MAX, u64::MAX]));
        let saved = large.clone();
        large.multiply(u64::MAX);
        large.divide_exact(u64::MAX);
        assert_eq!(large, saved);
        assert_eq!(minimum_not_excluded(&Natural::word(7), 3, 7), 1);
        assert_eq!(minimum_not_excluded(&Natural::word(7), 3, 3), 3);
    }

    #[test]
    fn rank_is_not_query_input_count_and_zero_is_excluded() {
        let result = subspace_screen();
        assert_eq!(result["target_rank"], 3);
        assert_eq!(result["lookup_inputs_per_query"], 1);
        let zero = target(&[5, 0, 0, 1], &[0], 1);
        assert_eq!(rank(vec![zero]), 0);
    }
}
