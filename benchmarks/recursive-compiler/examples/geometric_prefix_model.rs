//! Exhaustive scalar model of group-response interpolation, not cryptography.
#![forbid(unsafe_code)]

const P: u64 = 17;

fn pow(mut base: u64, mut exponent: usize) -> u64 {
    let mut result = 1;
    while exponent > 0 {
        if exponent & 1 != 0 {
            result = result * base % P;
        }
        base = base * base % P;
        exponent >>= 1;
    }
    result
}

fn choices(values: &[u64], count: usize) -> Vec<Vec<u64>> {
    if count == 0 {
        return vec![Vec::new()];
    }
    let mut out = Vec::new();
    for i in 0..values.len() {
        if values.len() - i < count {
            break;
        }
        for mut suffix in choices(&values[i + 1..], count - 1) {
            suffix.insert(0, values[i]);
            out.push(suffix);
        }
    }
    out
}

fn interpolate(rs: &[u64], ws: &[u64]) -> Vec<u64> {
    let mut coefficients = vec![0; rs.len()];
    for (j, r) in rs.iter().enumerate() {
        let mut basis = vec![1];
        let mut denominator = 1;
        for (k, t) in rs.iter().enumerate() {
            if j == k {
                continue;
            }
            denominator = denominator * (r + P - t) % P;
            let mut next = vec![0; basis.len() + 1];
            for (degree, c) in basis.iter().enumerate() {
                next[degree] = (next[degree] + P - c * t % P) % P;
                next[degree + 1] = (next[degree + 1] + c) % P;
            }
            basis = next;
        }
        assert_ne!(denominator, 0);
        for (degree, c) in basis.iter().enumerate() {
            coefficients[degree] =
                (coefficients[degree] + ws[j] * c * pow(denominator, (P - 2) as usize)) % P;
        }
    }
    coefficients
}

fn check() -> (usize, usize, usize) {
    let q = 5;
    let mut equations = 0;
    let mut transcript_sets = 0;
    let mut extracted = 0;
    for tau in 1..P {
        let allowed: Vec<_> = (0..P).filter(|r| *r != tau).collect();
        for m in 1..=3 {
            let sets = choices(&allowed, m);
            for difference in 0..P {
                let response = |r: u64| {
                    difference
                        * (0..m)
                            .map(|i| pow(r, i) * pow(tau, q - 1 - i) % P)
                            .sum::<u64>()
                        % P
                };
                for r in &allowed {
                    let numerator = (pow(tau, q) + P - pow(*r, m) * pow(tau, q - m) % P) % P;
                    assert_eq!(difference * numerator % P, response(*r) * (tau + P - r) % P);
                    equations += 1;
                }
                for rs in &sets {
                    let ws: Vec<_> = rs.iter().map(|r| response(*r)).collect();
                    let ys = interpolate(rs, &ws);
                    for (i, y) in ys.iter().enumerate() {
                        assert_eq!(*y, difference * pow(tau, q - 1 - i) % P);
                        extracted += 1;
                    }
                    transcript_sets += 1;
                }
            }
        }
    }
    assert_eq!(
        (equations, transcript_sets, extracted),
        (13056, 189312, 526592)
    );
    (equations, transcript_sets, extracted)
}

fn main() {
    let (equations, transcript_sets, extracted) = check();
    println!(
        "{}",
        serde_json::json!({"field_prime":P,"q":5,"nonzero_setup_scalars":16,
        "arbitrary_difference_scalars":17,"prefix_lengths":[1,2,3],
        "allowed_challenges_per_setup":16,"geometric_equations":equations,
        "all_distinct_challenge_subsets":transcript_sets,"extracted_coefficients":extracted,
        "all_checks_passed":true,"cryptographic_security_experiment":false})
    );
}

#[cfg(test)]
mod tests {
    #[test]
    fn every_small_field_statement_and_distinct_response_set() {
        super::check();
    }
}
