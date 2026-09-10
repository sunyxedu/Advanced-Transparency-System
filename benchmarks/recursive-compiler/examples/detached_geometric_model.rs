//! Exact root/mapping diagnostic over F17; no cryptographic forger is run.
#![forbid(unsafe_code)]

const P: u64 = 17;
const RAW_SPACE: u64 = 256;
fn pow(mut x: u64, mut n: usize) -> u64 {
    let mut out = 1;
    while n > 0 {
        if n & 1 != 0 {
            out = out * x % P;
        }
        x = x * x % P;
        n >>= 1;
    }
    out
}
fn check() -> serde_json::Value {
    let q = 5;
    let max_atom_count = RAW_SPACE.div_ceil(P);
    let mut mapping = [0_u64; P as usize];
    for raw in 0..RAW_SPACE {
        mapping[(raw % P) as usize] += 1;
    }
    assert_eq!(mapping.iter().copied().max().unwrap(), max_atom_count);
    let mut root_fixtures = 0;
    let mut direct_fixtures = 0;
    let mut raw_evaluations = 0;
    for tau in 1..P {
        for m in 1..=3 {
            for d in 0..P {
                for w in 0..P {
                    let accepted = |r: u64| {
                        r != tau
                            && d * (pow(tau, q) + P - pow(r, m) * pow(tau, q - m) % P) % P
                                == w * (tau + P - r) % P
                    };
                    let roots = (0..P).filter(|r| accepted(*r)).count();
                    let raw_wins = (0..RAW_SPACE).filter(|raw| accepted(raw % P)).count();
                    raw_evaluations += RAW_SPACE as usize;
                    if d == 0 {
                        assert_eq!(roots, if w == 0 { (P - 1) as usize } else { 0 });
                        direct_fixtures += 1;
                    } else if m == 1 {
                        assert_eq!(
                            roots,
                            if w == d * pow(tau, q - 1) % P {
                                (P - 1) as usize
                            } else {
                                0
                            }
                        );
                        direct_fixtures += 1;
                    } else {
                        assert!(roots < m);
                        assert!(raw_wins <= (m - 1) * max_atom_count as usize);
                        root_fixtures += 1;
                    }
                }
            }
        }
    }
    assert_eq!(
        (root_fixtures, direct_fixtures, raw_evaluations),
        (8704, 5168, 3551232)
    );
    serde_json::json!({"field_prime":P,"q":q,"raw_oracle_output_space":RAW_SPACE,
        "max_challenge_preimages":max_atom_count,"challenge_preimage_counts":mapping,
        "root_bound_fixtures":root_fixtures,"direct_case_fixtures":direct_fixtures,
        "raw_output_equation_evaluations":raw_evaluations,"all_checks_passed":true,
        "cryptographic_security_experiment":false,"forking_probability_test":false})
}
fn main() {
    println!("{}", check());
}
#[cfg(test)]
mod tests {
    #[test]
    fn arbitrary_fixed_outputs_respect_root_and_mapping_bounds() {
        super::check();
    }
}
