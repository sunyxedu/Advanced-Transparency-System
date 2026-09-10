//! Polynomial conformance model for rational-function prefix relations.
//! This is not a cryptographic protocol or a performance benchmark.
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
    p
}

fn add(a: &[Fr], b: &[Fr], scale: Fr) -> Poly {
    let mut out = vec![Fr::zero(); a.len().max(b.len())];
    for (x, y) in out.iter_mut().zip(a) {
        *x += y;
    }
    for (x, y) in out.iter_mut().zip(b) {
        *x += *y * scale;
    }
    trim(out)
}

fn mul(a: &[Fr], b: &[Fr]) -> Poly {
    let mut out = vec![Fr::zero(); a.len() + b.len() - 1];
    for (i, x) in a.iter().enumerate() {
        for (j, y) in b.iter().enumerate() {
            out[i + j] += *x * y;
        }
    }
    trim(out)
}

fn div_rem(a: &[Fr], b: &[Fr]) -> (Poly, Poly) {
    assert!(!b.last().unwrap().is_zero());
    let mut remainder = a.to_vec();
    let mut quotient = vec![Fr::zero(); a.len().saturating_sub(b.len() - 1).max(1)];
    let leading_inverse = b.last().unwrap().inverse().unwrap();
    for degree in (b.len() - 1..a.len()).rev() {
        let shift = degree + 1 - b.len();
        let coefficient = remainder[degree] * leading_inverse;
        quotient[shift] = coefficient;
        for (j, value) in b.iter().enumerate() {
            remainder[shift + j] -= coefficient * value;
        }
    }
    (trim(quotient), trim(remainder))
}

fn eval(p: &[Fr], x: Fr) -> Fr {
    p.iter().rev().fold(Fr::zero(), |acc, y| acc * x + y)
}

struct Basis {
    points: Vec<Fr>,
    z: Poly,
    numerators: Vec<Poly>,
    lagrange: Vec<Poly>,
    derivative: Poly,
}

impl Basis {
    fn new(points: Vec<Fr>) -> Self {
        let z = points
            .iter()
            .fold(vec![Fr::one()], |p, h| mul(&p, &[-*h, Fr::one()]));
        let derivative: Poly = z
            .iter()
            .enumerate()
            .skip(1)
            .map(|(i, x)| *x * Fr::from(i as u64))
            .collect();
        let mut numerators = Vec::new();
        let mut lagrange = Vec::new();
        for h in &points {
            let (b, rem) = div_rem(&z, &[-*h, Fr::one()]);
            assert!(rem.iter().all(Zero::is_zero));
            let d = eval(&b, *h);
            assert!(!d.is_zero(), "the public points must be distinct");
            assert_eq!(d, eval(&derivative, *h));
            let inverse = d.inverse().unwrap();
            lagrange.push(b.iter().map(|x| *x * inverse).collect());
            numerators.push(b);
        }
        Self {
            points,
            z,
            numerators,
            lagrange,
            derivative,
        }
    }

    fn encode(&self, v: &[Fr], normalized: bool) -> Poly {
        let basis = if normalized {
            &self.lagrange
        } else {
            &self.numerators
        };
        assert_eq!(v.len(), basis.len());
        v.iter()
            .zip(basis)
            .fold(vec![Fr::zero()], |p, (x, b)| add(&p, b, *x))
    }

    // Deliberately direct scalar Cauchy multiplication, independent of division.
    fn cauchy(&self, v: &[Fr]) -> Vec<Fr> {
        self.points
            .iter()
            .enumerate()
            .map(|(i, hi)| {
                self.points
                    .iter()
                    .enumerate()
                    .filter(|(j, _)| i != *j)
                    .map(|(j, hj)| v[j] / (*hi - hj))
                    .sum()
            })
            .collect()
    }
}

#[derive(Default)]
struct Counts {
    cases: usize,
    valid: usize,
    invalid: usize,
    naive_accepts_without_padding: usize,
    dense_future_coefficients: usize,
    fft_basis_vectors: usize,
}

fn inspect_fft(b: &Basis, counts: &mut Counts) {
    let n = b.points.len();
    let domain = Radix2EvaluationDomain::<Fr>::new(n).unwrap();
    assert_eq!(b.points, domain.elements().collect::<Vec<_>>());
    let n_field = Fr::from(n as u64);
    let mut kernel = vec![Fr::zero(); n];
    for (d, h) in b.points.iter().enumerate().skip(1) {
        kernel[d] = *h / (n_field * (Fr::one() - h));
    }
    let reversed: Vec<_> = (0..n).map(|d| kernel[(n - d) % n]).collect();
    let spectrum = domain.fft(&reversed);
    for j in 0..n {
        let mut unit = vec![Fr::zero(); n];
        unit[j] = Fr::one();
        let mut transformed = domain.fft(&unit);
        for (x, y) in transformed.iter_mut().zip(&spectrum) {
            *x *= y;
        }
        let convolution = domain.ifft(&transformed);
        let result: Vec<_> = (0..n)
            .map(|i| (Fr::one() - unit[i] + n_field * convolution[i]) / b.points[i])
            .collect();
        assert_eq!(result, b.cauchy(&unit));
        counts.fft_basis_vectors += 1;
    }
}

fn inspect_case(b: &Basis, old: &[Fr], new: &[Fr], m: usize, counts: &mut Counts) {
    let n = b.points.len();
    let mask: Vec<_> = (0..n).map(|i| Fr::from(u64::from(i < m))).collect();
    let ones = vec![Fr::one(); n];
    let old_p = b.encode(old, false);
    let new_p = b.encode(new, false);
    let mask_p = b.encode(&mask, false);
    assert_eq!(b.encode(&ones, false), b.derivative);

    let numerator = add(
        &mul(&new_p, &mask_p),
        &mul(&old_p, &b.derivative),
        -Fr::one(),
    );
    let (quotient, remainder) = div_rem(&numerator, &b.z);
    let expected = old
        .iter()
        .zip(new)
        .enumerate()
        .all(|(i, (a, c))| *a == if i < m { *c } else { Fr::zero() });
    assert_eq!(remainder.iter().all(Zero::is_zero), expected);

    let ordinary = add(
        &mul(&b.encode(new, true), &b.encode(&mask, true)),
        &b.encode(old, true),
        -Fr::one(),
    );
    let (_, ordinary_rem) = div_rem(&ordinary, &b.z);
    let (_, scaled_rem) = div_rem(&mul(&mul(&b.derivative, &b.derivative), &ordinary), &b.z);
    assert_eq!(remainder, scaled_rem);
    assert_eq!(ordinary_rem.iter().all(Zero::is_zero), expected);

    let t_mask = b.cauchy(&mask);
    let t_new = b.cauchy(new);
    let t_old = b.cauchy(old);
    let t_ones = b.cauchy(&ones);
    let residues: Vec<_> = (0..n)
        .map(|i| new[i] * t_mask[i] + mask[i] * t_new[i] - old[i] * t_ones[i] - t_old[i])
        .collect();
    let simple = b.encode(&residues, false);
    // Public products U_i=K_i*(R_N-K_i) remove the dense old-vector term.
    // Their scalar numerators are computed by independent polynomial division.
    let new_residues: Vec<_> = (0..n)
        .map(|i| new[i] * t_mask[i] + mask[i] * t_new[i])
        .collect();
    let mut with_public_products = b.encode(&new_residues, false);
    for (i, old_value) in old.iter().enumerate() {
        let (u, rem) = div_rem(
            &mul(
                &b.numerators[i],
                &add(&b.derivative, &b.numerators[i], -Fr::one()),
            ),
            &b.z,
        );
        assert!(rem.iter().all(Zero::is_zero));
        with_public_products = add(&with_public_products, &u, -*old_value);
    }
    assert_eq!(with_public_products, simple);
    let mut reconstructed = mul(&b.z, &simple);
    for i in 0..n {
        reconstructed = add(
            &reconstructed,
            &mul(&b.numerators[i], &b.numerators[i]),
            new[i] * mask[i] - old[i],
        );
    }
    assert_eq!(numerator, reconstructed);
    if expected {
        assert_eq!(quotient, simple);
        counts.valid += 1;
    } else {
        counts.invalid += 1;
    }
    let naive_num = mul(&add(&new_p, &old_p, -Fr::one()), &mask_p);
    let (_, naive_rem) = div_rem(&naive_num, &b.z);
    let naive_expected = old[..m] == new[..m];
    assert_eq!(naive_rem.iter().all(Zero::is_zero), naive_expected);
    if naive_expected && !expected {
        counts.naive_accepts_without_padding += 1;
    }
    counts.cases += 1;
}

fn run() -> serde_json::Value {
    let mut counts = Counts::default();
    let mut domains = 0;
    let mut rng = StdRng::seed_from_u64(2000);
    for n in [4, 8, 16] {
        for layout in 0..3 {
            let mut points: Vec<_> = if layout == 2 {
                (0..n)
                    .map(|i| Fr::from((i * i + 3 * i + 7) as u64))
                    .collect()
            } else {
                Radix2EvaluationDomain::<Fr>::new(n)
                    .unwrap()
                    .elements()
                    .collect()
            };
            if layout == 1 {
                let copy = points.clone();
                for (i, p) in points.iter_mut().enumerate() {
                    *p = copy[i.reverse_bits() >> (usize::BITS - n.trailing_zeros())];
                }
            }
            let b = Basis::new(points);
            if layout == 0 {
                inspect_fft(&b, &mut counts);
            }
            if n == 4 {
                for a in 0_u64..16 {
                    for c in 0_u64..16 {
                        let old: Vec<_> = (0..n).map(|i| Fr::from((a >> i) & 1)).collect();
                        let new: Vec<_> = (0..n).map(|i| Fr::from((c >> i) & 1)).collect();
                        for m in 0..=n {
                            inspect_case(&b, &old, &new, m, &mut counts);
                        }
                    }
                }
            }
            for _ in 0..4 {
                let mut sample = || {
                    (0..n)
                        .map(|_| {
                            let mut bytes = [0_u8; 32];
                            rng.fill_bytes(&mut bytes);
                            Fr::from_le_bytes_mod_order(&bytes)
                        })
                        .collect::<Vec<_>>()
                };
                let values = sample();
                let arbitrary_old = sample();
                for m in 0..=n {
                    inspect_case(&b, &arbitrary_old, &values, m, &mut counts);
                    for endpoint in m..=n {
                        let old: Vec<_> = values
                            .iter()
                            .enumerate()
                            .map(|(i, x)| if i < m { *x } else { Fr::zero() })
                            .collect();
                        let new: Vec<_> = values
                            .iter()
                            .enumerate()
                            .map(|(i, x)| if i < endpoint { *x } else { Fr::zero() })
                            .collect();
                        inspect_case(&b, &old, &new, m, &mut counts);
                    }
                }
            }
            // With old=e_0, new=e_0+e_1, m=1, every future residue is nonzero.
            let mut old = vec![Fr::zero(); n];
            old[0] = Fr::one();
            let t_old = b.cauchy(&old);
            for (i, x) in t_old.iter().enumerate().skip(2) {
                assert_eq!(-*x, -Fr::one() / (b.points[i] - b.points[0]));
                assert!(!x.is_zero());
                counts.dense_future_coefficients += 1;
            }
            domains += 1;
        }
    }
    json!({"schema":"ats-rational-prefix-model-v1", "seed":2000,
        "domains":domains, "cases":counts.cases, "valid":counts.valid,
        "invalid":counts.invalid, "naive_accepts_without_padding":counts.naive_accepts_without_padding,
        "dense_future_coefficients":counts.dense_future_coefficients,
        "fft_basis_vectors":counts.fft_basis_vectors,
        "cryptographic_protocol":false, "performance_benchmark":false})
}

fn main() {
    println!("{}", run());
}
