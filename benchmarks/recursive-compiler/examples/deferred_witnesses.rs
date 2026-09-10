//! One pending linear update per node. Research fixture, not a log backend.
#![forbid(unsafe_code)]

use ark_bls12_381::{Bls12_381, Fr, G1Affine, G1Projective, G2Affine, G2Projective};
use ark_ec::{pairing::Pairing, AdditiveGroup, AffineRepr, CurveGroup, VariableBaseMSM};
use ark_ff::{Field, UniformRand, Zero};
use rand::{rngs::StdRng, SeedableRng};
use serde_json::json;
use std::{hint::black_box, time::Instant};

fn multiply_linear(f: &[Fr], x: Fr) -> Vec<Fr> {
    let mut out = vec![Fr::ZERO; f.len() + 1];
    for (i, value) in f.iter().enumerate() {
        out[i] -= x * value;
        out[i + 1] += value;
    }
    out
}

fn evaluate(f: &[Fr], x: Fr) -> Fr {
    f.iter().rev().fold(Fr::ZERO, |a, b| a * x + b)
}

fn divide(f: &[Fr], x: Fr) -> (Vec<Fr>, Fr) {
    assert!(f.len() >= 2);
    let mut q = vec![Fr::ZERO; f.len() - 1];
    q[f.len() - 2] = f[f.len() - 1];
    for i in (1..f.len() - 1).rev() {
        q[i - 1] = f[i] + x * q[i];
    }
    let remainder = f[0] + x * q[0];
    (q, remainder)
}

fn commit(powers: &[G1Affine], f: &[Fr]) -> G1Affine {
    G1Projective::msm_unchecked(&powers[..f.len()], f).into_affine()
}

struct Parameters {
    width: usize,
    powers: Vec<G1Affine>,
    basis_polynomials: Vec<Vec<Fr>>,
    basis: Vec<G1Affine>,
    ordinary_updates: Vec<Vec<G1Affine>>,
    prefix_updates: Vec<Vec<G1Affine>>,
    g2: G2Affine,
    tau_g2: G2Affine,
    divisors: Vec<G2Affine>,
}

impl Parameters {
    fn fixture(width: usize, rng: &mut StdRng) -> Self {
        assert!(width >= 2);
        // Public seed reveals tau. This fixture is unsuitable for deployment.
        let tau = loop {
            let x = Fr::rand(&mut *rng);
            if (0..width).all(|i| x != Fr::from(i as u64)) {
                break x;
            }
        };
        let mut scalar = Fr::ONE;
        let mut powers = Vec::new();
        let mut second = Vec::new();
        for _ in 0..width {
            powers.push((G1Affine::generator() * scalar).into_affine());
            second.push((G2Affine::generator() * scalar).into_affine());
            scalar *= tau;
        }
        // All subsequent derivation uses public polynomial coefficients/powers.
        let mut z = vec![Fr::ONE];
        let mut divisors = Vec::new();
        for i in 0..width {
            divisors.push(G2Projective::msm_unchecked(&second[..z.len()], &z).into_affine());
            z = multiply_linear(&z, Fr::from(i as u64));
        }
        let mut basis_polynomials = Vec::new();
        let mut basis = Vec::new();
        let mut derivatives = Vec::new();
        let mut diagonal = Vec::new();
        let mut prefix_updates = Vec::new();
        for j in 0..width {
            let x = Fr::from(j as u64);
            let (mut f, remainder) = divide(&z, x);
            assert!(remainder.is_zero());
            let derivative = evaluate(&f, x);
            let scale = derivative.inverse().unwrap();
            for coefficient in &mut f {
                *coefficient *= scale;
            }
            derivatives.push(derivative);
            basis.push(commit(&powers, &f));
            let mut shifted = f.clone();
            shifted[0] -= Fr::ONE;
            let (diagonal_f, remainder) = divide(&shifted, x);
            assert!(remainder.is_zero());
            diagonal.push(commit(&powers, &diagonal_f));
            let mut row = Vec::new();
            let mut q = f.clone();
            for m in 1..=j {
                let (next, remainder) = divide(&q, Fr::from((m - 1) as u64));
                assert!(remainder.is_zero());
                q = next;
                row.push(commit(&powers, &q));
            }
            prefix_updates.push(row);
            basis_polynomials.push(f);
        }
        let ordinary_updates = (0..width)
            .map(|j| {
                (0..width)
                    .map(|i| {
                        if i == j {
                            diagonal[i]
                        } else {
                            ((basis[j].into_group() - basis[i] * (derivatives[i] / derivatives[j]))
                                * (Fr::from(j as u64) - Fr::from(i as u64)).inverse().unwrap())
                            .into_affine()
                        }
                    })
                    .collect()
            })
            .collect();
        Self {
            width,
            powers,
            basis_polynomials,
            basis,
            ordinary_updates,
            prefix_updates,
            g2: second[0],
            tau_g2: second[1],
            divisors,
        }
    }
}

#[derive(Clone, Copy)]
struct Pending {
    value: Fr,
    cursor: usize,
}

struct Node {
    commitments: Vec<G1Affine>,
    ordinary: Vec<Vec<G1Affine>>,
    prefix: Vec<Vec<G1Affine>>,
    working: Vec<G1Affine>,
    pending: Option<Pending>,
}

impl Node {
    fn new() -> Self {
        Self {
            commitments: vec![G1Affine::zero()],
            ordinary: vec![Vec::new()],
            prefix: vec![Vec::new()],
            working: Vec::new(),
            pending: None,
        }
    }

    fn len(&self) -> usize {
        self.commitments.len() - 1
    }

    fn publish(&mut self, p: &Parameters, value: Fr) -> Result<(), &'static str> {
        if self.pending.is_some() {
            return Err("previous row has not met its service deadline");
        }
        let j = self.len();
        if j == p.width {
            return Err("node is full");
        }
        self.commitments
            .push((self.commitments[j].into_group() + p.basis[j] * value).into_affine());
        // Reserve without filling the new rows with B dummy group elements.
        // Allocator/outer-Vec resizing latency is not a worst-case RAM guarantee.
        self.ordinary.push(Vec::with_capacity(j + 1));
        self.prefix.push(Vec::with_capacity(j));
        self.pending = Some(Pending { value, cursor: 0 });
        Ok(())
    }

    fn previous_prefix(&self, m: usize) -> G1Affine {
        let n = self.len();
        if m == n - 1 {
            G1Affine::zero()
        } else {
            self.prefix[n - 1][m - 1]
        }
    }

    fn service(&mut self, p: &Parameters) -> usize {
        let Some(Pending { value, cursor: i }) = self.pending else {
            return 0;
        };
        let n = self.len();
        let old = self.working.get(i).copied().unwrap_or_else(G1Affine::zero);
        let updated = (old.into_group() + p.ordinary_updates[n - 1][i] * value).into_affine();
        if i < self.working.len() {
            self.working[i] = updated;
        } else {
            assert_eq!(i, self.working.len());
            self.working.push(updated);
        }
        if i < n {
            self.ordinary[n].push(updated);
        }
        let mut multiplications = 1;
        if 0 < i && i < n {
            let updated = (self.previous_prefix(i).into_group()
                + p.prefix_updates[n - 1][i - 1] * value)
                .into_affine();
            self.prefix[n].push(updated);
            multiplications += 1;
        }
        if i + 1 == p.width {
            self.pending = None;
            assert_eq!(self.ordinary[n].len(), n);
            assert_eq!(self.prefix[n].len(), n - 1);
            if n == p.width {
                self.working = Vec::new();
            }
        } else {
            self.pending.as_mut().unwrap().cursor += 1;
        }
        multiplications
    }

    fn finish_batched(&mut self, p: &Parameters) {
        let Pending { value, cursor } = self.pending.unwrap();
        assert_eq!(cursor, 0);
        let n = self.len();
        let mut row = Vec::with_capacity(p.width + n - 1);
        for i in 0..p.width {
            let old = self.working.get(i).copied().unwrap_or_else(G1Affine::zero);
            row.push(old.into_group() + p.ordinary_updates[n - 1][i] * value);
        }
        for m in 1..n {
            row.push(self.previous_prefix(m).into_group() + p.prefix_updates[n - 1][m - 1] * value);
        }
        let mut normalized = G1Projective::normalize_batch(&row);
        self.prefix[n] = normalized.split_off(p.width);
        self.ordinary[n] = normalized[..n].to_vec();
        self.working = if n < p.width { normalized } else { Vec::new() };
        self.pending = None;
    }

    fn opening(&self, p: &Parameters, n: usize, i: usize) -> Result<G1Affine, &'static str> {
        if n > self.len() || i >= n {
            return Err("unavailable occupied historical position");
        }
        if let Some(point) = self.ordinary[n].get(i) {
            return Ok(*point);
        }
        assert_eq!(n, self.len());
        let pending = self.pending.unwrap();
        assert!(i >= pending.cursor);
        let old = self.working.get(i).copied().unwrap_or_else(G1Affine::zero);
        Ok((old.into_group() + p.ordinary_updates[n - 1][i] * pending.value).into_affine())
    }

    fn quotient(&self, p: &Parameters, m: usize, n: usize) -> Result<G1Affine, &'static str> {
        if m > n || n > self.len() {
            return Err("unavailable historical prefix");
        }
        if m == n {
            return Ok(G1Affine::zero());
        }
        if m == 0 {
            return Ok(self.commitments[n]);
        }
        if let Some(point) = self.prefix[n].get(m - 1) {
            return Ok(*point);
        }
        assert_eq!(n, self.len());
        let pending = self.pending.unwrap();
        assert!(m >= pending.cursor);
        Ok(
            (self.previous_prefix(m).into_group() + p.prefix_updates[n - 1][m - 1] * pending.value)
                .into_affine(),
        )
    }

    fn points(&self) -> usize {
        self.commitments.len()
            + self.ordinary.iter().map(Vec::len).sum::<usize>()
            + self.prefix.iter().map(Vec::len).sum::<usize>()
            + self.working.len()
    }
}

fn assert_pairings(p: &Parameters, node: &Node, values: &[Fr]) {
    let n = node.len();
    let i = n - 1;
    let witness = node.opening(p, n, i).unwrap();
    assert!(Bls12_381::multi_pairing(
        [
            (node.commitments[n].into_group() - G1Affine::generator() * values[i]).into_affine(),
            (-witness.into_group()).into_affine(),
        ],
        [
            p.g2,
            (p.tau_g2.into_group() - p.g2 * Fr::from(i as u64)).into_affine()
        ],
    )
    .is_zero());
    if n > 1 {
        let m = n - 1;
        let witness = node.quotient(p, m, n).unwrap();
        assert!(Bls12_381::multi_pairing(
            [
                (node.commitments[n].into_group() - node.commitments[m]).into_affine(),
                (-witness.into_group()).into_affine()
            ],
            [p.g2, p.divisors[m]],
        )
        .is_zero());
    }
}

fn run(width: usize, rng: &mut StdRng) -> serde_json::Value {
    let start = Instant::now();
    let p = Parameters::fixture(width, rng);
    let setup_ns = start.elapsed().as_nanos() as u64;
    let values: Vec<_> = (0..width).map(|_| Fr::rand(&mut *rng)).collect();
    let mut eager = Node::new();
    let mut deferred = Node::new();
    let mut eager_ns = Vec::new();
    let mut deferred_tick_ns = Vec::new();
    let mut pending_query_ns = Vec::new();
    let mut ready_query_ns = Vec::new();
    let mut equal_queries = 0;
    let mut service_multiplications = 0;
    let mut coefficients = vec![Fr::ZERO; width];
    for (j, value) in values.iter().enumerate() {
        let n = j + 1;
        let start = Instant::now();
        eager.publish(&p, *value).unwrap();
        eager.finish_batched(&p);
        eager_ns.push(start.elapsed().as_nanos() as u64);

        let start = Instant::now();
        deferred.publish(&p, *value).unwrap();
        let publication_ns = start.elapsed().as_nanos() as u64;
        assert_eq!(deferred.commitments, eager.commitments);
        // Query before any background service, including the final full node.
        let start = Instant::now();
        let pending_opening = black_box(deferred.opening(&p, n, j).unwrap());
        let pending_prefix = black_box(deferred.quotient(&p, n / 2, n).unwrap());
        pending_query_ns.push(start.elapsed().as_nanos() as u64);
        let start = Instant::now();
        let ready_opening = black_box(eager.opening(&p, n, j).unwrap());
        let ready_prefix = black_box(eager.quotient(&p, n / 2, n).unwrap());
        ready_query_ns.push(start.elapsed().as_nanos() as u64);
        assert_eq!(pending_opening, ready_opening);
        assert_eq!(pending_prefix, ready_prefix);
        for (coefficient, basis) in coefficients.iter_mut().zip(&p.basis_polynomials[j]) {
            *coefficient += value * basis;
        }
        assert_eq!(deferred.commitments[n], commit(&p.powers, &coefficients));
        let (q, remainder) = divide(&coefficients, Fr::from(j as u64));
        assert_eq!(remainder, *value);
        assert_eq!(pending_opening, commit(&p.powers, &q));
        equal_queries += 2;
        assert_pairings(&p, &deferred, &values);

        for column in 0..width {
            let start = Instant::now();
            let multiplications = deferred.service(&p);
            let elapsed = start.elapsed().as_nanos() as u64;
            assert!(multiplications <= 2);
            service_multiplications += multiplications;
            deferred_tick_ns.push(elapsed + if column == 0 { publication_ns } else { 0 });
            if column == width / 2 {
                for i in [0, j] {
                    assert_eq!(
                        deferred.opening(&p, n, i).unwrap(),
                        eager.opening(&p, n, i).unwrap()
                    );
                    equal_queries += 1;
                }
                assert_eq!(
                    deferred.quotient(&p, n / 2, n).unwrap(),
                    eager.quotient(&p, n / 2, n).unwrap()
                );
                equal_queries += 1;
            }
        }
        assert!(deferred.pending.is_none());
        assert_eq!(deferred.ordinary, eager.ordinary);
        assert_eq!(deferred.prefix, eager.prefix);
        assert_eq!(deferred.working, eager.working);
    }
    assert_eq!(deferred.points(), width * width + width + 1);
    json!({
        "width": width, "setup_ns": setup_ns,
        "eager_append_ns": eager_ns, "deferred_nonidle_tick_ns": deferred_tick_ns,
        "pending_two_query_ns": pending_query_ns, "ready_two_query_ns": ready_query_ns,
        "equal_query_results": equal_queries, "ordinary_pairing_checks": width,
        "prefix_pairing_checks": width - 1, "complete_rows_compared": width,
        "dense_commitment_checks": width, "dense_opening_checks": width,
        "service_point_multiplications": service_multiplications,
        "immediate_commitment_multiplications": width,
        "final_cached_points_per_node": deferred.points(),
        "public_ordinary_update_points": width * width,
        "public_prefix_update_points": width * (width - 1) / 2,
        "control_polynomial_scalars": width * width,
        "control_current_polynomial_scalars": width,
        "node_period_used_for_deadline_analysis": width * width,
        "idle_ticks_timed": false, "full_forest_or_SOTA_benchmark": false
    })
}

fn main() {
    let seed: u64 = std::env::args()
        .nth(1)
        .expect("public fixture seed")
        .parse()
        .unwrap();
    let mut rng = StdRng::seed_from_u64(seed);
    let widths = if seed % 2 == 0 { [16, 64] } else { [64, 16] };
    let results: Vec<_> = widths
        .into_iter()
        .map(|width| run(width, &mut rng))
        .collect();
    println!(
        "{}",
        serde_json::to_string_pretty(&json!({"seed": seed, "results": results})).unwrap()
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_small_history_at_every_service_phase_matches_coefficients() {
        let p = Parameters::fixture(4, &mut StdRng::seed_from_u64(2500));
        let mut checked = 0;
        for mask in 0..16 {
            let mut node = Node::new();
            let mut polynomials = vec![vec![Fr::ZERO; 4]];
            for j in 0..4 {
                let value = Fr::from((mask >> j & 1) as u64);
                node.publish(&p, value).unwrap();
                let mut f = polynomials[j].clone();
                for (coefficient, basis) in f.iter_mut().zip(&p.basis_polynomials[j]) {
                    *coefficient += value * basis;
                }
                polynomials.push(f);
                for phase in 0..=4 {
                    for n in 1..=node.len() {
                        assert_eq!(node.commitments[n], commit(&p.powers, &polynomials[n]));
                        for i in 0..n {
                            let (q, _) = divide(&polynomials[n], Fr::from(i as u64));
                            assert_eq!(node.opening(&p, n, i).unwrap(), commit(&p.powers, &q));
                            checked += 1;
                        }
                        for m in 0..n {
                            let mut q: Vec<_> = polynomials[n]
                                .iter()
                                .zip(&polynomials[m])
                                .map(|(a, b)| *a - *b)
                                .collect();
                            for i in 0..m {
                                let (next, remainder) = divide(&q, Fr::from(i as u64));
                                assert!(remainder.is_zero());
                                q = next;
                            }
                            assert_eq!(node.quotient(&p, m, n).unwrap(), commit(&p.powers, &q));
                            checked += 1;
                        }
                    }
                    if phase < 4 {
                        node.service(&p);
                    }
                }
            }
        }
        assert_eq!(checked, 3200);
    }

    #[test]
    fn stopping_preserves_queries_and_a_second_pending_update_is_rejected() {
        let p = Parameters::fixture(4, &mut StdRng::seed_from_u64(2501));
        let mut node = Node::new();
        assert!(node.opening(&p, 0, 0).is_err());
        node.publish(&p, Fr::ONE).unwrap();
        let before = node.commitments.clone();
        assert!(node.publish(&p, Fr::ONE).is_err());
        assert_eq!(node.commitments, before);
        for _ in 0..3 {
            assert_pairings(&p, &node, &[Fr::ONE]);
        }
        assert_eq!(node.pending.unwrap().cursor, 0);
        assert!(node.opening(&p, 1, 1).is_err());
        assert!(node.quotient(&p, 2, 1).is_err());
        node.finish_batched(&p);
        for _ in 1..4 {
            node.publish(&p, Fr::ONE).unwrap();
            node.finish_batched(&p);
        }
        assert!(node.publish(&p, Fr::ONE).is_err());
        assert_eq!(node.service(&p), 0);
    }
}
