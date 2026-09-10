//! Offline historical proof scheduling over the pinned Cauchyproofs library.
//! This adapts prior art; it is not an online log or a new proof protocol.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};

use ark_bls12_381::{Fr, G1Projective as G1};
use ark_ff::Zero;
use buvc_rs::vc_context::VcContext;

#[derive(Clone, Copy)]
pub enum Event {
    Update { position: usize, delta: Fr },
    Query { position: usize, id: usize },
}

#[derive(Default, Debug)]
pub struct Work {
    pub batch_calls: usize,
    pub batch_output_positions: usize,
    pub batch_update_positions: usize,
    pub applied_query_deltas: usize,
    pub scalar_update_calls: usize,
}

fn query_count(context: &VcContext, events: &[Event]) -> usize {
    let mut ids = BTreeSet::new();
    for event in events {
        match *event {
            Event::Update { position, .. } => assert!(position < context.n),
            Event::Query { position, id } => {
                assert!(position < context.n);
                assert!(ids.insert(id), "each query needs its own output id");
            }
        }
    }
    assert!(ids.iter().copied().eq(0..ids.len()));
    ids.len()
}

/// Start at the public all-zero vector and apply every preceding update to each
/// requested proof. Future queries are supplied as input, as in the batched mode.
pub fn replay(context: &VcContext, events: &[Event]) -> (Vec<G1>, Work) {
    let mut out = vec![G1::zero(); query_count(context, events)];
    let mut updates = Vec::new();
    let mut work = Work::default();
    for event in events {
        match *event {
            Event::Update { position, delta } => updates.push((position, delta)),
            Event::Query { position, id } => {
                for &(source, delta) in &updates {
                    out[id] = context.update_witness(position, out[id], source, delta);
                    work.scalar_update_calls += 1;
                }
            }
        }
    }
    (out, work)
}

/// Add exactly the contribution of left-half updates to right-half queries.
/// Aggregating repeated update positions and deduplicating query positions lets
/// the upstream polynomial routines operate on distinct interpolation points.
fn cross(context: &VcContext, left: &[Event], right: &[Event], out: &mut [G1], work: &mut Work) {
    let mut updates = BTreeMap::<usize, Fr>::new();
    for event in left {
        if let Event::Update { position, delta } = *event {
            *updates.entry(position).or_default() += delta;
        }
    }
    updates.retain(|_, delta| !delta.is_zero());
    if updates.is_empty() {
        return;
    }
    let positions: BTreeSet<_> = right
        .iter()
        .filter_map(|event| match *event {
            Event::Query { position, .. } => Some(position),
            Event::Update { .. } => None,
        })
        .collect();
    if positions.is_empty() {
        return;
    }
    let alpha: Vec<_> = positions.into_iter().collect();
    let (beta, values): (Vec<_>, Vec<_>) = updates.into_iter().unzip();
    let changes =
        context.update_witnesses_batch(&alpha, &vec![G1::zero(); alpha.len()], &beta, &values);
    assert_eq!(changes.len(), alpha.len());
    work.batch_calls += 1;
    work.batch_output_positions += alpha.len();
    work.batch_update_positions += beta.len();
    for event in right {
        if let Event::Query { position, id } = *event {
            let index = alpha.binary_search(&position).expect("collected position");
            out[id] += changes[index];
            work.applied_query_deltas += 1;
        }
    }
}

fn divide(context: &VcContext, events: &[Event], out: &mut [G1], work: &mut Work) {
    if events.len() < 2
        || !events.iter().any(|e| matches!(e, Event::Query { .. }))
        || !events.iter().any(|e| matches!(e, Event::Update { .. }))
    {
        return;
    }
    let (left, right) = events.split_at(events.len() / 2);
    cross(context, left, right, out, work);
    divide(context, left, out, work);
    divide(context, right, out, work);
}

/// All query positions, versions, and updates must be present before this runs.
pub fn batched(context: &VcContext, events: &[Event]) -> (Vec<G1>, Work) {
    let mut out = vec![G1::zero(); query_count(context, events)];
    let mut work = Work::default();
    divide(context, events, &mut out, &mut work);
    (out, work)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ark_ff::One;
    use ark_poly::{EvaluationDomain, Radix2EvaluationDomain};
    use buvc_rs::vc_parameter::VcParameter;
    use rand::{SeedableRng, rngs::StdRng};

    #[test]
    fn histories_match_independent_polynomial_division() {
        let mut rng = StdRng::seed_from_u64(91);
        let (_, parameters) = VcParameter::new(3, &mut rng);
        let context = VcContext::new(&parameters, 3);
        let domain = Radix2EvaluationDomain::<Fr>::new(8).unwrap();
        // Replacements, repeated positions, cancellation, zero updates, repeated
        // queries, empty history, and queries at the changed position.
        let updates = [
            (0, Fr::from(7_u64)),
            (3, Fr::from(4_u64)),
            (0, -Fr::from(7_u64)),
            (7, Fr::from(2_u64)),
            (3, Fr::zero()),
            (3, -Fr::from(4_u64)),
            (7, -Fr::from(2_u64)),
            (1, Fr::one()),
        ];
        let mut events = Vec::new();
        let mut expected = Vec::new();
        let mut values = vec![Fr::zero(); 8];
        for version in 0..=updates.len() {
            if version > 0 {
                let (position, delta) = updates[version - 1];
                events.push(Event::Update { position, delta });
                values[position] += delta;
            }
            let coefficients = domain.ifft(&values);
            let commitment: G1 = coefficients
                .iter()
                .zip(&parameters.gs1)
                .map(|(a, g)| *g * a)
                .sum();
            for position in (0..8).chain([0, 7, 3]) {
                let point = domain.element(position);
                let mut carry = *coefficients.last().unwrap();
                let mut quotient = vec![Fr::zero(); 7];
                for degree in (1..8).rev() {
                    quotient[degree - 1] = carry;
                    carry = coefficients[degree - 1] + point * carry;
                }
                assert_eq!(carry, values[position]);
                let proof: G1 = quotient
                    .iter()
                    .zip(&parameters.gs1)
                    .map(|(a, g)| *g * a)
                    .sum();
                assert!(context.verify(&parameters, commitment, position, carry, proof));
                events.push(Event::Query {
                    position,
                    id: expected.len(),
                });
                expected.push(proof);
            }
        }
        assert_eq!(expected.len(), 99);
        assert_eq!(replay(&context, &events).0, expected);
        assert_eq!(batched(&context, &events).0, expected);
        assert!(batched(&context, &[]).0.is_empty());
    }
}
