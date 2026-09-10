//! Public all-but-one accumulator arithmetic. No membership-proof protocol.

use std::cell::Cell;

use num_bigint::BigUint;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Stats {
    pub peak_product_bits: u64,
    pub constructed_products: u64,
    pub group_exponentiations: u64,
    pub exponent_bits: u64,
}

#[derive(Debug)]
pub struct Table {
    pub full: BigUint,
    pub without: Vec<BigUint>,
    pub stats: Stats,
}

#[derive(Default)]
struct Tracker {
    live_bits: Cell<u64>,
    stats: Cell<Stats>,
}

struct Product<'a> {
    value: BigUint,
    tracker: &'a Tracker,
}

impl<'a> Product<'a> {
    fn new(value: BigUint, tracker: &'a Tracker) -> Self {
        let live = tracker.live_bits.get() + value.bits();
        tracker.live_bits.set(live);
        let mut stats = tracker.stats.get();
        stats.peak_product_bits = stats.peak_product_bits.max(live);
        stats.constructed_products += 1;
        tracker.stats.set(stats);
        Self { value, tracker }
    }
}

impl Drop for Product<'_> {
    fn drop(&mut self) {
        self.tracker
            .live_bits
            .set(self.tracker.live_bits.get() - self.value.bits());
    }
}

fn power(base: &BigUint, exponent: &Product<'_>, modulus: &BigUint) -> BigUint {
    let mut stats = exponent.tracker.stats.get();
    stats.group_exponentiations += 1;
    stats.exponent_bits += exponent.value.bits();
    exponent.tracker.stats.set(stats);
    base.modpow(&exponent.value, modulus)
}

fn product<'a>(factors: &[BigUint], tracker: &'a Tracker) -> Product<'a> {
    match factors.len() {
        0 => Product::new(BigUint::from(1_u8), tracker),
        1 => Product::new(factors[0].clone(), tracker),
        n => {
            let (left, right) = factors.split_at(n / 2);
            let left = product(left, tracker);
            let right = product(right, tracker);
            Product::new(&left.value * &right.value, tracker)
        }
    }
}

struct Node<'a> {
    product: Product<'a>,
    children: Option<Box<(Node<'a>, Node<'a>)>>,
}

impl<'a> Node<'a> {
    fn build(factors: &[BigUint], tracker: &'a Tracker) -> Self {
        assert!(!factors.is_empty());
        if factors.len() == 1 {
            return Self {
                product: product(factors, tracker),
                children: None,
            };
        }
        let (left, right) = factors.split_at(factors.len() / 2);
        let left = Self::build(left, tracker);
        let right = Self::build(right, tracker);
        Self {
            product: Product::new(&left.product.value * &right.product.value, tracker),
            children: Some(Box::new((left, right))),
        }
    }

    fn visit(&self, outside: BigUint, modulus: &BigUint, output: &mut Vec<BigUint>) {
        if let Some(children) = &self.children {
            let (left, right) = children.as_ref();
            let outside_left = power(&outside, &right.product, modulus);
            let outside_right = power(&outside, &left.product, modulus);
            left.visit(outside_left, modulus, output);
            right.visit(outside_right, modulus, output);
        } else {
            output.push(outside);
        }
    }
}

pub fn retained(factors: &[BigUint], base: &BigUint, modulus: &BigUint) -> Table {
    assert!(modulus > &BigUint::from(1_u8));
    let tracker = Tracker::default();
    let mut without = Vec::with_capacity(factors.len());
    let full = if factors.is_empty() {
        base % modulus
    } else {
        let tree = Node::build(factors, &tracker);
        let full = power(base, &tree.product, modulus);
        tree.visit(base % modulus, modulus, &mut without);
        full
    };
    assert_eq!(tracker.live_bits.get(), 0);
    Table {
        full,
        without,
        stats: tracker.stats.get(),
    }
}

fn visit_recomputed(
    factors: &[BigUint],
    outside: BigUint,
    modulus: &BigUint,
    tracker: &Tracker,
    output: &mut Vec<BigUint>,
) {
    if factors.len() == 1 {
        output.push(outside);
        return;
    }
    let (left, right) = factors.split_at(factors.len() / 2);
    let left_product = product(left, tracker);
    let right_product = product(right, tracker);
    let outside_left = power(&outside, &right_product, modulus);
    let outside_right = power(&outside, &left_product, modulus);
    // Releasing both products before descending bounds their live payload.
    drop(left_product);
    drop(right_product);
    visit_recomputed(left, outside_left, modulus, tracker, output);
    visit_recomputed(right, outside_right, modulus, tracker, output);
}

pub fn recomputed(factors: &[BigUint], base: &BigUint, modulus: &BigUint) -> Table {
    assert!(modulus > &BigUint::from(1_u8));
    let tracker = Tracker::default();
    let mut without = Vec::with_capacity(factors.len());
    let full = if factors.is_empty() {
        base % modulus
    } else {
        let all = product(factors, &tracker);
        let full = power(base, &all, modulus);
        drop(all);
        visit_recomputed(factors, base % modulus, modulus, &tracker, &mut without);
        full
    };
    assert_eq!(tracker.live_bits.get(), 0);
    Table {
        full,
        without,
        stats: tracker.stats.get(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_small_table_matches_independent_complement_products() {
        let mut cases = 0;
        for length in 0..=5_u32 {
            for code in 0..4_u32.pow(length) {
                let mut digits = code;
                let factors: Vec<_> = (0..length)
                    .map(|_| {
                        let result = BigUint::from(digits % 4);
                        digits /= 4;
                        result
                    })
                    .collect();
                for modulus in [8_u32, 17, 35] {
                    for base in [0_u32, 2] {
                        let modulus = BigUint::from(modulus);
                        let base = BigUint::from(base);
                        let stored = retained(&factors, &base, &modulus);
                        let rebuilt = recomputed(&factors, &base, &modulus);
                        let all: BigUint = factors.iter().product();
                        assert_eq!(stored.full, base.modpow(&all, &modulus));
                        assert_eq!(stored.full, rebuilt.full);
                        assert_eq!(stored.without, rebuilt.without);
                        for (index, witness) in stored.without.iter().enumerate() {
                            let others: BigUint = factors
                                .iter()
                                .enumerate()
                                .filter_map(|(i, s)| (i != index).then_some(s))
                                .product();
                            assert_eq!(*witness, base.modpow(&others, &modulus));
                        }
                        let exponentiations = u64::from(length) * 2;
                        let expected = exponentiations.saturating_sub(1);
                        assert_eq!(stored.stats.group_exponentiations, expected);
                        assert_eq!(rebuilt.stats.group_exponentiations, expected);
                        assert_eq!(stored.stats.exponent_bits, rebuilt.stats.exponent_bits);
                        // This counts mathematical integer payload only.
                        let weight: u64 = factors.iter().map(|x| x.bits().max(1)).sum();
                        assert!(rebuilt.stats.peak_product_bits <= 2 * weight);
                        cases += 1;
                    }
                }
            }
        }
        assert_eq!(cases, 8_190);
    }
}
