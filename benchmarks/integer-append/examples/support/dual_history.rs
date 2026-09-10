//! Dual-number arithmetic for the prior-art Catalano--Fiore commitment family.
//! This module does not implement a knowledge argument or secure setup.

use num_bigint::BigUint;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Pair {
    pub product: BigUint,
    pub derivative: BigUint,
}

impl Pair {
    pub fn identity() -> Self {
        Self {
            product: BigUint::from(1_u8),
            derivative: BigUint::from(0_u8),
        }
    }

    pub fn combine(&self, other: &Self) -> Self {
        Self {
            product: &self.product * &other.product,
            derivative: &self.derivative * &other.product + &self.product * &other.derivative,
        }
    }

    pub fn bits(&self) -> u64 {
        self.product.bits() + self.derivative.bits()
    }
}

pub fn balanced(items: &[Pair]) -> Pair {
    match items.len() {
        0 => Pair::identity(),
        1 => items[0].clone(),
        n => balanced(&items[..n / 2]).combine(&balanced(&items[n / 2..])),
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Digest {
    pub universe: BigUint,
    pub commitment: BigUint,
}

impl Digest {
    pub fn empty(base: &BigUint, modulus: &BigUint) -> Self {
        Self {
            universe: base % modulus,
            commitment: BigUint::from(1_u8),
        }
    }

    pub fn append(&self, item: &Pair, modulus: &BigUint) -> Self {
        Self {
            universe: self.universe.modpow(&item.product, modulus),
            commitment: (self.commitment.modpow(&item.product, modulus)
                * self.universe.modpow(&item.derivative, modulus))
                % modulus,
        }
    }
}

pub fn encode(pair: &Pair, base: &BigUint, modulus: &BigUint) -> Digest {
    Digest {
        universe: base.modpow(&pair.product, modulus),
        commitment: base.modpow(&pair.derivative, modulus),
    }
}

/// Honest append transport. When pair describes a whole suffix, its exponents
/// can be long; this is not a succinct proof or constant-time merge.
pub fn transport(digest: &Digest, pair: &Pair, modulus: &BigUint) -> Digest {
    digest.append(pair, modulus)
}

/// Only the algebraic point equations. Callers must establish the parameter
/// distribution, correct universe, distinct prime index encoding and ranges.
pub fn point_equations(digest: &Digest, item: &Pair, omitted: &Digest, modulus: &BigUint) -> bool {
    omitted.universe.modpow(&item.product, modulus) == digest.universe
        && (omitted.commitment.modpow(&item.product, modulus)
            * omitted.universe.modpow(&item.derivative, modulus))
            % modulus
            == digest.commitment
}

pub struct Query {
    pub pair: Pair,
    pub cover_nodes: usize,
}

/// Fixed-capacity archive of completed dyadic integer summaries. Each append
/// creates a leaf and its completed ancestors; incomplete ancestors stay None.
pub struct RangeIndex {
    capacity: usize,
    len: usize,
    nodes: Vec<Option<Pair>>,
    payload_bits: u64,
}

impl RangeIndex {
    pub fn new(capacity: usize) -> Self {
        assert!(capacity.is_power_of_two());
        Self {
            capacity,
            len: 0,
            nodes: vec![None; capacity * 2],
            payload_bits: 0,
        }
    }

    pub fn append(&mut self, item: Pair) {
        assert!(self.len < self.capacity);
        let mut position = self.capacity + self.len;
        self.payload_bits += item.bits();
        self.nodes[position] = Some(item);
        self.len += 1;
        while position > 1 && position % 2 == 1 {
            let pair = self.nodes[position - 1]
                .as_ref()
                .unwrap()
                .combine(self.nodes[position].as_ref().unwrap());
            position /= 2;
            self.payload_bits += pair.bits();
            assert!(self.nodes[position].is_none());
            self.nodes[position] = Some(pair);
        }
    }

    pub fn payload_bits(&self) -> u64 {
        self.payload_bits
    }

    pub fn query(&self, start: usize, end: usize) -> Query {
        assert!(start <= end && end <= self.len);
        let (mut left, mut right) = (start + self.capacity, end + self.capacity);
        let mut a = Pair::identity();
        let mut b = Pair::identity();
        let mut count = 0;
        while left < right {
            if left % 2 == 1 {
                a = a.combine(self.nodes[left].as_ref().unwrap());
                count += 1;
                left += 1;
            }
            if right % 2 == 1 {
                right -= 1;
                b = self.nodes[right].as_ref().unwrap().combine(&b);
                count += 1;
            }
            left /= 2;
            right /= 2;
        }
        Query {
            pair: a.combine(&b),
            cover_nodes: count,
        }
    }

    pub fn omitted(&self, version: usize, position: usize) -> Query {
        assert!(position < version);
        let left = self.query(0, position);
        let right = self.query(position + 1, version);
        Query {
            pair: left.pair.combine(&right.pair),
            cover_nodes: left.cover_nodes + right.cover_nodes,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn direct(items: &[Pair]) -> Pair {
        let product: BigUint = items.iter().map(|x| &x.product).product();
        let mut derivative = BigUint::from(0_u8);
        for (i, item) in items.iter().enumerate() {
            let others: BigUint = items
                .iter()
                .enumerate()
                .filter_map(|(j, x)| (i != j).then_some(&x.product))
                .product();
            derivative += &item.derivative * others;
        }
        Pair {
            product,
            derivative,
        }
    }

    #[test]
    fn every_small_history_range_and_transported_opening_matches_cofactors() {
        let mut histories = 0;
        let mut points = 0;
        let mut prefix_pairs = 0;
        let mut transported_points = 0;
        let primes = [5_u32, 7, 11, 13];
        for length in 0..=4_u32 {
            for code in 0..4_u32.pow(length) {
                let mut digits = code;
                let items: Vec<_> = primes[..length as usize]
                    .iter()
                    .map(|&p| {
                        let derivative = BigUint::from(digits % 4);
                        digits /= 4;
                        Pair {
                            product: BigUint::from(p),
                            derivative,
                        }
                    })
                    .collect();
                let mut index = RangeIndex::new(4);
                for item in &items {
                    index.append(item.clone());
                }
                for start in 0..=items.len() {
                    for end in start..=items.len() {
                        assert_eq!(index.query(start, end).pair, direct(&items[start..end]));
                    }
                }
                assert_eq!(balanced(&items), direct(&items));
                for modulus in [35_u32, 101, 257] {
                    let modulus = BigUint::from(modulus);
                    let base = BigUint::from(2_u8);
                    let mut roots = vec![Digest::empty(&base, &modulus)];
                    for item in &items {
                        roots.push(roots.last().unwrap().append(item, &modulus));
                    }
                    for n in 0..=items.len() {
                        assert_eq!(roots[n], encode(&direct(&items[..n]), &base, &modulus));
                        for (i, item) in items[..n].iter().enumerate() {
                            let others: Vec<_> = items[..n]
                                .iter()
                                .enumerate()
                                .filter_map(|(j, x)| (i != j).then_some(x.clone()))
                                .collect();
                            let pair = index.omitted(n, i).pair;
                            assert_eq!(pair, direct(&others));
                            let opening = encode(&pair, &base, &modulus);
                            assert!(point_equations(&roots[n], item, &opening, &modulus));
                            points += 1;
                        }
                        for m in 0..=n {
                            let suffix = index.query(m, n).pair;
                            assert_eq!(transport(&roots[m], &suffix, &modulus), roots[n]);
                            prefix_pairs += 1;
                            for (i, item) in items[..m].iter().enumerate() {
                                let old = encode(&index.omitted(m, i).pair, &base, &modulus);
                                let new = transport(&old, &suffix, &modulus);
                                assert_eq!(new, encode(&index.omitted(n, i).pair, &base, &modulus));
                                assert!(point_equations(&roots[n], item, &new, &modulus));
                                transported_points += 1;
                            }
                        }
                    }
                }
                histories += 1;
            }
        }
        assert_eq!(histories, 341);
        assert_eq!(points, 8_988);
        assert_eq!(prefix_pairs, 13_767);
        assert_eq!(transported_points, 17_484);
    }
}
