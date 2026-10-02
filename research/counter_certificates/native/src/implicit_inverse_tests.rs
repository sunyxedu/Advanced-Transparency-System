use super::*;
use ats_grouped_catalog_research::SelectIndex;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

fn next_permutation(values: &mut [usize]) -> bool {
    let Some(i) = (1..values.len()).rev().find(|&i| values[i - 1] < values[i]) else { return false; };
    let j = (i..values.len()).rev().find(|&j| values[j] > values[i - 1]).unwrap();
    values.swap(i - 1, j); values[i..].reverse(); true
}

fn check_permutation(values: &[usize], stride: usize) -> (ImplicitInverseIndex, usize) {
    check_permutation_queries(values, stride, &(0..values.len()).collect::<Vec<_>>())
}

fn check_permutation_queries(values: &[usize], stride: usize, queries: &[usize]) -> (ImplicitInverseIndex, usize) {
    let mut inverse = vec![usize::MAX; values.len()];
    for (i, &value) in values.iter().enumerate() { assert_eq!(inverse[value], usize::MAX); inverse[value] = i; }
    let mut calls = 0;
    let (index, work) = ImplicitInverseIndex::new(values.len(), stride, |i| { calls += 1; Some(values[i]) }).unwrap();
    assert_eq!((calls, work.forward_evaluations), (values.len(), values.len()));
    let memory = index.memory();
    assert_eq!(memory.shortcuts, work.shortcuts);
    assert_eq!(memory.pointer_bits, work.shortcuts * memory.pointer_width as usize);
    assert!(work.shortcuts * stride <= 2 * values.len());
    assert_eq!(index.pointers.len(), memory.pointer_bits.div_ceil(64));
    assert_eq!(index.marks.len(), values.len().div_ceil(64));
    assert_eq!(memory.rank_entries, index.marks.len() + 1);
    assert_eq!(index.len(), values.len()); assert_eq!(index.is_empty(), values.is_empty());
    let mut maximum = 0;
    for &value in queries {
        let expected = inverse[value];
        let mut calls = 0;
        let (actual, work) = index.invert(value, |i| { calls += 1; Some(values[i]) }).unwrap();
        assert_eq!(actual, expected); assert_eq!(work.forward_evaluations, calls);
        assert!(calls <= stride.min(values.len()));
        assert!(work.shortcut_reads <= 1); maximum = maximum.max(calls);
    }
    assert!(index.invert(values.len(), |_| panic!("outside-domain query must not call oracle")).is_none());
    (index, maximum)
}

#[test]
fn implicit_inverse_exhausts_all_small_permutations_and_stride_boundaries() {
    let (mut permutations, mut builds, mut queries) = (0, 0, 0);
    let mut tight = BTreeSet::new();
    for n in 0..=8 {
        let mut values: Vec<_> = (0..n).collect();
        loop {
            permutations += 1;
            for stride in 1..=n + 1 {
                let (_, maximum) = check_permutation(&values, stride);
                if maximum == stride { tight.insert(stride); }
                builds += 1; queries += n;
            }
            if !next_permutation(&mut values) { break; }
        }
    }
    assert_eq!((permutations, builds, queries), (46234, 409113, 3219686));
    assert_eq!(tight, (1..=8).collect());
}

#[test]
fn implicit_inverse_packs_local_pointers_and_handles_long_mixed_cycles() {
    let (mut builds, mut queries) = (0, 0);
    for n in [63usize, 64, 65, 127, 128, 129, 257, 1025, 4099, 65539] {
        let h = usize::BITS as usize - n.leading_zeros() as usize;
        for stride in [1, 2, 3, 7, h, h + 1, n, n + 1, usize::MAX] {
            for pattern in 0..3 {
                let mut values: Vec<_> = (0..n).collect();
                match pattern {
                    0 => { for (i, value) in values.iter_mut().enumerate() { *value = (i + 1) % n; } }
                    1 => {
                        let mut state = 0x284da26e847deab1u64;
                        for i in (1..n).rev() {
                            state ^= state << 13; state ^= state >> 7; state ^= state << 17;
                            values.swap(i, (state as usize) % (i + 1));
                        }
                    }
                    _ => {
                        let mut start = 0; let mut length = 1;
                        while start < n {
                            let size = length.min(n - start);
                            for offset in 0..size { values[start + offset] = start + (offset + 1) % size; }
                            start += size; length = 1 + length % (2 * h + 1);
                        }
                    }
                }
                // Exhaust every packed pointer at small strides. Large-stride
                // cases use 65 spread-out queries instead of a quadratic scan
                // of an intentionally unindexed long cycle.
                let selected: Vec<_> = if stride <= 32 || n <= 257 { (0..n).collect() }
                    else { (0..=64).map(|i| i * (n - 1) / 64).collect() };
                let (index, _) = check_permutation_queries(&values, stride, &selected);
                if stride == h { assert!(index.memory().pointer_bits <= 2 * n); }
                builds += 1; queries += selected.len();
            }
        }
    }
    assert_eq!(builds, 270);
    assert_eq!(queries, 1296180);
}

#[test]
fn implicit_inverse_rejects_invalid_maps_and_bounds_damaged_helper_walks() {
    let (mut maps, mut rejected) = (0, 0);
    for n in 0usize..=5 {
        let total = if n == 0 { 1 } else { n.pow(n as u32) };
        for code in 0..total {
            let mut rest = code; let mut values = vec![0; n];
            for value in &mut values { *value = rest % n; rest /= n; }
            let valid = values.iter().copied().collect::<BTreeSet<_>>().len() == n;
            let result = ImplicitInverseIndex::new(n, 2, |i| Some(values[i]));
            assert_eq!(result.is_ok(), valid);
            if !valid { assert!(matches!(result, Err(InverseIndexError::NotPermutation))); rejected += 1; }
            maps += 1;
        }
    }
    assert_eq!((maps, rejected), (3414, 3260));
    assert!(matches!(ImplicitInverseIndex::new(0, 0, |_| panic!()), Err(InverseIndexError::ZeroStride)));
    assert!(matches!(ImplicitInverseIndex::new(usize::MAX, 1, |_| panic!()), Err(InverseIndexError::SizeOverflow)));
    let n = 129; let stride = 7; let values: Vec<_> = (0..n).map(|i| (i + 1) % n).collect();
    for missing in 0..n {
        assert!(matches!(ImplicitInverseIndex::new(n, stride, |i| (i != missing).then_some(values[i])), Err(InverseIndexError::Unavailable)));
        assert!(matches!(ImplicitInverseIndex::new(n, stride, |i| Some(if i == missing { n } else { values[i] })), Err(InverseIndexError::NotPermutation)));
    }
    let (index, _) = check_permutation(&values, stride);
    let mut damaged = Vec::new();
    for i in 0..n { let mut bad = index.clone(); bad.marks[i / 64] ^= 1 << (i % 64); damaged.push(bad); }
    for i in 0..64 { let mut bad = index.clone(); bad.pointers[0] ^= 1 << i; damaged.push(bad); }
    for i in 0..index.rank.len() { let mut bad = index.clone(); bad.rank[i] = usize::MAX; damaged.push(bad); }
    let mut bad = index.clone(); bad.marks.clear(); damaged.push(bad);
    let mut bad = index.clone(); bad.pointers.clear(); damaged.push(bad);
    let mut bad = index.clone(); bad.rank.clear(); damaged.push(bad);
    assert_eq!(damaged.len(), 200);
    for bad in damaged {
        for value in 0..n {
            let mut calls = 0;
            if let Some((answer, work)) = bad.invert(value, |i| { calls += 1; Some(values[i]) }) {
                assert_eq!(values[answer], value); assert_eq!(work.forward_evaluations, calls);
            }
            assert!(calls <= 2 * stride);
        }
    }
    assert!(index.invert(0, |_| None).is_none());
    assert!(index.invert(0, |_| Some(n)).is_none());
    assert!(index.invert(0, |_| Some(1)).is_none());
}

// Test-only graph assignment. SHA fixture seeds are reproducible inputs, not
// evidence for the expected-time random-hash construction theorem. Full arrays
// below are oracles/fixtures, not a claim about a new archive's native layout.
struct FixturePerfectHash { part: usize, seed: u64, orientation: Vec<u8>, pivots: SelectIndex }
impl FixturePerfectHash {
    fn endpoints(part: usize, seed: u64, key: usize) -> [usize; 2] {
        let mut h = Sha256::new(); h.update(b"perfect-slot-fixture/v1\0");
        h.update(seed.to_be_bytes()); h.update((key as u64).to_be_bytes());
        let bytes = h.finalize();
        [u64::from_be_bytes(bytes[..8].try_into().unwrap()) as usize % part,
            part + u64::from_be_bytes(bytes[8..16].try_into().unwrap()) as usize % part]
    }
    fn build(keys: &[usize]) -> Self {
        assert!(!keys.is_empty()); let part = (2 * keys.len()).next_power_of_two().max(2);
        for seed in 0..128 {
            let edges: Vec<_> = keys.iter().map(|&key| Self::endpoints(part, seed, key)).collect();
            let mut degree = vec![0; 2 * part]; let mut edge_xor = vec![0; 2 * part];
            for (i, endpoints) in edges.iter().enumerate() { for &v in endpoints { degree[v] += 1; edge_xor[v] ^= i; } }
            let mut queue: VecDeque<_> = (0..2 * part).filter(|&v| degree[v] == 1).collect();
            let mut order = Vec::new();
            while let Some(v) = queue.pop_front() {
                if degree[v] != 1 { continue; }
                let edge = edge_xor[v]; order.push((edge, v));
                for &u in &edges[edge] { degree[u] -= 1; edge_xor[u] ^= edge; if degree[u] == 1 { queue.push_back(u); } }
            }
            if order.len() != keys.len() { continue; }
            let mut orientation = vec![0; 2 * part];
            for &(edge, pivot) in order.iter().rev() {
                let side = usize::from(pivot >= part); let other = edges[edge][1 - side];
                orientation[pivot] = side as u8 ^ orientation[other];
            }
            let mut marked: Vec<_> = order.iter().map(|&(_, pivot)| pivot).collect(); marked.sort_unstable();
            let value = Self { part, seed, orientation, pivots: SelectIndex::new(2 * part, &marked).unwrap() };
            assert_eq!(keys.iter().map(|&key| value.slot(key).unwrap()).collect::<BTreeSet<_>>(), (0..keys.len()).collect());
            return value;
        }
        panic!("fixture exceeded its declared retry cap");
    }
    fn slot(&self, key: usize) -> Option<usize> {
        let endpoints = Self::endpoints(self.part, self.seed, key);
        let side = self.orientation[endpoints[0]] ^ self.orientation[endpoints[1]];
        let vertex = endpoints[side as usize];
        self.pivots.bit(vertex)?.then(|| self.pivots.rank_before(vertex).unwrap())
    }
}

struct FrozenFixture {
    start: usize, length: usize, function: FixturePerfectHash,
    representatives: SelectIndex, inverse: ImplicitInverseIndex, counts: Vec<usize>,
}
impl FrozenFixture {
    fn new(source: &[usize], start: usize, length: usize) -> Self {
        let mut first = BTreeMap::new();
        for (i, &key) in source[start..start + length].iter().enumerate() { first.entry(key).or_insert(i); }
        let keys: Vec<_> = first.keys().copied().collect();
        let function = FixturePerfectHash::build(&keys);
        let mut positions: Vec<_> = first.values().copied().collect(); positions.sort_unstable();
        let representatives = SelectIndex::new(length, &positions).unwrap();
        let stride = (length.ilog2() as usize).max(1);
        let (inverse, work) = ImplicitInverseIndex::new(keys.len(), stride,
            |i| function.slot(source[start + representatives.select(i)?])).unwrap();
        assert_eq!(work.forward_evaluations, keys.len());
        assert!(inverse.memory().pointer_bits <= 2 * keys.len());
        let mut counts = vec![0; keys.len()];
        for &key in &source[start..start + length] { counts[function.slot(key).unwrap()] += 1; }
        Self { start, length, function, representatives, inverse, counts }
    }
    fn check(&self, source: &[usize], query: usize, kinds: &mut [usize; 3]) {
        let rows: Vec<_> = source[self.start..self.start + self.length].iter().enumerate()
            .filter_map(|(i, &key)| (key == query).then_some(self.start + i)).collect();
        let Some(slot) = self.function.slot(query) else { assert!(rows.is_empty()); kinds[0] += 1; return; };
        let mut calls = 0;
        let (rank, work) = self.inverse.invert(slot, |i| {
            calls += 1; self.function.slot(source[self.start + self.representatives.select(i)?])
        }).unwrap();
        assert_eq!(work.forward_evaluations, calls);
        assert!(calls <= (self.length.ilog2() as usize).max(1));
        let position = self.start + self.representatives.select(rank).unwrap();
        let occupant = source[position]; assert_eq!(self.function.slot(occupant), Some(slot));
        if occupant == query { assert_eq!(self.counts[slot], rows.len()); assert_eq!(rows[0], position); kinds[1] += 1; }
        else { assert!(rows.is_empty()); kinds[2] += 1; }
    }
}

#[test]
fn implicit_inverse_locates_perfect_slots_in_original_intervals_with_repeated_keys() {
    let (mut intervals, mut queries) = (0, 0); let mut kinds = [0; 3];
    for pattern in 0..4 {
        let mut source = Vec::new(); let mut frozen = Vec::new();
        for i in 0usize..129 {
            source.push(match pattern { 0 => i, 1 => 0, 2 => i % 7, _ => if i % 3 == 0 { 0 } else { i } });
            let end = source.len();
            for height in 0..=end.trailing_zeros() {
                let length = 1 << height; let fixture = FrozenFixture::new(&source, end - length, length);
                for query in 0..132 { fixture.check(&source, query, &mut kinds); queries += 1; }
                intervals += 1; frozen.push(fixture);
            }
        }
        // Later events cannot change an old interval's implicit permutation.
        for fixture in frozen { for query in 0..132 { fixture.check(&source, query, &mut kinds); queries += 1; } }
    }
    assert_eq!((intervals, queries), (1024, 270336));
    assert!(kinds.iter().all(|&count| count > 0));
}
