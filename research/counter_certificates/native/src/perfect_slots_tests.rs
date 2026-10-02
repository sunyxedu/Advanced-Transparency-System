use super::*;
use crate::{ImplicitInverseIndex, RankDigest, WideSelectProof};
use std::collections::{BTreeMap, BTreeSet};

pub(super) fn key(i: usize) -> Hash { let mut value = [0; 32]; value[24..].copy_from_slice(&(i as u64).to_be_bytes()); value }
pub(super) fn seed(i: usize) -> Hash { let mut value = [0x53; 32]; value[..8].copy_from_slice(&(i as u64).to_be_bytes()); value }
pub(super) fn oracle_ends(seed: Hash, key: Hash, part: usize) -> [usize; 2] {
    let mut bytes = b"ats-perfect-slots/key/v1\0".to_vec(); bytes.extend(seed); bytes.extend(key);
    let digest = Sha256::digest(bytes);
    std::array::from_fn(|i| i * part + (digest[i * 8..i * 8 + 8].iter()
        .fold(0u64, |v, &b| (v << 8) | u64::from(b)) % part as u64) as usize)
}
pub(super) fn forest(edges: &[[usize; 2]], vertices: usize) -> bool {
    let mut parent: Vec<_> = (0..vertices).collect();
    fn root(parent: &[usize], mut v: usize) -> usize { while parent[v] != v { v = parent[v]; } v }
    for &[a, b] in edges {
        let (a, b) = (root(&parent, a), root(&parent, b));
        if a == b { return false; } parent[a] = b;
    }
    true
}
fn counter_oracle(values: &[usize]) -> WideCounterRoot {
    let mut bits = vec![true];
    for &count in values { bits.extend(std::iter::repeat_n(false, count)); bits.push(true); }
    fn fold(bits: &[bool], lo: usize, hi: usize) -> RankDigest {
        let start = lo * 256; let end = bits.len().min(hi * 256);
        if hi - lo == 1 {
            let mut bytes = b"ats-wide/leaf/v1\0".to_vec(); bytes.extend(((end - start) as u16).to_be_bytes());
            for chunk in bits[start..end].chunks(64) {
                let word = chunk.iter().enumerate().fold(0u64, |w, (i, &b)| w | (u64::from(b) << i));
                bytes.extend(word.to_le_bytes());
            }
            return RankDigest { ones: bits[start..end].iter().filter(|&&b| b).count(), hash: Sha256::digest(bytes).into() };
        }
        let mid = lo + (hi - lo) / 2;
        let left = fold(bits, lo, mid); let right = fold(bits, mid, hi);
        let mut bytes = b"ats-wide/branch/v1\0".to_vec();
        for (length, node) in [(mid * 256 - start, left), (end - mid * 256, right)] {
            bytes.extend((length as u64).to_be_bytes()); bytes.extend((node.ones as u64).to_be_bytes()); bytes.extend(node.hash);
        }
        RankDigest { ones: left.ones + right.ones, hash: Sha256::digest(bytes).into() }
    }
    WideCounterRoot { block_bits: 256, bit_len: bits.len(), node: fold(&bits, 0, bits.len().div_ceil(256)) }
}
fn root_oracle(root: PerfectSlotRoot, context: Hash) -> Hash {
    let mut bytes = b"ats-perfect-slots/root/v1\0".to_vec(); bytes.extend(context);
    bytes.extend((root.distinct as u64).to_be_bytes()); bytes.extend(root.seed);
    for node in [root.orientation, root.counters] {
        bytes.extend((node.block_bits as u64).to_be_bytes()); bytes.extend((node.bit_len as u64).to_be_bytes());
        bytes.extend((node.node.ones as u64).to_be_bytes()); bytes.extend(node.node.hash);
    }
    Sha256::digest(bytes).into()
}
// Reproducible fixtures only: this bounded test loop is neither a sampler nor
// an implementation of the independent-random-function performance model.
fn fixture(entries: &[(Hash, usize)]) -> PerfectSlotTable {
    for i in 0..128 { if let (Some(table), _) = PerfectSlotTable::attempt(entries, seed(i)).unwrap() { return table; } }
    panic!("fixture exhausted its explicit trial cap");
}

#[test]
fn perfect_slots_match_independent_forest_bits_counts_and_commitment_bytes() {
    let (mut trials, mut successes, mut failures, mut queries) = (0, 0, 0, 0);
    for d in [1usize, 2, 3, 4, 7, 8, 9, 16, 17, 31, 32, 63, 64, 65, 127, 128, 129] {
        for pattern in 0..3 {
            let entries: Vec<_> = (0..d).map(|i| (key(i), match pattern {
                0 => 1, 1 => if i == 0 { 2 * d + 1 } else { 1 }, _ => (7 * i + 3) % 17 + 1,
            })).collect();
            let total: usize = entries.iter().map(|row| row.1).sum();
            let part = (2 * d).next_power_of_two(); let vertices = 2 * part;
            for trial in 0..8 {
                let edges: Vec<_> = entries.iter().map(|row| oracle_ends(seed(trial), row.0, part)).collect();
                let expected = forest(&edges, vertices);
                let (table, work) = PerfectSlotTable::attempt(&entries, seed(trial)).unwrap(); trials += 1;
                let (root_only, rw) = PerfectSlotRoot::attempt(&entries, seed(trial)).unwrap();
                assert_eq!(root_only, table.as_ref().map(PerfectSlotTable::root));
                assert_eq!((rw.hashes(), rw.hashed_bytes(), rw.sha256_compressions()),
                    (work.hashes(), work.hashed_bytes(), work.sha256_compressions()));
                let mut graph_work = work; graph_work.orientation = WideBuildWork::default();
                graph_work.counters = WideBuildWork::default(); graph_work.pivots = SelectBuildWork::default();
                assert_eq!(rw.assignment, graph_work);
                assert_eq!(rw.orientation.encoding.packed_words + rw.counters.encoding.packed_words, 0);
                assert_eq!(rw.assignment_peak_heap_bytes, (3 * vertices + 4 * d) * size_of::<usize>());
                assert!(rw.peak_heap_bytes >= rw.assignment_peak_heap_bytes);
                if let Some(root) = root_only {
                    let blocks = root.orientation.bit_len.div_ceil(256) + root.counters.bit_len.div_ceil(256);
                    assert_eq!(rw.orientation.steps + rw.counters.steps, 2 * vertices + 4 * blocks);
                    assert_eq!(rw.orientation.encoding.marker_writes + rw.counters.encoding.marker_writes, 2 * vertices + 2);
                } else { assert_eq!(rw.orientation, crate::WideCounterRootWork::default()); assert_eq!(rw.counters, crate::WideCounterRootWork::default()); }
                assert_eq!(table.is_some(), expected); assert_eq!(work.key_hashes, d);
                assert_eq!(work.graph_vertices, vertices); assert!(work.queue_pops <= vertices);
                let Some(table) = table else {
                    assert!(work.peeled_edges < d); assert_eq!(work.orientation_assignments, 0);
                    assert_eq!(work.hashes(), d); failures += 1; continue;
                };
                successes += 1; assert_eq!(work.peeled_edges, d); assert_eq!(work.orientation_assignments, d);
                let root = table.root(); assert!(root.valid()); assert_eq!(root.source_count(), Some(total));
                let values: Vec<_> = (0..vertices).map(|v| ((table.helper_orientation[v / 64] >> (v % 64)) & 1) as usize).collect();
                let mut counts = vec![0; vertices]; let mut chosen = BTreeSet::new();
                for (i, ends) in edges.iter().enumerate() {
                    let vertex = ends[values[ends[0]] ^ values[ends[1]]];
                    assert!(chosen.insert(vertex)); counts[vertex] = entries[i].1;
                    assert_eq!(table.vertex(&entries[i].0), vertex);
                }
                assert_eq!(root.orientation, counter_oracle(&values)); assert_eq!(root.counters, counter_oracle(&counts));
                let sorted: Vec<_> = chosen.into_iter().collect();
                for (i, entry) in entries.iter().enumerate() {
                    let vertex = edges[i][values[edges[i][0]] ^ values[edges[i][1]]];
                    assert_eq!(table.ordinal(&entry.0), Some(sorted.binary_search(&vertex).unwrap()));
                }
                assert_eq!(root.commitment(&[7; 32]), Some(root_oracle(root, [7; 32])));
                let memory = table.memory();
                assert_eq!(memory.orientation_bits, vertices + values.iter().sum::<usize>() + 1);
                assert_eq!(memory.counter_bits, vertices + total + 1);
                assert!(memory.orientation_bits + memory.counter_bits <= total + 3 * vertices + 2);
                let blocks = root.orientation.bit_len.div_ceil(256) + root.counters.bit_len.div_ceil(256);
                assert_eq!(memory.authenticated_nodes, blocks - 2); assert_eq!(work.hashes(), d + 2 * blocks - 2);
                assert_eq!(work.orientation.marker_writes + work.counters.marker_writes, 2 * vertices + 2);
                assert_eq!(work.pivots.positions_checked, d);
                assert_eq!(work.hashed_bytes(), d as u128 * (b"ats-perfect-slots/key/v1\0".len() + 64) as u128
                    + work.orientation.hashed_bytes + work.counters.hashed_bytes);
                assert_eq!(work.sha256_compressions(), 2 * d as u128 + work.orientation.sha256_compressions + work.counters.sha256_compressions);
                assert_eq!(memory.heap_bytes, table.orientation.heap_bytes() + table.counters.heap_bytes()
                    + table.helper_orientation.capacity() * 8 + table.pivots.allocated_heap_bytes());
                for query in 0..d + 8 {
                    let proof = table.open(&key(query)).unwrap(); let result = verify_perfect_slot(root, &key(query), &proof).unwrap();
                    let ends = oracle_ends(root.seed, key(query), part);
                    let vertex = ends[values[ends[0]] ^ values[ends[1]]];
                    assert_eq!(result, PerfectSlotValue { vertex, count: counts[vertex] });
                    if query < d { assert_eq!(result.count, entries[query].1); }
                    queries += 1;
                }
            }
        }
    }
    assert_eq!((trials, successes, failures, queries), (408, 384, 24, 18963));
}

struct Frozen {
    start: usize, length: usize, table: PerfectSlotTable, representatives: SelectIndex,
    inverse: ImplicitInverseIndex, commitment: Hash,
}
impl Frozen {
    fn new(source: &[Hash], start: usize, length: usize) -> Self {
        let mut exact = BTreeMap::new();
        for (i, &key) in source[start..start + length].iter().enumerate() {
            let row = exact.entry(key).or_insert((0, i)); row.0 += 1;
        }
        let entries: Vec<_> = exact.iter().map(|(&key, &(count, _))| (key, count)).collect();
        let table = fixture(&entries);
        let mut positions: Vec<_> = exact.values().map(|&(_, first)| first).collect(); positions.sort_unstable();
        let representatives = SelectIndex::new(length, &positions).unwrap();
        let (inverse, work) = ImplicitInverseIndex::new(entries.len(), (length.ilog2() as usize).max(1),
            |i| table.ordinal(&source[start + representatives.select(i)?])).unwrap();
        assert_eq!(work.forward_evaluations, entries.len());
        assert!(inverse.memory().pointer_bits <= 2 * entries.len());
        let commitment = table.root().commitment(&[0x39; 32]).unwrap();
        Self { start, length, table, representatives, inverse, commitment }
    }
    fn check(&self, source: &[Hash], query: Hash, kinds: &mut [usize; 3]) {
        let root = self.table.root(); assert_eq!(root.commitment(&[0x39; 32]), Some(self.commitment));
        let proof = self.table.open(&query).unwrap(); let value = verify_perfect_slot(root, &query, &proof).unwrap();
        let present = source[self.start..self.start + self.length].iter().filter(|&&key| key == query).count();
        if value.count == 0 { assert_eq!(present, 0); assert_eq!(self.table.ordinal(&query), None); kinds[0] += 1; return; }
        let ordinal = self.table.ordinal(&query).unwrap();
        let (rank, work) = self.inverse.invert(ordinal,
            |i| self.table.ordinal(&source[self.start + self.representatives.select(i)?])).unwrap();
        assert!(work.forward_evaluations <= (self.length.ilog2() as usize).max(1));
        let position = self.start + self.representatives.select(rank).unwrap();
        let owner = source[position]; let owner_proof = self.table.open(&owner).unwrap();
        if owner == query { assert_eq!(value.count, present); kinds[1] += 1; }
        else {
            assert_eq!(present, 0); assert!(verify_perfect_slot_collision(root, &query, &proof, &owner, &owner_proof));
            assert_eq!(source[self.start..self.start + self.length].iter().filter(|&&key| key == owner).count(), value.count);
            kinds[2] += 1;
        }
    }
}

#[test]
fn perfect_slots_and_implicit_inverse_preserve_original_repeated_key_intervals() {
    let (mut intervals, mut queries) = (0, 0); let mut kinds = [0; 3];
    for pattern in 0..4 {
        let mut source = Vec::new(); let mut frozen = Vec::new();
        for i in 0usize..33 {
            source.push(key(match pattern { 0 => i, 1 => 0, 2 => i % 7, _ => if i % 3 == 0 { 0 } else { i } }));
            let end = source.len();
            for height in 0..=end.trailing_zeros() {
                let length = 1 << height; let fixture = Frozen::new(&source, end - length, length);
                for q in 0..36 { fixture.check(&source, key(q), &mut kinds); queries += 1; }
                intervals += 1; frozen.push(fixture);
            }
        }
        for fixture in frozen { for q in 0..36 { fixture.check(&source, key(q), &mut kinds); queries += 1; } }
    }
    assert_eq!((intervals, queries), (256, 18432)); assert!(kinds.iter().all(|&n| n > 0));
}

fn selected_mut(proof: &mut PerfectSlotOpening, i: usize) -> &mut WideSelectProof {
    match i { 0 => &mut proof.orientation[0].start, 1 => &mut proof.orientation[0].end,
        2 => &mut proof.orientation[1].start, 3 => &mut proof.orientation[1].end,
        4 => &mut proof.counter.start, _ => &mut proof.counter.end }
}
#[test]
fn perfect_slots_reject_tampering_and_keep_collision_relation_separate_from_source_truth() {
    let entries: Vec<_> = (0..129).map(|i| (key(i), i % 5 + 1)).collect();
    let mut table = fixture(&entries); let root = table.root(); let query = key(0);
    let proof = table.open(&query).unwrap(); let expected = verify_perfect_slot(root, &query, &proof).unwrap();
    let mut bad = Vec::new();
    for i in 0..2 { let mut p = proof.clone(); p.bits[i] = !p.bits[i]; bad.push(p); }
    let mut p = proof.clone(); p.count += 1; bad.push(p);
    let mut p = proof.clone(); p.count = usize::MAX; bad.push(p);
    for i in 0..6 {
        for mutation in 0..6 {
            let mut p = proof.clone(); let selected = selected_mut(&mut p, i); assert!(!selected.siblings.is_empty());
            match mutation {
                0 => selected.block_index = usize::MAX,
                1 => selected.words[0] ^= 1,
                2 => { selected.siblings.pop(); }
                3 => selected.siblings.push(RankDigest { ones: 0, hash: [0; 32] }),
                4 => selected.siblings[0].hash[0] ^= 1,
                _ => selected.siblings[0].ones = usize::MAX,
            }
            bad.push(p);
        }
    }
    assert_eq!(bad.len(), 40);
    for p in bad { assert!(verify_perfect_slot(root, &query, &p).is_none()); }
    let context = [0x67; 32]; let commitment = root.commitment(&context);
    for mutation in 0..9 {
        let mut r = root;
        match mutation {
            0 => r.seed[0] ^= 1, 1 => r.distinct += 1, 2 => r.orientation.node.hash[0] ^= 1,
            3 => r.orientation.node.ones += 1, 4 => r.orientation.bit_len += 1,
            5 => r.counters.node.hash[0] ^= 1, 6 => r.counters.node.ones += 1,
            7 => r.counters.bit_len += 1, _ => r.counters.block_bits = 128,
        }
        assert_ne!(r.commitment(&context), commitment);
    }
    assert_ne!(root.commitment(&[0x68; 32]), commitment);
    assert!(!verify_perfect_slot_collision(root, &query, &proof, &query, &proof));

    // A non-source key can collide with a PRESENT query even for an honest
    // table. This relation alone therefore must never be called absence.
    let other = (129..100_000).map(key).find(|q| table.vertex(q) == expected.vertex).unwrap();
    assert!(!entries.iter().any(|row| row.0 == other));
    let other_proof = table.open(&other).unwrap();
    assert!(verify_perfect_slot_collision(root, &query, &proof, &other, &other_proof));

    // Helper damage may break the locator, but does not alter the committed
    // orientation used by detached openings.
    let end = oracle_ends(root.seed, query, root.vertices().unwrap() / 2)[0];
    table.helper_orientation[end / 64] ^= 1 << (end % 64);
    assert_ne!(table.vertex(&query), expected.vertex); assert_eq!(table.root(), root);
    assert_eq!(verify_perfect_slot(root, &query, &table.open(&query).unwrap()), Some(expected));
}

#[test]
fn perfect_slots_fail_closed_on_cyclic_trials_invalid_input_and_native_limits() {
    assert!(matches!(PerfectSlotTable::attempt(&[], seed(0)), Err(PerfectSlotError::Empty)));
    assert!(matches!(PerfectSlotTable::attempt(&[(key(0), 0)], seed(0)), Err(PerfectSlotError::ZeroCount)));
    for entries in [vec![(key(0), 1), (key(0), 1)], vec![(key(1), 1), (key(0), 1)]] {
        assert!(matches!(PerfectSlotTable::attempt(&entries, seed(0)), Err(PerfectSlotError::KeyOrder)));
    }
    for entries in [vec![(key(0), usize::MAX)], vec![(key(0), usize::MAX), (key(1), 1)]] {
        assert!(matches!(PerfectSlotTable::attempt(&entries, seed(0)), Err(PerfectSlotError::SizeOverflow)));
    }
    let mut seen = BTreeMap::new(); let mut pair = None;
    for i in 0..17 {
        let ends = oracle_ends(seed(0), key(i), 4);
        if let Some(previous) = seen.insert(ends, i) { pair = Some([previous, i]); break; }
    }
    let pair = pair.unwrap(); let entries = [(key(pair[0]), 1), (key(pair[1]), 1)];
    let (table, work) = PerfectSlotTable::attempt(&entries, seed(0)).unwrap();
    assert!(table.is_none()); assert_eq!((work.key_hashes, work.peeled_edges, work.queue_pops), (2, 0, 0));
    assert_eq!(work.orientation, WideBuildWork::default()); assert_eq!(work.counters, WideBuildWork::default());
    let repaired = fixture(&entries);
    for row in entries { assert_eq!(verify_perfect_slot(repaired.root(), &row.0, &repaired.open(&row.0).unwrap()).unwrap().count, 1); }
    let hot = fixture(&[(key(0), 65539)]); let root = hot.root();
    assert_eq!(verify_perfect_slot(root, &key(0), &hot.open(&key(0)).unwrap()).unwrap().count, 65539);
    for mutation in 0..5 {
        let mut bad = root;
        match mutation { 0 => bad.distinct = 0, 1 => bad.distinct = usize::MAX,
            2 => bad.counters.node.ones = 0, 3 => bad.orientation.bit_len = 0,
            _ => bad.orientation.bit_len = bad.orientation.node.ones + bad.vertices().unwrap() + 1 }
        assert!(!bad.valid()); assert!(verify_perfect_slot(bad, &key(0), &hot.open(&key(0)).unwrap()).is_none());
    }
}

#[test]
fn perfect_slot_root_replay_streams_long_counts_and_keeps_native_input_checks() {
    let mut cases = 0;
    for d in [1usize, 5, 63, 129, 1025] {
        for hot in [1, 65539] {
            let entries: Vec<_> = (0..d).map(|i| (key(i), if i == 0 { hot } else { i % 17 + 1 })).collect();
            let table = fixture(&entries); let (root, work) = PerfectSlotRoot::attempt(&entries, table.root().seed).unwrap();
            let root = root.unwrap(); assert_eq!(root, table.root());
            let values: Vec<_> = (0..root.vertices().unwrap()).map(|v| ((table.helper_orientation[v / 64] >> (v % 64)) & 1) as usize).collect();
            let mut counts = vec![0; values.len()];
            for &(key, count) in &entries { counts[table.vertex(&key)] = count; }
            assert_eq!(root.orientation, counter_oracle(&values)); assert_eq!(root.counters, counter_oracle(&counts));
            assert_eq!(work.orientation.encoding.packed_words + work.counters.encoding.packed_words, 0);
            let blocks = root.counters.bit_len.div_ceil(256).max(root.orientation.bit_len.div_ceil(256));
            let depth = (usize::BITS - (blocks - 1).leading_zeros()) as usize + 1;
            assert!(work.orientation.peak_stack <= depth && work.counters.peak_stack <= depth);
            assert!(work.peak_heap_bytes <= work.assignment_peak_heap_bytes + depth * size_of::<crate::WideCounterRootBuilder>());
            if d == 1 && hot == 65539 { assert!(work.peak_heap_bytes < table.memory().heap_bytes); }
            cases += 1;
        }
    }
    assert_eq!(cases, 10);
    for (entries, error) in [
        (vec![], PerfectSlotError::Empty), (vec![(key(0), 0)], PerfectSlotError::ZeroCount),
        (vec![(key(0), 1), (key(0), 2)], PerfectSlotError::KeyOrder),
        (vec![(key(1), 1), (key(0), 2)], PerfectSlotError::KeyOrder),
        (vec![(key(0), usize::MAX)], PerfectSlotError::SizeOverflow),
        (vec![(key(0), usize::MAX - 1), (key(1), 2)], PerfectSlotError::SizeOverflow),
    ] { assert_eq!(PerfectSlotRoot::attempt(&entries, seed(0)), Err(error)); }
}
