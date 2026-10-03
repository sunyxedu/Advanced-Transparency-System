use super::*;
use crate::{ImplicitInverseIndex, RepresentativeIndex};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

fn label(value: usize) -> Hash { Sha256::digest((value as u64).to_be_bytes()).into() }
fn keys(count: usize) -> Vec<Hash> {
    let mut result: Vec<_> = (0..count).map(label).collect(); result.sort(); result
}

fn literal_ends(seed: Hash, key: Hash, part: usize) -> [usize; 2] {
    let mut bytes = b"ats-packed-set/key/v1\0".to_vec(); bytes.extend(seed); bytes.extend(key);
    let output = Sha256::digest(bytes);
    [u64::from_be_bytes(output[..8].try_into().unwrap()) as usize % part,
        part + u64::from_be_bytes(output[8..16].try_into().unwrap()) as usize % part]
}
fn literal_hash(domain: &[u8], parts: &[&[u8]]) -> Hash {
    let mut bytes = domain.to_vec(); for part in parts { bytes.extend_from_slice(part); }
    Sha256::digest(bytes).into()
}

struct Reference { cells: Vec<u8>, nodes: Vec<Hash>, queue_pops: usize }
fn reference(keys: &[Hash], seed: Hash) -> Option<Reference> {
    let mut part = 1; while part < 2 * keys.len() { part *= 2; }
    let vertices = 2 * part;
    let edges: Vec<_> = keys.iter().map(|&key| literal_ends(seed, key, part)).collect();
    // Union-find gives an independent forest/cycle decision.
    let mut parent: Vec<_> = (0..vertices).collect();
    fn root(parent: &[usize], mut v: usize) -> usize { while parent[v] != v { v = parent[v]; } v }
    let mut forest = true;
    for &[a, b] in &edges {
        let (a, b) = (root(&parent, a), root(&parent, b));
        if a == b { forest = false; } else { parent[a] = b; }
    }
    let mut rows = vec![Vec::new(); vertices];
    for (index, &[a, b]) in edges.iter().enumerate() { rows[a].push(index); rows[b].push(index); }
    let mut remaining: Vec<_> = rows.iter().map(Vec::len).collect();
    let mut queue: VecDeque<_> = (0..vertices).filter(|&v| remaining[v] == 1).collect();
    let mut removed = vec![false; keys.len()];
    let (mut order, mut pops) = (Vec::new(), 0);
    while let Some(at) = queue.pop_front() {
        pops += 1;
        if remaining[at] != 1 { continue; }
        let edge = *rows[at].iter().find(|&&i| !removed[i]).unwrap();
        removed[edge] = true; order.push((at, edge));
        for &v in &edges[edge] {
            remaining[v] -= 1; if remaining[v] == 1 { queue.push_back(v); }
        }
    }
    assert_eq!(forest, removed.iter().all(|&v| v));
    if !forest { return None; }
    let mut cells = vec![0u8; vertices];
    for &(at, edge) in order.iter().rev() {
        let side = usize::from(at == edges[edge][1]);
        cells[at] = (cells[edges[edge][1 - side]] & 1) ^ side as u8 | 2;
    }
    let blocks = (2 * vertices).div_ceil(256);
    let mut leaves = Vec::new();
    for block in 0..blocks {
        let mut bytes = [0u8; 32];
        for offset in 0..128 {
            let value = cells.get(block * 128 + offset).copied().unwrap_or(0);
            bytes[offset / 4] |= value << (2 * (offset % 4));
        }
        leaves.push(literal_hash(b"ats-packed-set/block/v1\0",
            &[&(vertices as u64).to_be_bytes(), &(block as u64).to_be_bytes(), &bytes]));
    }
    let mut levels = vec![leaves];
    while levels.last().unwrap().len() > 1 {
        levels.push(levels.last().unwrap().chunks(2).map(|pair|
            literal_hash(b"ats-packed-set/node/v1\0", &[&pair[0], &pair[1]])).collect());
    }
    let nodes = levels.into_iter().rev().flatten().collect();
    Some(Reference { cells, nodes, queue_pops: pops })
}

fn drive(input: Vec<Hash>, seed: Hash, mode: PackedSetMode, budget: usize, stages: &mut BTreeSet<String>)
    -> (Option<PackedSetProduct>, PackedSetWork)
{
    let d = input.len(); let cap = input.capacity() * size_of::<Hash>();
    let mut job = PackedSetJob::new(input.clone(), seed, mode).unwrap();
    // Input clone intentionally has only d slots in this ordinary fixture.
    assert_eq!(job.work().steps(), 0); assert_eq!(job.work().hashes(), 0);
    assert_eq!(job.heap_bytes(), d * size_of::<Hash>());
    let mut peak = job.heap_bytes(); let mut graph_peak = peak;
    assert_eq!(job.advance_encoding(0), Err(PackedSetError::WrongPhase));
    while !job.graph_ready() && !job.is_cyclic() {
        stages.insert(format!("{:?}", job.stage()));
        let before = (job.stage(), job.work(), job.heap_bytes());
        assert!(job.root().is_none()); assert_eq!(job.advance_graph(0), Ok(0));
        assert_eq!((job.stage(), job.work(), job.heap_bytes()), before);
        let used = job.advance_graph(budget).unwrap();
        assert!(used > 0 && used <= budget);
        assert_eq!(job.work().graph_steps - before.1.graph_steps, used);
        assert!(job.work().hashes() - before.1.hashes() <= used);
        peak = peak.max(job.heap_bytes()); graph_peak = graph_peak.max(job.heap_bytes());
    }
    stages.insert(format!("{:?}", job.stage()));
    let g = geometry(d).unwrap(); let w = job.work();
    assert_eq!(w.graph_steps, 2 * d + 2 * g.vertices + w.queue_pops + 4);
    assert_eq!((w.validated_keys, w.graph_vertices, w.key_hashes), (d, g.vertices, d));
    assert!(w.queue_pops <= g.vertices); assert!(w.graph_steps <= 30 * d);
    assert_eq!(w.allocations, 5);
    assert_eq!(job.advance_graph(usize::MAX), Ok(0));
    if budget == 1 { assert_eq!(w.peak_graph_heap_bytes, graph_peak); }
    assert_eq!(w.peak_graph_heap_bytes, cap + (3 * g.vertices + 4 * d) * size_of::<usize>());
    if job.is_cyclic() {
        assert!(job.root().is_none());
        assert_eq!(job.advance_encoding(1), Err(PackedSetError::WrongPhase));
        assert_eq!(job.retry_keys().unwrap(), input);
        return (None, w);
    }
    while !job.complete() {
        stages.insert(format!("{:?}", job.stage()));
        let before = (job.stage(), job.work(), job.heap_bytes());
        assert!(job.root().is_none()); assert_eq!(job.advance_encoding(0), Ok(0));
        assert_eq!((job.stage(), job.work(), job.heap_bytes()), before);
        let used = job.advance_encoding(budget).unwrap();
        assert!(used > 0 && used <= budget);
        assert_eq!(job.work().encoding_steps - before.1.encoding_steps, used);
        assert!(job.work().hashes() - before.1.hashes() <= used);
        peak = peak.max(job.heap_bytes());
    }
    stages.insert("Complete".into());
    let w = job.work(); let is_table = mode == PackedSetMode::Table;
    assert_eq!(w.encoding_steps, if is_table { d + 7 * g.blocks } else { d + 4 * g.blocks + 1 });
    assert_eq!(w.oriented_keys, d); assert_eq!(w.peeled_edges, d);
    assert_eq!(w.zero_blocks, g.blocks);
    assert_eq!(w.zero_nodes, if is_table { g.nodes } else { 0 });
    assert_eq!(w.rank_blocks, if is_table { g.blocks } else { 0 });
    assert_eq!((w.leaf_hashes, w.parent_hashes, w.frontier_stores), (g.blocks, g.blocks - 1, g.blocks));
    assert_eq!(w.allocations, if is_table { 9 } else { 7 });
    assert_eq!(w.hashes(), d + 2 * g.blocks - 1); assert!(w.steps() <= 40 * d);
    let graph_bytes = cap + (3 * g.vertices + 4 * d) * size_of::<usize>();
    let extra = if is_table { g.nodes * size_of::<Hash>() + (g.blocks + 1) * size_of::<usize>() } else { 0 };
    let encoding_bytes = 4 * d * size_of::<usize>() + g.blocks * size_of::<Block>()
        + (g.blocks.trailing_zeros() as usize + 1) * size_of::<Hash>() + extra;
    assert_eq!(w.peak_heap_bytes, graph_bytes.max(encoding_bytes));
    if budget == 1 { assert_eq!(w.peak_heap_bytes, peak); }
    let lengths = [(d, b"ats-packed-set/key/v1\0".len() + 64),
        (g.blocks, b"ats-packed-set/block/v1\0".len() + 48),
        (g.blocks - 1, b"ats-packed-set/node/v1\0".len() + 64)];
    assert_eq!(w.hashed_bytes(), lengths.iter().map(|&(n, bytes)| n as u128 * bytes as u128).sum());
    assert_eq!(w.sha256_compressions(), lengths.iter().map(|&(n, bytes)| n as u128 * (bytes + 9).div_ceil(64) as u128).sum());
    let root = job.root().unwrap();
    assert_eq!(job.advance_encoding(usize::MAX), Ok(0)); assert_eq!(job.work(), w);
    assert_eq!(job.advance_graph(0), Err(PackedSetError::WrongPhase));
    let heap = job.heap_bytes(); let product = job.finish().unwrap();
    assert_eq!(product.root(), root);
    match &product {
        PackedSetProduct::Root(_) => assert_eq!(heap, 0),
        PackedSetProduct::Table(table) => {
            let m = table.memory(); assert_eq!(m.heap_bytes, heap);
            assert_eq!((m.cell_bits, m.padded_block_bits, m.hash_nodes, m.rank_entries), (2 * g.vertices, 256 * g.blocks, g.nodes, g.blocks + 1));
            assert_eq!(m.heap_bytes, 104 * g.blocks - 24);
            assert_eq!(m.header_bytes, size_of::<PackedSetTable>());
        }
    }
    (Some(product), w)
}

#[test]
fn packed_set_trials_match_independent_graphs_bytes_modes_and_exact_service() {
    let mut stages = BTreeSet::new();
    let (mut attempts, mut cyclic, mut successful, mut openings) = (0, 0, 0, 0);
    for d in [1usize, 2, 3, 4, 7, 8, 9, 15, 16, 17, 31, 32, 33, 63, 64, 65, 127, 128, 129, 257, 1025] {
        let input = keys(d);
        for trial in 0..8 {
            let seed = label(100000 + trial); let expected = reference(&input, seed);
            let mut expected_work = None;
            for budget in [1, 7, usize::MAX] {
                let (table, work) = drive(input.clone(), seed, PackedSetMode::Table, budget, &mut stages);
                let (root, root_work) = drive(input.clone(), seed, PackedSetMode::Root, budget, &mut stages);
                attempts += 2;
                assert_eq!(table.is_some(), expected.is_some()); assert_eq!(root.is_some(), expected.is_some());
                assert_eq!(work.graph_steps, root_work.graph_steps); assert_eq!(work.hashes(), root_work.hashes());
                if let Some(old) = expected_work { assert_eq!((work, root_work), old); }
                else { expected_work = Some((work, root_work)); }
                let Some(expected) = &expected else { cyclic += 2; continue; };
                successful += 2;
                let PackedSetProduct::Table(table) = table.unwrap() else { panic!("wrong mode"); };
                assert_eq!(table.root(), root.unwrap().root());
                assert_eq!(table.nodes, expected.nodes); assert_eq!(work.queue_pops, expected.queue_pops);
                for (v, &expected) in expected.cells.iter().enumerate() { assert_eq!(cell(&table.blocks, v), expected); }
                let actual: BTreeSet<_> = input.iter().map(|key| table.slot(key).vertex).collect();
                assert_eq!(actual.len(), d);
                for query in input.iter().copied().chain((200000..200041).map(label)) {
                    let proof = table.open(&query);
                    let slot = verify_packed_set_slot(table.root(), &query, &proof).unwrap();
                    assert_eq!(slot, table.slot(&query));
                    let rank = expected.cells[..slot.vertex].iter().filter(|&&v| v & 2 != 0).count();
                    assert_eq!(table.ordinal(&query), slot.occupied.then_some(rank));
                    if input.contains(&query) { assert!(slot.occupied); }
                    openings += 1;
                }
            }
        }
    }
    assert_eq!(attempts, 1008); assert_eq!(cyclic + successful, attempts);
    assert!(cyclic > 0 && successful > 0 && openings > 40000);
    for stage in ["Validate", "ReserveRows", "ZeroRows", "ReserveEdges", "HashEdges", "ReserveQueue", "Queue", "Peel", "CheckGraph",
        "GraphReady", "Cyclic", "ZeroBlocks", "Orient", "ZeroNodes", "Ranks", "Leaf", "Merge", "Store", "Finish", "Complete"] {
        assert!(stages.contains(stage), "unvisited {stage}");
    }
}

fn table(count: usize) -> PackedSetTable {
    let input = keys(count);
    for trial in 0..4096 {
        let mut job = PackedSetJob::new(input.clone(), label(900000 + trial), PackedSetMode::Table).unwrap();
        job.advance_graph(usize::MAX).unwrap();
        if job.is_cyclic() { continue; }
        job.advance_encoding(usize::MAX).unwrap();
        if let PackedSetProduct::Table(table) = job.finish().unwrap() { return table; }
    }
    panic!("deterministic diagnostic seed search exhausted")
}

#[test]
fn packed_set_openings_reject_bad_blocks_paths_roots_and_bind_the_envelope() {
    let table = table(257); let root = table.root(); let query = label(17); let proof = table.open(&query);
    assert!(verify_packed_set_slot(root, &query, &proof).is_some());
    let mut rejected = 0;
    for side in 0..2 {
        let mut cases = Vec::new();
        let mut p = proof.clone(); p.endpoints[side].block ^= 1; cases.push(p);
        for word in 0..4 { let mut p = proof.clone(); p.endpoints[side].data[word] ^= 1; cases.push(p); }
        let mut p = proof.clone(); p.endpoints[side].siblings.pop(); cases.push(p);
        let mut p = proof.clone(); p.endpoints[side].siblings.push([0; 32]); cases.push(p);
        for depth in 0..proof.endpoints[side].siblings.len() {
            let mut p = proof.clone(); p.endpoints[side].siblings[depth][0] ^= 1; cases.push(p);
        }
        for wrong in cases { assert!(verify_packed_set_slot(root, &query, &wrong).is_none()); rejected += 1; }
    }
    assert_eq!(rejected, 22);
    for distinct in [0, usize::MAX] {
        let bad = PackedSetRoot { distinct, ..root };
        assert!(!bad.valid()); assert!(bad.commitment(&[0; 32]).is_none());
        assert!(verify_packed_set_slot(bad, &query, &proof).is_none());
    }
    assert!(verify_packed_set_slot(PackedSetRoot { hash: [0; 32], ..root }, &query, &proof).is_none());
    let context = [23; 32];
    let expected = literal_hash(b"ats-packed-set/root/v1\0", &[&context, &(root.distinct as u64).to_be_bytes(), &root.seed, &root.hash]);
    assert_eq!(root.commitment(&context), Some(expected));
    for changed in [PackedSetRoot { distinct: root.distinct + 1, ..root }, PackedSetRoot { seed: [0; 32], ..root },
        PackedSetRoot { hash: [0; 32], ..root }] { assert_ne!(changed.commitment(&context), Some(expected)); }
    assert_ne!(root.commitment(&[24; 32]), Some(expected));
    let tiny = table_for_single_key(); let mut padded = tiny.open(&label(0));
    padded.endpoints[0].data[3] |= 1 << 63;
    // Even a recomputed false one-block root cannot make unused bits canonical.
    let bad = PackedSetRoot { hash: block_hash(4, 0, &padded.endpoints[0].data), ..tiny.root() };
    padded.endpoints[1] = padded.endpoints[0].clone();
    assert!(verify_packed_set_slot(bad, &label(0), &padded).is_none());
}

fn table_for_single_key() -> PackedSetTable { table(1) }

#[test]
fn packed_set_collision_still_requires_a_genuine_source_owner() {
    let mut table = table_for_single_key(); let present = label(0);
    let query_proof = table.open(&present); let root = table.root();
    let outsider = (1..4096).map(label).find(|key| table.slot(key) == table.slot(&present)).unwrap();
    assert_ne!(outsider, present);
    assert!(verify_packed_set_collision(root, &present, &query_proof, &outsider, &table.open(&outsider)));
    assert!(!verify_packed_set_collision(root, &present, &query_proof, &present, &query_proof));
    // Corrupting a producer-only rank cannot change any authenticated opening.
    table.ranks[0] = usize::MAX;
    assert_eq!(table.ordinal(&present), None);
    assert_eq!(table.open(&present), query_proof); assert_eq!(table.root(), root);
    assert!(verify_packed_set_slot(root, &present, &query_proof).unwrap().occupied);
}

#[test]
fn packed_set_jobs_reject_invalid_inputs_force_a_cycle_and_release_owned_input() {
    assert!(matches!(PackedSetJob::new(vec![], [0; 32], PackedSetMode::Table), Err(PackedSetError::Empty)));
    for input in [vec![label(0), label(0)], { let mut input = keys(3); input.reverse(); input }] {
        for budget in [1, 7, usize::MAX] {
            let mut job = PackedSetJob::new(input.clone(), [0; 32], PackedSetMode::Table).unwrap();
            loop { match job.advance_graph(budget) {
                Err(PackedSetError::KeyOrder) => break,
                Ok(used) => assert!(used > 0 && !job.graph_ready() && !job.is_cyclic()),
                other => panic!("unexpected result {other:?}"),
            } }
            assert_eq!(job.stage(), PackedSetStage::Failed); assert!(job.root().is_none());
            assert_eq!(job.advance_graph(0), Err(PackedSetError::Failed));
            assert_eq!(job.advance_encoding(0), Err(PackedSetError::Failed));
            assert!(matches!(job.finish(), Err(PackedSetError::Failed)));
        }
    }
    let mut seen = BTreeMap::new();
    let seed = [0; 32];
    let pair = (0..1000).find_map(|i| {
        let key = label(i); let edge = literal_ends(seed, key, 4);
        seen.insert(edge, key).map(|previous| vec![previous, key])
    }).unwrap();
    let mut input = Vec::with_capacity(1025); input.extend(pair); input.sort();
    let cap = input.capacity(); let expected = input.clone();
    let mut cycle = PackedSetJob::new(input, seed, PackedSetMode::Root).unwrap();
    assert_eq!(cycle.heap_bytes(), cap * size_of::<Hash>());
    cycle.advance_graph(usize::MAX).unwrap(); assert!(cycle.is_cyclic()); assert!(cycle.root().is_none());
    let owned = cycle.retry_keys().unwrap(); assert_eq!(owned, expected); assert_eq!(owned.capacity(), cap);
    let mut completed = None;
    for trial in 1..1000 {
        let mut input = Vec::with_capacity(cap); input.extend(expected.iter().copied());
        let mut job = PackedSetJob::new(input, label(trial), PackedSetMode::Root).unwrap();
        job.advance_graph(usize::MAX).unwrap(); if job.is_cyclic() { continue; }
        job.advance_encoding(usize::MAX).unwrap();
        assert!(job.work().peak_heap_bytes >= cap * size_of::<Hash>());
        assert_eq!(job.heap_bytes(), 0); completed = Some(job.finish().unwrap()); break;
    }
    assert!(completed.is_some());
    assert!(matches!(PackedSetJob::new(keys(1), seed, PackedSetMode::Table).unwrap().finish(), Err(PackedSetError::Incomplete)));
}

#[test]
fn packed_set_source_owners_use_ef_and_inverse_after_future_appends() {
    let (mut intervals, mut queries, mut occupied_absences, mut empty_absences) = (0, 0, 0, 0);
    for pattern in 0..4 {
        let mut source: Vec<_> = (0..257).map(|i| label(match pattern { 0 => i, 1 => 0, 2 => i % 17, _ => i / 23 })).collect();
        for height in 1..=8 {
            let mass = 1usize << height;
            for start in (0..=257 - mass).step_by(mass) {
                let mut first = BTreeMap::new();
                for offset in 0..mass { first.entry(source[start + offset]).or_insert(offset); }
                let input: Vec<_> = first.keys().copied().collect();
                let table = (0..4096).find_map(|trial| {
                    let mut job = PackedSetJob::new(input.clone(), label(trial), PackedSetMode::Table).unwrap();
                    job.advance_graph(usize::MAX).unwrap(); if job.is_cyclic() { return None; }
                    job.advance_encoding(usize::MAX).unwrap();
                    match job.finish().unwrap() { PackedSetProduct::Table(t) => Some(t), _ => None }
                }).unwrap();
                let mut positions: Vec<_> = first.values().copied().collect(); positions.sort(); // Independent test fixture.
                let (representatives, _) = RepresentativeIndex::new(mass, positions).unwrap();
                let (inverse, work) = ImplicitInverseIndex::new(first.len(), height,
                    |i| table.ordinal(&source[start + representatives.select(i)?])).unwrap();
                assert_eq!(work.forward_evaluations, first.len());
                let saved: Vec<_> = input.iter().copied().chain((10000..10017).map(label))
                    .map(|key| (key, table.open(&key))).collect();
                for round in 0..2 {
                    for (query, proof) in &saved {
                        assert_eq!(table.open(query), *proof);
                        let slot = verify_packed_set_slot(table.root(), query, proof).unwrap();
                        if let Some(ordinal) = table.ordinal(query) {
                            let (rank, inverse_work) = inverse.invert(ordinal,
                                |i| table.ordinal(&source[start + representatives.select(i)?])).unwrap();
                            let offset = representatives.select(rank).unwrap(); let owner = source[start + offset];
                            assert_eq!(first.get(&owner), Some(&offset));
                            assert_eq!(table.slot(&owner), slot);
                            assert!(inverse_work.forward_evaluations <= height.min(first.len()));
                            if first.contains_key(query) { assert_eq!(&owner, query); }
                            else {
                                assert!(verify_packed_set_collision(table.root(), query, proof, &owner, &table.open(&owner)));
                                occupied_absences += 1;
                            }
                        } else { assert!(!first.contains_key(query)); assert!(!slot.occupied); empty_absences += 1; }
                        queries += 1;
                    }
                    if round == 0 { source.extend((0..17).map(|i| label(20000 + i))); }
                }
                source.truncate(257); intervals += 1;
            }
        }
    }
    assert_eq!(intervals, 1020); assert!(queries > 40000);
    assert!(occupied_absences > 0 && empty_absences > 0);
}
