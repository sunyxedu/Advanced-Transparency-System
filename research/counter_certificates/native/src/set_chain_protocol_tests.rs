use super::*;
use std::collections::BTreeMap;
use crate::{PackedSetJob, PackedSetMode, PackedSetProduct, set_chain_oracle as oracle};

fn key(label: usize) -> Hash { oracle::hash(&[b"set-chain-key", &(label as u64).to_be_bytes()]) }
fn event(position: usize, label: usize) -> Event {
    Event { key: key(label), record: oracle::hash(&[b"set-chain-record", &(position as u64).to_be_bytes()]) }
}

#[test]
fn literal_chains_source_paths_exclusions_and_retained_history() {
    let log = [17; 32]; let context = SetChainContext::new(log);
    assert_eq!(context.binding(), oracle::binding(log));
    let mut roots = 0; let mut sources = 0; let mut exclusions = 0; let mut histories = 0;
    let mut old = Vec::new();
    for length in [1usize, 2, 4, 8, 16, 128] {
        let patterns = if length <= 8 { 1usize << length } else { 8 };
        for pattern in 0..patterns {
            let mut source: Vec<_> = (0..length).map(|i| event(i, if length <= 8 { (pattern >> i) & 1 } else {
                match pattern { 0 => 0, 1 => i, 2 => i % 3, 3 => i % 17, 4 => usize::from(i % 7 == 0) * i,
                    5 => i / 8, 6 => (i * i + 3 * i) % 29, _ => (i + i / 2) % 11 }
            })).collect();
            let expected = oracle::leaves(log, &source); let mut heads = BTreeMap::<Hash, SetChainHead>::new();
            let mut values = BTreeMap::<Hash, Vec<Occurrence>>::new();
            for (i, &e) in source.iter().enumerate() {
                let leaf = SetChainLeaf::next(context, i, e, heads.get(&e.key).copied()).unwrap();
                assert_eq!(leaf, expected[i]); assert_eq!(leaf.hash(context), Some(oracle::leaf_hash(context.binding(), leaf)));
                heads.insert(e.key, leaf.summary()); let chain = values.entry(e.key).or_default();
                chain.push(Occurrence { position: i, record: e.record });
                assert!(verify_set_chain_values(context, &e.key, leaf, chain)); histories += 1;
            }
            let tree = oracle::Node::build(context.binding(), &expected, Interval { start: 0, height: length.trailing_zeros() });
            tree.visit(&mut |node| {
                roots += 1;
                if let Some(children) = &node.children {
                    assert_eq!(set_chain_branch(context, node.interval, node.set.as_ref().unwrap().root(),
                        [children[0].root, children[1].root]), Some(node.root));
                }
                for position in node.interval.start..node.interval.end().unwrap() {
                    let proof = node.source(position);
                    assert_eq!(verify_set_chain_source(context, node.interval, node.root, &proof), Some(expected[position])); sources += 1;
                }
                for label in 0..6 {
                    let q = key(label); let proof = node.exclusion(&q);
                    let absent = !source[node.interval.start..node.interval.end().unwrap()].iter().any(|e| e.key == q);
                    assert_eq!(verify_set_chain_exclusion(context, node.interval, node.root, &q, &proof), absent); exclusions += 1;
                }
            });
            let anchor = expected[length - 1];
            let saved = (tree.interval, tree.root, tree.source(length - 1), values[&anchor.event.key].clone(), tree.exclusion(&key(999)));
            source.extend((length..length + 31).map(|i| event(i, i % 5)));
            assert_eq!(&oracle::leaves(log, &source)[..length], &expected);
            old.push(saved);
        }
    }
    for (interval, root, proof, values, exclusion) in &old {
        assert_eq!(verify_set_chain_source(context, *interval, *root, proof), Some(proof.leaf));
        assert!(verify_set_chain_values(context, &proof.leaf.event.key, proof.leaf, values));
        assert!(verify_set_chain_exclusion(context, *interval, *root, &key(999), exclusion));
    }
    assert_eq!(old.len(), 294);
    assert_eq!((roots, sources, exclusions, histories), (6254, 17234, 37524, 3274));
    eprintln!("set-chain protocol: roots={roots} source_paths={sources} exclusions={exclusions} histories={histories} old={}", old.len());
}

#[test]
fn malformed_source_chain_geometry_and_exclusion_are_rejected() {
    let log = [19; 32]; let context = SetChainContext::new(log);
    let source: Vec<_> = (0..16).map(|i| event(i, i % 3)).collect(); let values = oracle::leaves(log, &source);
    let interval = Interval { start: 0, height: 4 }; let tree = oracle::Node::build(context.binding(), &values, interval);
    let original = tree.source(11); let mut mutations = Vec::new();
    for field in 0..7 {
        let mut p = original.clone();
        match field { 0 => p.leaf.position += 1, 1 => p.leaf.event.key[0] ^= 1, 2 => p.leaf.event.record[0] ^= 1,
            3 => p.leaf.count += 1, 4 => p.leaf.chain[0] ^= 1, 5 => { p.path.pop(); }, _ => p.path.push(p.path[0]) }
        mutations.push(p);
    }
    for level in 0..4 { for field in 0..4 {
        let mut p = original.clone(); match field { 0 => p.path[level].set.seed[0] ^= 1,
            1 => p.path[level].set.hash[0] ^= 1, 2 => p.path[level].set.distinct = 0, _ => p.path[level].sibling[0] ^= 1 }
        mutations.push(p);
    } }
    for p in &mutations { assert!(verify_set_chain_source(context, interval, tree.root, p).is_none()); }
    assert!(verify_set_chain_source(SetChainContext::new([20; 32]), interval, tree.root, &original).is_none());
    for bad in [Interval { start: 1, height: 4 }, Interval { start: 16, height: 4 },
        Interval { start: 0, height: usize::BITS }, Interval { start: usize::MAX, height: 0 }] {
        assert!(verify_set_chain_source(context, bad, tree.root, &original).is_none());
    }
    let anchor = values[14]; let exact: Vec<_> = source.iter().enumerate().filter(|(_, e)| e.key == anchor.event.key)
        .filter(|(i, _)| *i <= anchor.position).map(|(position, e)| Occurrence { position, record: e.record }).collect();
    assert!(verify_set_chain_values(context, &anchor.event.key, anchor, &exact));
    let mut histories = vec![Vec::new(), exact[1..].to_vec(), exact[..exact.len() - 1].to_vec()];
    let mut h = exact.clone(); h.swap(0, 1); histories.push(h);
    let mut h = exact.clone(); h[1] = h[0]; histories.push(h);
    let mut h = exact.clone(); h[1].record[0] ^= 1; histories.push(h);
    let mut h = exact.clone(); h[1].position += 1; histories.push(h);
    for h in &histories { assert!(!verify_set_chain_values(context, &anchor.event.key, anchor, h)); }
    assert!(!verify_set_chain_values(context, &key(999), anchor, &exact));
    for head in [SetChainHead { position: 4, count: 0, hash: [0; 32] }, SetChainHead { position: 4, count: 6, hash: [0; 32] },
        SetChainHead { position: 9, count: 2, hash: [0; 32] }, SetChainHead { position: usize::MAX, count: usize::MAX, hash: [0; 32] }] {
        assert!(SetChainLeaf::next(context, 9, event(9, 0), Some(head)).is_none());
    }
    assert!(SetChainLeaf::next(context, usize::MAX, event(0, 0), None).is_none());
    let extreme = SetChainLeaf::next(context, usize::MAX - 1, event(0, 0),
        Some(SetChainHead { position: usize::MAX - 2, count: usize::MAX - 1, hash: [7; 32] })).unwrap();
    assert_eq!(extreme.count, usize::MAX); assert!(extreme.hash(context).is_some());
    for count in [0, 13] { assert!(SetChainLeaf { count, ..original.leaf }.hash(context).is_none()); }
    let set = tree.set.as_ref().unwrap().root();
    assert!(set_chain_branch(context, Interval { start: 0, height: 0 }, set, [tree.root; 2]).is_none());
    assert!(set_chain_branch(context, interval, PackedSetRoot { distinct: 17, ..set }, [tree.root; 2]).is_none());

    let occupied_query = (100..10000).map(key).find(|q| tree.set.as_ref().unwrap().slot(q).occupied).unwrap();
    let empty_query = (100..10000).map(key).find(|q| !tree.set.as_ref().unwrap().slot(q).occupied).unwrap();
    let occupied = tree.exclusion(&occupied_query); let empty = tree.exclusion(&empty_query);
    assert!(verify_set_chain_exclusion(context, interval, tree.root, &occupied_query, &occupied));
    assert!(verify_set_chain_exclusion(context, interval, tree.root, &empty_query, &empty));
    for mode in 0..6 {
        let mut p = occupied.clone(); let SetChainExclusion::Branch { set, children, query, owner } = &mut p else { unreachable!() };
        match mode { 0 => *owner = None, 1 => owner.as_mut().unwrap().source.leaf.position += 16,
            2 => owner.as_mut().unwrap().source.leaf.event.key = occupied_query,
            3 => query.endpoints[0].data[0] ^= 1, 4 => children[1][0] ^= 1, _ => set.seed[0] ^= 1 }
        assert!(!verify_set_chain_exclusion(context, interval, tree.root, &occupied_query, &p));
    }
    let mut p = empty.clone();
    if let (SetChainExclusion::Branch { owner, .. }, SetChainExclusion::Branch { owner: occupied_owner, .. }) = (&mut p, occupied) {
        *owner = occupied_owner;
    }
    assert!(!verify_set_chain_exclusion(context, interval, tree.root, &empty_query, &p));
    eprintln!("set-chain mutations: source={} histories={} occupied_exclusions=6", mutations.len(), histories.len());
}

#[test]
fn a_reset_chain_and_an_incomplete_set_need_semantic_source_reconstruction() {
    let log = [29; 32]; let context = SetChainContext::new(log);
    let source = vec![event(0, 0), event(1, 1), event(2, 0), event(3, 1)];
    let mut values = oracle::leaves(log, &source); let interval = Interval { start: 0, height: 2 };
    let canonical = oracle::Node::build(context.binding(), &values, interval);
    // A producer can hash a reset head and prove its inclusion; only canonical
    // source replay establishes that the head includes the earlier occurrence.
    values[2] = SetChainLeaf::next(context, 2, source[2], None).unwrap();
    let reset = oracle::Node::build(context.binding(), &values, interval); let proof = reset.source(2);
    assert_eq!(verify_set_chain_source(context, interval, reset.root, &proof), Some(values[2]));
    assert!(verify_set_chain_values(context, &source[2].key, values[2], &[Occurrence { position: 2, record: source[2].record }]));
    assert_ne!(reset.root, canonical.root);

    // Keep genuine source children while publishing a set that omits key 0.
    // Pick a disclosed seed where that omitted key selects an unoccupied cell.
    let table = (0..128).find_map(|trial| {
        let mut job = PackedSetJob::new(vec![source[1].key], oracle::seed(interval, trial), PackedSetMode::Table).unwrap();
        job.advance_graph(usize::MAX).unwrap(); job.advance_encoding(usize::MAX).unwrap();
        let PackedSetProduct::Table(t) = job.finish().unwrap() else { unreachable!() };
        (!t.slot(&source[0].key).occupied).then_some(t)
    }).unwrap();
    let children = canonical.children.as_ref().unwrap(); let roots = [children[0].root, children[1].root];
    let false_root = set_chain_branch(context, interval, table.root(), roots).unwrap();
    let mut source_proof = canonical.source(0); source_proof.path.last_mut().unwrap().set = table.root();
    assert!(verify_set_chain_source(context, interval, false_root, &source_proof).is_some());
    let exclusion = SetChainExclusion::Branch { set: table.root(), children: roots, query: table.open(&source[0].key), owner: None };
    assert!(verify_set_chain_exclusion(context, interval, false_root, &source[0].key, &exclusion));
    assert_ne!(false_root, canonical.root);
    // The contradiction is deliberately under an UNAUDITED root; no certified
    // verifier or source-replay API has been bypassed.
}
