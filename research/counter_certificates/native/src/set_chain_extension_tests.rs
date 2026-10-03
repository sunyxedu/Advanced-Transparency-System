use super::*;
use std::collections::{BTreeMap, BTreeSet};
use crate::{Event, set_chain_oracle as oracle};

fn key(i: usize) -> Hash { oracle::hash(&[b"extension-key", &(i as u64).to_be_bytes()]) }
fn event(i: usize, k: usize) -> Event { Event { key: key(k), record: oracle::hash(&[b"extension-record", &(i as u64).to_be_bytes()]) } }
fn leaf_cover(start: usize, end: usize, count: usize) -> Vec<Interval> {
    let mut result = Vec::<Interval>::new();
    for position in start..end {
        result.push(Interval { start: position, height: 0 });
        while result.len() >= 2 {
            let n = result.len(); let a = result[n - 2]; let b = result[n - 1]; let mass = 1usize << (a.height + 1);
            if a.height != b.height || a.start % mass != 0 || a.start + 2 * mass > count { break; }
            result.truncate(n - 2); result.push(Interval { start: a.start, height: a.height + 1 });
        }
    }
    result
}
fn node(tree: &oracle::Node, interval: Interval) -> &oracle::Node {
    if tree.interval == interval { return tree; }
    let children = tree.children.as_ref().unwrap();
    node(&children[usize::from(interval.start >= children[1].interval.start)], interval)
}
fn literal_checkpoint(binding: Hash, count: usize, intervals: &[Interval], roots: &[Hash]) -> Checkpoint {
    assert_eq!(intervals.len(), roots.len());
    let mut folded = oracle::hash(&[b"ats-counter/peak-empty/v1\0", &binding]);
    for (&i, root) in intervals.iter().zip(roots) {
        folded = oracle::hash(&[b"ats-counter/peak-fold/v1\0", &binding, &(i.start as u64).to_be_bytes(),
            &(i.height as u64).to_be_bytes(), &folded, root]);
    }
    Checkpoint { count, root: oracle::hash(&[b"ats-counter/checkpoint/v2\0", &binding, &(count as u64).to_be_bytes(), &folded]) }
}
// Independent proof construction: descend final source trees, stopping at
// the initial partition, then emit missing parents in recursive postorder.
fn proof(tree: &oracle::Node, old: usize, new: usize) -> SetOriginalExtensionProof {
    fn parents(tree: &oracle::Node, initial: &BTreeSet<(usize, u32)>, out: &mut Vec<PackedSetRoot>) {
        if initial.contains(&(tree.interval.start, tree.interval.height)) { return; }
        let children = tree.children.as_ref().expect("partition covers source leaves");
        parents(&children[0], initial, out); parents(&children[1], initial, out);
        out.push(tree.set.as_ref().unwrap().root());
    }
    let a = leaf_cover(0, old, old); let c = leaf_cover(old, new, new); let b = leaf_cover(0, new, new);
    let initial: BTreeSet<_> = a.iter().chain(&c).map(|i| (i.start, i.height)).collect();
    let mut merge_sets = Vec::new(); for i in b { parents(node(tree, i), &initial, &mut merge_sets); }
    SetOriginalExtensionProof { old_roots: a.into_iter().map(|i| node(tree, i).root).collect(),
        suffix_roots: c.into_iter().map(|i| node(tree, i).root).collect(), merge_sets }
}
fn checkpoint(binding: Hash, count: usize, tree: &oracle::Node) -> Checkpoint {
    let intervals = leaf_cover(0, count, count); let roots: Vec<_> = intervals.iter().map(|&i| node(tree, i).root).collect();
    literal_checkpoint(binding, count, &intervals, &roots)
}
fn check_work(work: SetExtensionWork, count: usize) {
    let (a, c, b, j) = (work.old_roots, work.suffix_roots, work.new_roots, work.merges);
    assert_eq!(j, a + c - b); assert_eq!(work.geometry_intervals, 3 * a + 2 * c + 2 * b);
    assert!(work.parent_checks >= j && work.parent_checks <= j + a + c);
    assert_eq!(work.stack_allocations, usize::from(a + c > 0)); assert_eq!(work.stack_capacity, a + c);
    assert!(work.peak_stack_entries <= a + c); assert_eq!(work.heap_bytes(), (a + c) * size_of::<(Interval, Hash)>());
    let height = (usize::BITS - count.leading_zeros()) as usize;
    assert!(a + c <= 6 * height && b <= 3 * height);
    let frames = [(2, b"ats-counter/peak-empty/v1\0".len() + 32), (2, b"ats-counter/checkpoint/v2\0".len() + 72),
        (a + b, b"ats-counter/peak-fold/v1\0".len() + 112), (j, b"ats-packed-set/root/v1\0".len() + 104),
        (j, b"ats-set-chain/branch/v1\0".len() + 144)];
    assert_eq!(work.hashes(), frames.iter().map(|&(n, _)| n).sum());
    assert_eq!(work.hashed_bytes(), frames.iter().map(|&(n, b)| n as u128 * b as u128).sum::<u128>());
    assert_eq!(work.sha256_compressions(), frames.iter().map(|&(n, b)| n as u128 * (b + 9).div_ceil(64) as u128).sum::<u128>());
}

#[test]
fn every_small_source_prefix_pair_and_original_proof_survives_later_source() {
    let log = [83; 32]; let context = SetChainContext::new(log); let mut cases = 0; let mut retained = 0;
    for length in 0usize..=8 { for bits in 0..1usize << length {
        let source: Vec<_> = (0..length).map(|i| event(i, (bits >> i) & 1)).collect();
        let mut extended = source.clone(); let capacity = (length + 8).next_power_of_two();
        extended.extend((length..capacity).map(|i| event(i, i % 7)));
        let values = oracle::leaves(log, &extended);
        assert_eq!(&values[..length], &oracle::leaves(log, &source));
        let tree = oracle::Node::build(context.binding(), &values, Interval { start: 0, height: capacity.trailing_zeros() });
        let mut saved = Vec::new();
        for new_count in 0..=length { for old_count in 0..=new_count {
            let old = checkpoint(context.binding(), old_count, &tree); let new = checkpoint(context.binding(), new_count, &tree);
            let p = proof(&tree, old_count, new_count);
            let work = verify_set_chain_original_extension_with_work(context, old, new, &p).unwrap(); check_work(work, new_count);
            if new_count < 4 || old_count == new_count { assert!(p.merge_sets.is_empty()); }
            if new_count == length { saved.push((old, new, p, work)); } cases += 1;
        } }
        // Rebuild with a different future suffix. All original endpoint data and
        // proof bytes must be identical, including their set seeds and headers.
        for (i, e) in extended.iter_mut().enumerate().skip(length) { *e = event(i + 1000, i % 13); }
        let future = oracle::leaves(log, &extended);
        let future_tree = oracle::Node::build(context.binding(), &future, tree.interval);
        for (old, new, p, work) in saved {
            assert_eq!(checkpoint(context.binding(), old.count, &future_tree), old);
            assert_eq!(checkpoint(context.binding(), new.count, &future_tree), new);
            assert_eq!(proof(&future_tree, old.count, new.count), p);
            assert_eq!(verify_set_chain_original_extension_with_work(context, old, new, &p), Some(work)); retained += 1;
        }
    } }
    let expected: usize = (0usize..=8).map(|n| (1 << n) * (n + 1) * (n + 2) / 2).sum();
    assert_eq!(cases, expected); assert_eq!(retained, 4097);
    eprintln!("set-chain extension small: pairs={cases} old_proofs={retained}");
}

#[test]
fn larger_source_extensions_preserve_old_leaves_and_allow_changed_future_records() {
    let log = [89; 32]; let context = SetChainContext::new(log); let mut cases = 0;
    for pattern in 0..8 {
        let source: Vec<_> = (0..512).map(|i| event(i, match pattern { 0 => 0, 1 => i, 2 => i % 3, 3 => i % 37,
            4 => if i % 19 == 0 { i } else { 0 }, 5 => i / 32, 6 => (i * i + i) % 53, _ => (i + i / 3) % 17 })).collect();
        let values = oracle::leaves(log, &source); let interval = Interval { start: 0, height: 9 };
        let tree = oracle::Node::build(context.binding(), &values, interval);
        for new in [0usize, 1, 2, 3, 4, 7, 8, 15, 16, 31, 32, 63, 64, 127, 128, 255, 256, 511, 512] {
            for old in [0, new / 3, new / 2, new.saturating_sub(1), new] {
                let p = proof(&tree, old, new);
                let work = verify_set_chain_original_extension_with_work(context, checkpoint(context.binding(), old, &tree),
                    checkpoint(context.binding(), new, &tree), &p).unwrap(); check_work(work, new); cases += 1;
            }
        }
        let old = checkpoint(context.binding(), 37, &tree);
        let mut future = source.clone(); future[38].record[0] ^= 1;
        let future_values = oracle::leaves(log, &future); let future_tree = oracle::Node::build(context.binding(), &future_values, interval);
        let new = checkpoint(context.binding(), 129, &future_tree);
        assert!(verify_set_chain_original_extension(context, old, new, &proof(&future_tree, 37, 129)));
        future[3].record[0] ^= 1;
        let changed = oracle::Node::build(context.binding(), &oracle::leaves(log, &future), interval);
        let mut bad = proof(&changed, 37, 129); bad.old_roots = proof(&tree, 37, 129).old_roots;
        assert!(!verify_set_chain_original_extension(context, old, checkpoint(context.binding(), 129, &changed), &bad));
    }
    assert_eq!(cases, 760);
}

#[test]
fn altered_roots_descriptors_counts_and_contexts_cannot_preserve_both_endpoints() {
    let log = [97; 32]; let context = SetChainContext::new(log);
    let source: Vec<_> = (0..64).map(|i| event(i, i % 7)).collect();
    let values = oracle::leaves(log, &source); let tree = oracle::Node::build(context.binding(), &values, Interval { start: 0, height: 6 });
    let old = checkpoint(context.binding(), 13, &tree); let new = checkpoint(context.binding(), 33, &tree);
    let p = proof(&tree, 13, 33); assert!(!p.old_roots.is_empty() && !p.suffix_roots.is_empty() && !p.merge_sets.is_empty());
    let mut malformed = Vec::new();
    for mode in 0..10 {
        let mut q = p.clone(); match mode {
            0 => { q.old_roots.pop(); }, 1 => q.old_roots.push([0; 32]),
            2 => { q.suffix_roots.pop(); }, 3 => q.suffix_roots.push([0; 32]),
            4 => { q.merge_sets.pop(); }, 5 => q.merge_sets.push(q.merge_sets[0]),
            6 => q.old_roots[0][0] ^= 1, 7 => q.suffix_roots[0][0] ^= 1,
            8 => q.old_roots.reverse(), _ => q.suffix_roots.reverse(),
        } malformed.push(q);
    }
    for index in 0..p.merge_sets.len() { for field in 0..4 {
        let mut q = p.clone(); match field { 0 => q.merge_sets[index].seed[0] ^= 1, 1 => q.merge_sets[index].hash[0] ^= 1,
            2 => q.merge_sets[index].distinct = 0, _ => q.merge_sets[index].distinct = usize::MAX }
        malformed.push(q);
    } }
    for q in &malformed { assert!(verify_set_chain_original_extension_with_work(context, old, new, q).is_none()); }
    let mut old_root = old; old_root.root[0] ^= 1; let mut new_root = new; new_root.root[0] ^= 1;
    for (a, b) in [(old_root, new), (old, new_root), (new, old),
        (Checkpoint { count: 12, ..old }, new), (old, Checkpoint { count: 34, ..new })] {
        assert!(!verify_set_chain_original_extension(context, a, b, &p));
    }
    assert!(!verify_set_chain_original_extension(SetChainContext::new([98; 32]), old, new, &p));
    let equal = proof(&tree, 13, 13); assert!(!verify_set_chain_original_extension(context, old, old_root, &equal));
    let mut extra = equal.clone(); extra.merge_sets.push(p.merge_sets[0]);
    assert!(!verify_set_chain_original_extension(context, old, old, &extra));
    let mut oversized = p.clone(); oversized.old_roots.resize(4096, [0; 32]);
    assert!(!verify_set_chain_original_extension(context, old, new, &oversized));
    eprintln!("set-chain extension rejected proof variants={}", malformed.len());
}

#[test]
fn consistency_preserves_old_sources_without_certifying_new_set_semantics() {
    let log = [101; 32]; let context = SetChainContext::new(log);
    let source: Vec<_> = (0..4).map(|i| event(i, i % 2)).collect(); let values = oracle::leaves(log, &source);
    let tree = oracle::Node::build(context.binding(), &values, Interval { start: 0, height: 2 });
    let old = checkpoint(context.binding(), 3, &tree); let canonical = checkpoint(context.binding(), 4, &tree);
    let mut p = proof(&tree, 3, 4); assert_eq!(p.merge_sets.len(), 1);
    let interval = Interval { start: 0, height: 1 };
    let (wrong_set, _) = oracle::table(interval, vec![key(1)]); p.merge_sets[0] = wrong_set.root();
    let false_root = oracle::branch(context.binding(), interval, wrong_set.root(),
        [oracle::leaf_hash(context.binding(), values[0]), oracle::leaf_hash(context.binding(), values[1])]);
    let intervals = leaf_cover(0, 4, 4);
    let roots: Vec<_> = intervals.iter().map(|&i| if i == interval { false_root } else { node(&tree, i).root }).collect();
    let false_cp = literal_checkpoint(context.binding(), 4, &intervals, &roots);
    assert!(verify_set_chain_original_extension(context, old, false_cp, &p)); assert_ne!(false_cp, canonical);
    // The old children are genuine and unchanged. Canonical source rebuilding
    // rejects the new set, but chronological consistency intentionally does not.
    let source_proof = crate::SetChainSourceProof { leaf: values[0], path: vec![crate::SetChainStep {
        set: wrong_set.root(), sibling: oracle::leaf_hash(context.binding(), values[1]),
    }] };
    assert_eq!(crate::verify_set_chain_source(context, interval, false_root, &source_proof), Some(values[0]));
}

#[test]
fn native_address_extremes_use_only_logarithmic_opaque_root_algebra() {
    // Arithmetic/commitment-algebra test only. These huge fixtures have opaque
    // roots, not an allocated/replayed source or authenticated semantic sets.
    fn summarize(binding: Hash, interval: Interval, inputs: &BTreeMap<(usize, u32), Hash>, sets: &mut Vec<PackedSetRoot>) -> Hash {
        if let Some(&root) = inputs.get(&(interval.start, interval.height)) { return root; }
        let (a, b) = interval.children().unwrap();
        let children = [summarize(binding, a, inputs, sets), summarize(binding, b, inputs, sets)];
        let set = PackedSetRoot { distinct: 1, seed: oracle::seed(interval, 0), hash: oracle::hash(&[b"opaque set commitment"]) };
        sets.push(set); oracle::branch(binding, interval, set, children)
    }
    let context = SetChainContext::new([103; 32]); let geometry = crate::ScheduledContext::new([0; 32], 0).unwrap();
    let mut cases = 0;
    for new in [1usize << 32, (1usize << 40) + 19, 1usize << 63, usize::MAX - 1, usize::MAX] {
        for old in [0, 1, new / 3, new / 2, new - 17, new - 1, new] {
            let a = geometry.cover(old); let c = geometry.range(old, new, new).unwrap(); let b = geometry.cover(new);
            let inputs: BTreeMap<_, _> = a.iter().chain(&c).map(|i| ((i.start, i.height),
                oracle::hash(&[b"opaque original source root", &(i.start as u64).to_be_bytes(), &(i.height as u64).to_be_bytes()]))).collect();
            let old_roots: Vec<_> = a.iter().map(|i| inputs[&(i.start, i.height)]).collect();
            let suffix_roots: Vec<_> = c.iter().map(|i| inputs[&(i.start, i.height)]).collect();
            let mut merge_sets = Vec::new(); let new_roots: Vec<_> = b.iter().map(|&i| summarize(context.binding(), i, &inputs, &mut merge_sets)).collect();
            let old_cp = literal_checkpoint(context.binding(), old, &a, &old_roots);
            let new_cp = literal_checkpoint(context.binding(), new, &b, &new_roots);
            let p = SetOriginalExtensionProof { old_roots, suffix_roots, merge_sets };
            let work = verify_set_chain_original_extension_with_work(context, old_cp, new_cp, &p).unwrap();
            check_work(work, new); cases += 1;
        }
    }
    assert_eq!(cases, 35);
}
