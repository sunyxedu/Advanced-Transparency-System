use super::*;
use crate::{SetFoldMode, SetFoldPublisher, set_chain_checkpoint, set_chain_oracle as oracle};

fn key(label: usize) -> Hash { oracle::hash(&[b"gap-key", &(label as u64).to_be_bytes()]) }
fn event(position: usize, label: usize) -> crate::Event {
    crate::Event { key: key(label), record: oracle::hash(&[b"gap-record", &(position as u64).to_be_bytes()]) }
}
fn cover(count: usize) -> Vec<Interval> {
    let mut stack = Vec::<Interval>::new();
    for position in 0..count {
        stack.push(Interval { start: position, height: 0 });
        while stack.len() >= 2 {
            let n = stack.len(); let a = stack[n - 2]; let b = stack[n - 1]; let mass = 1usize << (a.height + 1);
            if a.height != b.height || a.start % mass != 0 || a.start + 2 * mass > count { break; }
            stack.truncate(n - 2); stack.push(Interval { start: a.start, height: a.height + 1 });
        }
    }
    stack
}
fn node(tree: &oracle::Node, interval: Interval) -> &oracle::Node {
    if tree.interval == interval { return tree; }
    let children = tree.children.as_ref().expect("interval in fixture tree");
    node(&children[usize::from(interval.start >= children[1].interval.start)], interval)
}
fn anchor(tree: &oracle::Node, position: usize, query: &Hash) -> SetGapAnchor {
    if let Some(leaf) = tree.leaf { assert_eq!(leaf.position, position); return SetGapAnchor { leaf, path: Vec::new() }; }
    let children = tree.children.as_ref().unwrap(); let side = usize::from(position >= children[1].interval.start);
    let mut proof = anchor(&children[side], position, query);
    proof.path.push(SetGapStep { set: tree.set.as_ref().unwrap().root(), sibling: if side == 1 {
        SetGapSibling::Earlier(children[0].root)
    } else { SetGapSibling::Later(children[1].exclusion(query)) } }); proof
}
// Intentionally source-scanned eager diagnostic, not the proposed compact
// producer, source retirement, bounded controller or raw adapter.
struct Fixture {
    context: SetChainContext, source: Vec<crate::Event>, leaves: Vec<SetChainLeaf>, tree: oracle::Node, folds: SetFoldPublisher,
}
impl Fixture {
    fn new(mut source: Vec<crate::Event>) -> Self {
        let log = [79; 32]; let context = SetChainContext::new(log);
        let capacity = (source.len() + 8).next_power_of_two();
        source.extend((source.len()..capacity).map(|i| event(i, i % 5)));
        let leaves = oracle::leaves(log, &source);
        let tree = oracle::Node::build(context.binding(), &leaves, Interval { start: 0, height: capacity.trailing_zeros() });
        Self { context, source, leaves, tree, folds: SetFoldPublisher::new(context, SetFoldMode::Historical) }
    }
    fn publish_to(&mut self, count: usize) {
        for t in self.folds.current().unwrap().count + 1..=count {
            let cp = self.folds.advance(t, |i| Some(node(&self.tree, i).root)).unwrap();
            let roots: Vec<_> = cover(t).into_iter().map(|i| node(&self.tree, i).root).collect();
            assert_eq!(set_chain_checkpoint(self.context, t, &roots), Some(cp));
        }
    }
    fn query(&self, count: usize, q: &Hash) -> SetGapProof {
        self.query_at(count, q, self.source[..count].iter().rposition(|e| e.key == *q))
    }
    fn query_at(&self, count: usize, q: &Hash, position: Option<usize>) -> SetGapProof {
        let intervals = cover(count);
        let index = position.map(|p| intervals.iter().position(|i| i.start <= p && p < i.end().unwrap()).unwrap());
        let start = index.map_or(0, |i| intervals[i].start);
        let prefix = self.folds.prefix_before(count, start).unwrap().0;
        SetGapProof { prefix, anchor: index.map(|i| anchor(node(&self.tree, intervals[i]), position.unwrap(), q)),
            later: intervals[index.map_or(0, |i| i + 1)..].iter().map(|&i| node(&self.tree, i).exclusion(q)).collect() }
    }
    fn source_proof(&self, count: usize, position: usize) -> SetOriginalSourceProof {
        let intervals = cover(count);
        let i = intervals.iter().position(|i| i.start <= position && position < i.end().unwrap()).unwrap();
        SetOriginalSourceProof { prefix: self.folds.prefix_before(count, intervals[i].start).unwrap().0,
            source: node(&self.tree, intervals[i]).source(position),
            later_roots: intervals[i + 1..].iter().map(|&i| node(&self.tree, i).root).collect() }
    }
    fn values(&self, count: usize, q: &Hash) -> Vec<Occurrence> {
        self.source[..count].iter().enumerate().filter(|(_, e)| e.key == *q)
            .map(|(position, e)| Occurrence { position, record: e.record }).collect()
    }
}
#[derive(Default)]
struct Shapes { earlier: usize, later: usize, leaf: usize, empty: usize, occupied: usize, absent: usize, recent: usize }
fn exclusion_hashes(proof: &SetChainExclusion, shapes: &mut Shapes) -> usize {
    fn slot(opening: &crate::PackedSetOpening) -> usize { 1 + opening.endpoints.iter().map(|p| 1 + p.siblings.len()).sum::<usize>() }
    match proof {
        SetChainExclusion::Leaf(_) => { shapes.leaf += 1; 1 }
        SetChainExclusion::Branch { query, owner, .. } => {
            2 + slot(query) + owner.as_ref().map_or_else(|| { shapes.empty += 1; 0 }, |owner| {
                shapes.occupied += 1; 1 + 2 * owner.source.path.len() + slot(&owner.slot)
            })
        }
    }
}
fn check_query(f: &Fixture, count: usize, q: &Hash, shapes: &mut Shapes, thresholds: bool) -> (SetGapProof, usize) {
    let cp = f.folds.checkpoint(count).unwrap(); let proof = f.query(count, q); let values = f.values(count, q);
    let expected = values.last().map(|v| f.leaves[v.position]);
    assert_eq!(verify_set_chain_gap_latest(f.context, cp, q, &proof), Some(expected));
    assert!(verify_set_chain_gap_history(f.context, cp, q, &proof, &values));
    let mut checked_thresholds = 0;
    if thresholds { for start in 0..=count + 1 {
        assert_eq!(verify_set_chain_gap_suffix_absence(f.context, cp, q, start, &proof),
            start <= count && values.iter().all(|v| v.position < start)); checked_thresholds += 1;
    } }
    let gap = expected.map_or(count, |leaf| count - leaf.position - 1);
    let h = (gap + 2).next_power_of_two().ilog2() as usize;
    let mut hashes = 1 + proof.later.len(); // wrapper and later folds
    if let Some(anchor) = &proof.anchor {
        hashes += 2 + 2 * anchor.path.len(); // leaf, anchor fold and branch hashes
        let interval = set_chain_anchor_interval(count, anchor.leaf.position).unwrap();
        hashes += usize::from(interval.start == 0);
        for step in &anchor.path { match &step.sibling {
            SetGapSibling::Earlier(_) => shapes.earlier += 1,
            SetGapSibling::Later(exclusion) => { shapes.later += 1; hashes += exclusion_hashes(exclusion, shapes); }
        } }
        if gap == 0 {
            shapes.recent += 1; assert!(anchor.path.is_empty() && proof.later.is_empty());
            assert!(hashes == 3 || hashes == 4);
        }
    } else { shapes.absent += 1; hashes += 1; }
    for exclusion in &proof.later { hashes += exclusion_hashes(exclusion, shapes); }
    assert!(hashes <= 128 * h * h);
    (proof, checked_thresholds)
}

#[test]
fn all_small_original_latest_history_suffix_and_source_queries_survive_future_publications() {
    let mut shapes = Shapes::default(); let mut queries = 0; let mut thresholds = 0; let mut source_queries = 0;
    let mut retained = 0; let mut streams = 0;
    for length in 0usize..=8 { for bits in 0..1usize << length {
        streams += 1; let mut f = Fixture::new((0..length).map(|i| event(i, (bits >> i) & 1)).collect());
        let mut saved = Vec::new(); let mut saved_sources = Vec::new();
        for count in 0..=length {
            f.publish_to(count); let cp = f.folds.checkpoint(count).unwrap();
            for label in [0, 1, 2, 999] {
                let q = key(label); let (proof, checked) = check_query(&f, count, &q, &mut shapes, true);
                queries += 1; thresholds += checked;
                if count == length { saved.push((cp, q, proof, f.values(count, &q))); }
            }
            for position in 0..count {
                let proof = f.source_proof(count, position);
                assert_eq!(verify_set_chain_original_source(f.context, cp, position, &proof), Some(f.leaves[position])); source_queries += 1;
                if count == length && position + 1 == count { saved_sources.push((cp, position, proof)); }
            }
        }
        f.publish_to(f.source.len());
        for (cp, q, proof, values) in saved {
            assert_eq!(f.query(cp.count, &q), proof);
            assert!(verify_set_chain_gap_history(f.context, cp, &q, &proof, &values)); retained += 1;
        }
        for (cp, p, proof) in saved_sources {
            assert_eq!(f.source_proof(cp.count, p), proof);
            assert_eq!(verify_set_chain_original_source(f.context, cp, p, &proof), Some(f.leaves[p])); retained += 1;
        }
    } }
    assert_eq!((streams, queries, source_queries, retained), (511, 16388, 14846, 2554));
    assert_eq!(thresholds, 92160);
    assert!(shapes.earlier > 0 && shapes.later > 0 && shapes.empty > 0 && shapes.occupied > 0 && shapes.leaf > 0 && shapes.absent > 0 && shapes.recent > 0);
    eprintln!("native gap small: streams={streams} latest/history={queries} suffix_thresholds={thresholds} source={source_queries} old={retained}");
}

#[test]
fn larger_block_paths_original_recent_queries_and_history_outputs() {
    let mut shapes = Shapes::default(); let mut queries = 0; let mut sources = 0; let mut retained = 0;
    for pattern in 0..8 {
        let source = (0..513).map(|i| event(i, match pattern {
            0 => 0, 1 => i, 2 => i % 3, 3 => i % 37, 4 => if i % 19 == 0 { i } else { 0 },
            5 => i / 32, 6 => (i * i + i) % 53, _ => (i + i / 3) % 17,
        })).collect();
        let mut f = Fixture::new(source); let mut old = Vec::new();
        for count in [0, 1, 2, 3, 7, 8, 15, 16, 31, 32, 63, 64, 127, 128, 255, 256, 257, 511, 512, 513] {
            f.publish_to(count); let cp = f.folds.checkpoint(count).unwrap();
            for label in [0, 1, 2, 18, 64, 999] {
                let q = key(label); let (proof, _) = check_query(&f, count, &q, &mut shapes, false);
                old.push((cp, q, proof, f.values(count, &q))); queries += 1;
            }
            if count > 0 { for position in [0, count / 2, count - 1] {
                let proof = f.source_proof(count, position);
                assert_eq!(verify_set_chain_original_source(f.context, cp, position, &proof), Some(f.leaves[position]));
                let gap = count - position - 1; let h = (gap + 2).next_power_of_two().ilog2() as usize;
                let first = set_chain_anchor_interval(count, position).unwrap().start == 0;
                assert!(3 + 2 * proof.source.path.len() + proof.later_roots.len() + usize::from(first) <= 8 * h);
                if gap == 0 { assert!(proof.source.path.is_empty() && proof.later_roots.is_empty()); }
                sources += 1;
            } }
        }
        f.publish_to(f.source.len());
        for (cp, q, proof, values) in old {
            assert_eq!(f.query(cp.count, &q), proof);
            assert!(verify_set_chain_gap_history(f.context, cp, &q, &proof, &values)); retained += 1;
        }
    }
    assert_eq!((queries, sources, retained), (960, 456, 960));
    assert!(shapes.occupied > 0 && shapes.empty > 0 && shapes.earlier > 0 && shapes.later > 0 && shapes.recent > 0);
}

#[test]
fn unaudited_original_checkpoints_can_still_lie_about_complete_history_or_absence() {
    let mut f = Fixture::new((0..5).map(|i| event(i, i % 2)).collect()); f.publish_to(5);
    let canonical = f.folds.checkpoint(5).unwrap(); let q = key(0);
    let mut proof = f.query(5, &q);
    let reset = SetChainLeaf::next(f.context, 4, f.source[4], None).unwrap();
    assert_eq!(reset.count, 1); assert_eq!(f.leaves[4].count, 3);
    proof.anchor.as_mut().unwrap().leaf = reset;
    let roots: Vec<_> = cover(5).into_iter().map(|i| if i == (Interval { start: 4, height: 0 }) {
        oracle::leaf_hash(f.context.binding(), reset)
    } else { node(&f.tree, i).root }).collect();
    let false_cp = set_chain_checkpoint(f.context, 5, &roots).unwrap();
    assert_eq!(verify_set_chain_gap_latest(f.context, false_cp, &q, &proof), Some(Some(reset)));
    assert!(verify_set_chain_gap_history(f.context, false_cp, &q, &proof, &[Occurrence { position: 4, record: f.source[4].record }]));
    assert!(verify_set_chain_gap_latest(f.context, canonical, &q, &proof).is_none()); assert_ne!(false_cp, canonical);

    let mut f = Fixture::new((0..4).map(|i| event(i, usize::from(i > 0))).collect()); f.publish_to(4);
    let canonical = f.folds.checkpoint(4).unwrap(); let interval = Interval { start: 0, height: 1 };
    let original = node(&f.tree, interval); let children = original.children.as_ref().unwrap();
    let child_roots = [children[0].root, children[1].root];
    // A real packed set for just key 1, omitting genuine source key 0.
    let false_set = (0..128).find_map(|trial| {
        let mut job = crate::PackedSetJob::new(vec![key(1)], oracle::seed(interval, trial), crate::PackedSetMode::Table).unwrap();
        job.advance_graph(usize::MAX).unwrap(); job.advance_encoding(usize::MAX).unwrap();
        let crate::PackedSetProduct::Table(table) = job.finish().unwrap() else { unreachable!() };
        (!table.slot(&q).occupied).then_some(table)
    }).unwrap();
    let false_root = oracle::branch(f.context.binding(), interval, false_set.root(), child_roots);
    let roots: Vec<_> = cover(4).into_iter().map(|i| if i == interval { false_root } else { node(&f.tree, i).root }).collect();
    let false_cp = set_chain_checkpoint(f.context, 4, &roots).unwrap(); assert_ne!(false_cp, canonical);
    let prefix = f.folds.prefix_before(4, 0).unwrap().0;
    let absent = SetGapProof { prefix, anchor: None, later: vec![
        SetChainExclusion::Branch { set: false_set.root(), children: child_roots, query: false_set.open(&q), owner: None },
        SetChainExclusion::Leaf(f.leaves[2]), SetChainExclusion::Leaf(f.leaves[3]),
    ] };
    let present = SetGapProof { prefix, anchor: Some(SetGapAnchor { leaf: f.leaves[0], path: vec![SetGapStep {
        set: false_set.root(), sibling: SetGapSibling::Later(SetChainExclusion::Leaf(f.leaves[1])),
    }] }), later: vec![SetChainExclusion::Leaf(f.leaves[2]), SetChainExclusion::Leaf(f.leaves[3])] };
    assert_eq!(verify_set_chain_gap_latest(f.context, false_cp, &q, &absent), Some(None));
    assert_eq!(verify_set_chain_gap_latest(f.context, false_cp, &q, &present), Some(Some(f.leaves[0])));
    assert!(verify_set_chain_gap_history(f.context, false_cp, &q, &absent, &[]));
    assert!(verify_set_chain_gap_history(f.context, false_cp, &q, &present, &[Occurrence { position: 0, record: f.source[0].record }]));
    let source = SetOriginalSourceProof { prefix, source: SetChainSourceProof { leaf: f.leaves[0],
        path: vec![crate::SetChainStep { set: false_set.root(), sibling: child_roots[1] }] }, later_roots: roots[1..].to_vec() };
    assert_eq!(verify_set_chain_original_source(f.context, false_cp, 0, &source), Some(f.leaves[0]));
    assert!(verify_set_chain_gap_latest(f.context, canonical, &q, &absent).is_none());
    // Both false checkpoints differ from independent canonical source roots.
    // These examples have no replay certificate and bypass no certified API.
}

fn exclusion_mut(proof: &mut SetGapProof, occupied: bool) -> &mut SetChainExclusion {
    proof.anchor.iter_mut().flat_map(|a| a.path.iter_mut()).filter_map(|step| match &mut step.sibling {
        SetGapSibling::Earlier(_) => None, SetGapSibling::Later(exclusion) => Some(exclusion),
    }).chain(proof.later.iter_mut()).find(|e| matches!(e, SetChainExclusion::Branch { owner, .. } if !occupied || owner.is_some())).unwrap()
}

#[test]
fn malformed_anchors_direction_tags_suffixes_owners_and_histories_are_rejected() {
    let mut f = Fixture::new((0..129).map(|i| event(i, usize::from(i != 9))).collect());
    f.publish_to(128); let cp = f.folds.checkpoint(128).unwrap(); let q = key(0); let original = f.query(128, &q);
    assert_eq!(original.anchor.as_ref().unwrap().leaf.position, 9);
    let mut malformed = Vec::new();
    for mode in 0..12 {
        let mut p = original.clone();
        match mode {
            0 => p.prefix[0] ^= 1, 1 => p.anchor = None,
            2 => p.anchor.as_mut().unwrap().leaf.position = 128,
            3 => p.anchor.as_mut().unwrap().leaf.event.key[0] ^= 1,
            4 => p.anchor.as_mut().unwrap().leaf.event.record[0] ^= 1,
            5 => p.anchor.as_mut().unwrap().leaf.count += 1,
            6 => p.anchor.as_mut().unwrap().leaf.chain[0] ^= 1,
            7 => { p.anchor.as_mut().unwrap().path.pop(); }
            8 => { let a = p.anchor.as_mut().unwrap(); a.path.push(a.path[0].clone()); }
            9 => { p.later.pop(); }
            10 => p.later.push(p.later[0].clone()),
            _ => p.anchor.as_mut().unwrap().path[0].set.seed[0] ^= 1,
        }
        malformed.push(p);
    }
    let mut p = original.clone();
    let step = p.anchor.as_mut().unwrap().path.iter_mut().find(|s| matches!(s.sibling, SetGapSibling::Later(_))).unwrap();
    step.sibling = SetGapSibling::Earlier([0; 32]); malformed.push(p);
    let mut p = original.clone();
    let earlier = p.anchor.as_ref().unwrap().path.iter().position(|s| matches!(s.sibling, SetGapSibling::Earlier(_))).unwrap();
    p.anchor.as_mut().unwrap().path[earlier].sibling = SetGapSibling::Later(original.later[0].clone()); malformed.push(p);
    let mut p = original.clone();
    if let SetGapSibling::Earlier(root) = &mut p.anchor.as_mut().unwrap().path[earlier].sibling { root[0] ^= 1; }
    malformed.push(p);
    for mode in 0..5 {
        let mut p = original.clone();
        let SetChainExclusion::Branch { set, children, query, owner } = exclusion_mut(&mut p, mode >= 3) else { unreachable!() };
        match mode { 0 => set.distinct = 0, 1 => children[0][0] ^= 1, 2 => query.endpoints[0].data[0] ^= 1,
            3 => *owner = None, _ => owner.as_mut().unwrap().source.leaf.position += 128 }
        malformed.push(p);
    }
    for p in &malformed { assert!(verify_set_chain_gap_latest(f.context, cp, &q, p).is_none()); }
    let mut wrong_root = cp; wrong_root.root[0] ^= 1;
    assert!(verify_set_chain_gap_latest(f.context, wrong_root, &q, &original).is_none());
    assert!(verify_set_chain_gap_latest(f.context, Checkpoint { count: 127, ..cp }, &q, &original).is_none());
    assert!(verify_set_chain_gap_latest(SetChainContext::new([0; 32]), cp, &q, &original).is_none());
    assert!(verify_set_chain_gap_latest(f.context, cp, &key(1), &original).is_none());
    assert!(verify_set_chain_gap_latest(f.context, cp, &q, &f.query_at(128, &q, None)).is_none());
    let hot = key(1); let honest = f.query(128, &hot); let values = f.values(128, &hot);
    assert!(verify_set_chain_gap_latest(f.context, cp, &hot, &f.query_at(128, &hot, Some(0))).is_none());
    let mut histories = vec![Vec::new(), values[1..].to_vec(), values[..values.len() - 1].to_vec()];
    let mut h = values.clone(); h.swap(0, 1); histories.push(h);
    let mut h = values.clone(); h[1] = h[0]; histories.push(h);
    let mut h = values.clone(); h[1].record[0] ^= 1; histories.push(h);
    let mut h = values.clone(); h[1].position += 1; histories.push(h);
    for h in &histories { assert!(!verify_set_chain_gap_history(f.context, cp, &hot, &honest, h)); }
    let absent = key(999); let proof = f.query(128, &absent);
    assert!(!verify_set_chain_gap_history(f.context, cp, &absent, &proof, &values[..1]));
    let source = f.source_proof(128, 9); let mut sources = Vec::new();
    for mode in 0..6 {
        let mut p = source.clone(); match mode { 0 => p.prefix[0] ^= 1, 1 => p.source.leaf.chain[0] ^= 1,
            2 => { p.source.path.pop(); }, 3 => p.source.path[0].sibling[0] ^= 1,
            4 => { p.later_roots.pop(); }, _ => p.later_roots.push([0; 32]) }
        sources.push(p);
    }
    for p in &sources { assert!(verify_set_chain_original_source(f.context, cp, 9, p).is_none()); }
    assert!(verify_set_chain_original_source(f.context, cp, 8, &source).is_none());
    assert_eq!((malformed.len(), histories.len(), sources.len()), (20, 7, 6));
}
