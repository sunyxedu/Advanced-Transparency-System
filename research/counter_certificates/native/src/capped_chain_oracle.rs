//! Test-only literal source trees. Snapshot and packed-set primitives have their
//! own independent byte-level tests; their table builders supply openings here.
//! This fixture is not an online archive or a bounded source-replay controller.
use std::collections::{BTreeMap, BTreeSet};
use crate::*;
use crate::set_chain_oracle::{self as old, hash};
use super::*;

pub(super) fn key(label: usize) -> Hash { hash(&[b"capped-test-key", &(label as u64).to_be_bytes()]) }
pub(super) fn event(position: usize, label: usize) -> Event {
    Event { key: key(label), record: hash(&[b"capped-test-record", &(position as u64).to_be_bytes()]) }
}
pub(super) fn cover(start: usize, end: usize, count: usize) -> Vec<Interval> {
    let mut stack = Vec::<Interval>::new();
    for position in start..end {
        stack.push(Interval { start: position, height: 0 });
        while stack.len() >= 2 {
            let n = stack.len(); let a = stack[n - 2]; let b = stack[n - 1];
            let mass = 1usize << (a.height + 1);
            if a.height != b.height || a.start % mass != 0 || a.start + 2 * mass > count { break; }
            stack.truncate(n - 2); stack.push(Interval { start: a.start, height: a.height + 1 });
        }
    }
    stack
}
pub(super) fn plain(context: Hash, interval: Interval, children: [Hash; 2]) -> Hash {
    hash(&[b"ats-capped-chain/plain/v1\0", &context, &(interval.start as u64).to_be_bytes(),
        &(interval.height as u64).to_be_bytes(), &children[0], &children[1]])
}
pub(super) fn endpoint_hash(context: Hash, e: CappedEndpoint) -> Checkpoint {
    Checkpoint { count: e.chronology.count, root: hash(&[b"ats-capped-chain/endpoint/v1\0", &context,
        &(e.chronology.count as u64).to_be_bytes(), &e.chronology.root,
        &(e.distinct as u64).to_be_bytes(), &(e.stage_start as u64).to_be_bytes(),
        &(e.stage_distinct as u64).to_be_bytes(), &(e.snapshot.cut as u64).to_be_bytes(),
        &(e.snapshot.distinct as u64).to_be_bytes(), &e.snapshot.hash]) }
}

pub(crate) struct Node {
    pub interval: Interval, pub root: Hash, pub set: Option<PackedSetTable>,
    pub children: Option<Box<[Node; 2]>>, pub leaf: Option<SetChainLeaf>,
}
impl Node {
    fn build(context: Hash, leaves: &[SetChainLeaf], distinct: &[usize], interval: Interval) -> Self {
        if interval.height == 0 {
            let leaf = leaves[interval.start];
            return Self { interval, root: old::leaf_hash(context, leaf), leaf: Some(leaf), set: None, children: None };
        }
        let (a, b) = interval.children().unwrap();
        let children = Box::new([Self::build(context, leaves, distinct, a), Self::build(context, leaves, distinct, b)]);
        let end = interval.end().unwrap();
        let set = if end - interval.start <= distinct[end] {
            assert!(children.iter().all(|child| child.leaf.is_some() || child.set.is_some()));
            let keys: BTreeSet<_> = leaves[interval.start..end].iter().map(|v| v.event.key).collect();
            Some(old::table(interval, keys.into_iter().collect()).0)
        } else { None };
        let child_roots = [children[0].root, children[1].root];
        let root = set.as_ref().map_or_else(|| plain(context, interval, child_roots),
            |set| old::branch(context, interval, set.root(), child_roots));
        Self { interval, root, set, children: Some(children), leaf: None }
    }
    pub fn find(&self, interval: Interval) -> &Self {
        if interval == self.interval { return self; }
        let children = self.children.as_ref().unwrap();
        children[usize::from(interval.start >= children[1].interval.start)].find(interval)
    }
    pub fn kind(&self) -> CappedBranch {
        assert!(self.children.is_some());
        self.set.as_ref().map_or(CappedBranch::Plain, |s| CappedBranch::FullSet(s.root()))
    }
    pub fn source(&self, position: usize) -> CappedSourceProof {
        assert!(position >= self.interval.start && position < self.interval.end().unwrap());
        if let Some(leaf) = self.leaf { return CappedSourceProof { leaf, path: Vec::new() }; }
        let children = self.children.as_ref().unwrap(); let side = usize::from(position >= children[1].interval.start);
        let mut proof = children[side].source(position);
        proof.path.push(CappedStep { branch: self.kind(), sibling: children[1 - side].root }); proof
    }
    fn owner(&self, position: usize) -> SetChainSourceProof {
        let proof = self.source(position);
        SetChainSourceProof { leaf: proof.leaf, path: proof.path.into_iter().map(|step| {
            let CappedBranch::FullSet(set) = step.branch else { panic!("owner crossed Plain descendant"); };
            SetChainStep { set, sibling: step.sibling }
        }).collect() }
    }
    pub fn exclusion(&self, key: &Hash) -> SetChainExclusion {
        if let Some(leaf) = self.leaf { return SetChainExclusion::Leaf(leaf); }
        let table = self.set.as_ref().expect("Plain interval cannot supply exclusion");
        let slot = table.slot(key);
        let owner = if slot.occupied {
            let position = (self.interval.start..self.interval.end().unwrap())
                .find(|&p| table.slot(&self.source(p).leaf.event.key) == slot).unwrap();
            let source = self.owner(position); let slot = table.open(&source.leaf.event.key);
            Some(SetChainOwner { source, slot })
        } else { None };
        let children = self.children.as_ref().unwrap();
        SetChainExclusion::Branch { set: table.root(), children: [children[0].root, children[1].root], query: table.open(key), owner }
    }
    pub fn anchor(&self, position: usize, key: &Hash) -> CappedGapAnchor {
        if let Some(leaf) = self.leaf { assert_eq!(leaf.position, position); return CappedGapAnchor { leaf, path: Vec::new() }; }
        let children = self.children.as_ref().unwrap(); let side = usize::from(position >= children[1].interval.start);
        let mut proof = children[side].anchor(position, key);
        proof.path.push(CappedGapStep { branch: self.kind(), sibling: if side == 1 {
            CappedGapSibling::Earlier(children[0].root)
        } else { CappedGapSibling::Later(children[1].exclusion(key)) } }); proof
    }
}

pub(crate) struct Fixture {
    pub context: CappedChainContext, pub leaves: Vec<SetChainLeaf>, pub distinct: Vec<usize>,
    pub tree: Node, pub folds: SetFoldPublisher, pub cuts: Vec<usize>, pub snapshots: BTreeMap<usize, HeadSnapshot>,
}
impl Fixture {
    pub fn new(source: Vec<Event>) -> Self { Self::for_log([143; 32], source) }
    pub fn for_log(log: Hash, mut source: Vec<Event>) -> Self {
        let context = CappedChainContext::new(log);
        let inner_log = hash(&[b"ats-capped-chain/profile/v1\0", &log, &1u64.to_be_bytes()]);
        assert_eq!(context.binding(), old::binding(inner_log));
        assert_ne!(context.binding(), old::binding(log));
        let capacity = (source.len() + 4).next_power_of_two();
        source.extend((source.len()..capacity).map(|i| event(i, i % 5)));
        let leaves = old::leaves(inner_log, &source);
        let mut distinct = vec![0]; let mut heads = BTreeMap::new();
        let mut cuts = Vec::new(); let mut snapshots = BTreeMap::new(); let mut next = 0;
        for count in 0..=leaves.len() {
            if count > 0 { let v = leaves[count - 1]; heads.insert(v.event.key, v); distinct.push(heads.len()); }
            if count == next {
                let mut builder = HeadSnapshotBuilder::new(context.chain(), count, heads.len(), HeadSnapshotMode::Table).unwrap();
                for &head in heads.values() { builder.push(head).unwrap(); }
                let (HeadSnapshotProduct::Table(table), _) = builder.finish().unwrap() else { unreachable!() };
                snapshots.insert(count, table); cuts.push(count); next += heads.len().max(1);
            }
        }
        let tree = Node::build(context.binding(), &leaves, &distinct,
            Interval { start: 0, height: capacity.trailing_zeros() });
        Self { context, leaves, distinct, tree, cuts, snapshots, folds: SetFoldPublisher::new(context.chain(), SetFoldMode::Historical) }
    }
    pub fn publish_to(&mut self, count: usize) {
        for t in self.folds.current().unwrap().count + 1..=count {
            let cp = self.folds.advance(t, |i| Some(self.tree.find(i).root)).unwrap();
            let mut folded = hash(&[b"ats-counter/peak-empty/v1\0", &self.context.binding()]);
            for i in cover(0, t, t) {
                folded = hash(&[b"ats-counter/peak-fold/v1\0", &self.context.binding(), &(i.start as u64).to_be_bytes(),
                    &(i.height as u64).to_be_bytes(), &folded, &self.tree.find(i).root]);
            }
            assert_eq!(cp, Checkpoint { count: t, root: hash(&[b"ats-counter/checkpoint/v2\0",
                &self.context.binding(), &(t as u64).to_be_bytes(), &folded]) });
        }
    }
    pub fn endpoint(&self, count: usize) -> CappedEndpoint {
        let stage = self.cuts.partition_point(|&b| b <= count) - 1;
        let b = self.cuts[stage]; let s = self.cuts[stage.saturating_sub(1)];
        CappedEndpoint { chronology: self.folds.checkpoint(count).unwrap(), snapshot: self.snapshots[&s].root(),
            distinct: self.distinct[count], stage_start: b, stage_distinct: self.distinct[b] }
    }
    pub fn cp(&self, count: usize) -> Checkpoint {
        let e = self.endpoint(count); let cp = endpoint_hash(self.context.binding(), e);
        assert_eq!(e.checkpoint(self.context), Some(cp)); cp
    }
    pub fn gap(&self, count: usize, key: &Hash, position: Option<usize>) -> CappedGapProof {
        let intervals = cover(0, count, count);
        let at = position.map(|p| intervals.iter().position(|i| i.start <= p && p < i.end().unwrap()).unwrap());
        let start = at.map_or(0, |i| intervals[i].start);
        CappedGapProof { prefix: self.folds.prefix_before(count, start).unwrap().0,
            anchor: at.map(|i| self.tree.find(intervals[i]).anchor(position.unwrap(), key)),
            later: intervals[at.map_or(0, |i| i + 1)..].iter().map(|&i| self.tree.find(i).exclusion(key)).collect() }
    }
    pub fn query(&self, count: usize, key: &Hash) -> CappedQueryProof {
        let endpoint = self.endpoint(count);
        let recent = self.leaves[..count].iter().rposition(|v| v.event.key == *key)
            .filter(|&p| p >= endpoint.snapshot.cut);
        let claim = if let Some(position) = recent { CappedClaim::Recent(self.gap(count, key, Some(position))) }
        else { CappedClaim::Snapshot { range: self.gap(count, key, endpoint.snapshot.cut.checked_sub(1)),
            head: self.snapshots[&endpoint.snapshot.cut].query(key).unwrap().0 } };
        CappedQueryProof { endpoint, claim }
    }
    pub fn values(&self, count: usize, key: &Hash) -> Vec<Occurrence> {
        self.leaves[..count].iter().filter(|v| v.event.key == *key)
            .map(|v| Occurrence { position: v.position, record: v.event.record }).collect()
    }
    pub fn source(&self, count: usize, position: usize) -> CappedSourceQuery {
        let intervals = cover(0, count, count);
        let at = intervals.iter().position(|i| i.start <= position && position < i.end().unwrap()).unwrap();
        CappedSourceQuery { endpoint: self.endpoint(count), source: CappedOriginalSourceProof {
            prefix: self.folds.prefix_before(count, intervals[at].start).unwrap().0,
            source: self.tree.find(intervals[at]).source(position),
            later_roots: intervals[at + 1..].iter().map(|&i| self.tree.find(i).root).collect() } }
    }
    pub fn extension(&self, old: usize, new: usize) -> CappedExtensionProof {
        let prior = cover(0, old, old); let suffix = cover(old, new, new);
        let mut stack = Vec::<Interval>::new(); let mut merge_branches = Vec::new();
        for i in prior.iter().chain(&suffix) {
            stack.push(*i);
            while stack.len() >= 2 {
                let n = stack.len(); let a = stack[n - 2]; let b = stack[n - 1]; let mass = 1usize << (a.height + 1);
                if a.height != b.height || a.start % mass != 0 || a.start + 2 * mass > new { break; }
                let p = Interval { start: a.start, height: a.height + 1 };
                merge_branches.push(self.tree.find(p).kind()); stack.truncate(n - 2); stack.push(p);
            }
        }
        assert_eq!(stack, cover(0, new, new));
        CappedExtensionProof { old: self.endpoint(old), new: self.endpoint(new), chronology: CappedOriginalExtensionProof {
            old_roots: prior.into_iter().map(|i| self.tree.find(i).root).collect(),
            suffix_roots: suffix.into_iter().map(|i| self.tree.find(i).root).collect(), merge_branches } }
    }
}
