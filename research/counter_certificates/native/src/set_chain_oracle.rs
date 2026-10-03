//! Test-only source-scanned tree with literal profile/chain/chronology bytes.
//! Packed cells use the separately checked primitive, not the interval job.
use std::collections::{BTreeMap, BTreeSet};
use sha2::{Digest, Sha256};
use crate::*;

pub(crate) fn hash(parts: &[&[u8]]) -> Hash {
    let mut h = Sha256::new(); for part in parts { h.update(part); } h.finalize().into()
}
pub(crate) fn binding(log: Hash) -> Hash {
    hash(&[b"ats-set-chain/profile/v1\0", &log, &256u16.to_be_bytes(), &[0]])
}
pub(crate) fn leaves(log: Hash, source: &[Event]) -> Vec<SetChainLeaf> {
    let context = binding(log); let mut heads = BTreeMap::<Hash, (usize, Hash)>::new();
    source.iter().enumerate().map(|(position, &event)| {
        let (previous_count, previous) = heads.get(&event.key).copied().unwrap_or_else(||
            (0, hash(&[b"ats-set-chain/empty/v1\0", &context, &event.key])));
        let count = previous_count + 1;
        let chain = hash(&[b"ats-set-chain/step/v1\0", &context, &event.key, &(count as u64).to_be_bytes(),
            &previous, &(position as u64).to_be_bytes(), &event.record]);
        heads.insert(event.key, (count, chain)); SetChainLeaf { position, event, count, chain }
    }).collect()
}
pub(crate) fn leaf_hash(context: Hash, leaf: SetChainLeaf) -> Hash {
    hash(&[b"ats-set-chain/leaf/v1\0", &context, &(leaf.position as u64).to_be_bytes(),
        &leaf.event.key, &leaf.event.record, &(leaf.count as u64).to_be_bytes(), &leaf.chain])
}
pub(crate) fn branch(context: Hash, interval: Interval, set: PackedSetRoot, children: [Hash; 2]) -> Hash {
    let set_hash = hash(&[b"ats-packed-set/root/v1\0", &context, &(set.distinct as u64).to_be_bytes(), &set.seed, &set.hash]);
    hash(&[b"ats-set-chain/branch/v1\0", &context, &(interval.start as u64).to_be_bytes(),
        &(interval.height as u64).to_be_bytes(), &set_hash, &children[0], &children[1]])
}
pub(crate) fn seed(interval: Interval, trial: usize) -> Hash {
    hash(&[b"set-chain-test-seed", &(interval.start as u64).to_be_bytes(),
        &(interval.height as u64).to_be_bytes(), &(trial as u64).to_be_bytes()])
}
pub(crate) fn table(interval: Interval, keys: Vec<Hash>) -> (PackedSetTable, usize) {
    for trial in 0..128 {
        let mut job = PackedSetJob::new(keys.clone(), seed(interval, trial), PackedSetMode::Table).unwrap();
        job.advance_graph(usize::MAX).unwrap(); if job.is_cyclic() { continue; }
        job.advance_encoding(usize::MAX).unwrap();
        let PackedSetProduct::Table(table) = job.finish().unwrap() else { unreachable!() };
        return (table, trial + 1);
    }
    panic!("finite fixture did not find a forest");
}
pub(crate) struct Node {
    pub interval: Interval, pub root: Hash, pub set: Option<PackedSetTable>,
    pub children: Option<Box<[Node; 2]>>, pub leaf: Option<SetChainLeaf>,
}
impl Node {
    pub fn build(context: Hash, values: &[SetChainLeaf], interval: Interval) -> Self {
        let end = interval.end().unwrap(); assert!(end <= values.len());
        if interval.height == 0 {
            let leaf = values[interval.start];
            return Self { interval, root: leaf_hash(context, leaf), set: None, children: None, leaf: Some(leaf) };
        }
        let keys: BTreeSet<_> = values[interval.start..end].iter().map(|leaf| leaf.event.key).collect();
        let (a, b) = interval.children().unwrap();
        let children = Box::new([Self::build(context, values, a), Self::build(context, values, b)]);
        let (set, _) = table(interval, keys.into_iter().collect());
        let root = branch(context, interval, set.root(), [children[0].root, children[1].root]);
        Self { interval, root, set: Some(set), children: Some(children), leaf: None }
    }
    pub fn source(&self, position: usize) -> SetChainSourceProof {
        assert!(position >= self.interval.start && position < self.interval.end().unwrap());
        if let Some(leaf) = self.leaf { return SetChainSourceProof { leaf, path: Vec::new() }; }
        let children = self.children.as_ref().unwrap();
        let side = usize::from(position >= children[1].interval.start);
        let mut proof = children[side].source(position);
        proof.path.push(SetChainStep { set: self.set.as_ref().unwrap().root(), sibling: children[1 - side].root }); proof
    }
    pub fn exclusion(&self, key: &Hash) -> SetChainExclusion {
        if let Some(leaf) = self.leaf { return SetChainExclusion::Leaf(leaf); }
        let table = self.set.as_ref().unwrap(); let slot = table.slot(key);
        let owner = if slot.occupied {
            let position = (self.interval.start..self.interval.end().unwrap())
                .find(|&position| table.slot(&self.source(position).leaf.event.key) == slot).unwrap();
            let source = self.source(position); let slot = table.open(&source.leaf.event.key);
            Some(SetChainOwner { source, slot })
        } else { None };
        let children = self.children.as_ref().unwrap();
        SetChainExclusion::Branch { set: table.root(), children: [children[0].root, children[1].root], query: table.open(key), owner }
    }
    pub fn visit(&self, f: &mut impl FnMut(&Self)) {
        f(self); if let Some(children) = &self.children { children[0].visit(f); children[1].visit(f); }
    }
}
