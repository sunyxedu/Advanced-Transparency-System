use crate::{CAPACITY, CompactArchive, ConsistencyProof, InclusionProof, PathStep, Program, Result,
            Summary, Verifier, require, view::View};
use std::sync::Arc;

#[derive(Clone, Debug, Default)]
pub struct DigestProof { pub hashes: Vec<[u8;48]> }
impl DigestProof { pub fn logical_bytes(&self) -> usize { 8+48*self.hashes.len() } }

impl<const B: usize> CompactArchive<B> {
    pub fn inclusion(&self, size: u64, index: u64) -> Result<InclusionProof> {
        require(index < size && size <= self.len(), "inclusion endpoint/index")?;
        let mut view = View::<B>::new();
        let mut id = view.root(size,&self.program)?;
        let mut steps = Vec::new();
        while view.nodes[id].size > 1 {
            let children = view.children(id)?;
            let slot = children.iter().position(|&child| {
                let node = view.nodes[child]; node.start <= index && index-node.start < node.size
            }).ok_or("inclusion shape coverage")?;
            let mut siblings = Vec::new();
            for (i,&child) in children.iter().enumerate() {
                if i != slot { siblings.push(view.summary(child,self,size)?); }
            }
            steps.push(PathStep { slot: slot as u8, siblings });
            id = children[slot];
        }
        require(view.nodes[id].start == index, "inclusion leaf position")?;
        steps.reverse();
        Ok(InclusionProof { steps })
    }
    pub fn consistency(&self, old: u64, new: u64) -> Result<ConsistencyProof> {
        require(old <= new && new <= self.len(), "consistency endpoints")?;
        if old == 0 || old == new { return Ok(ConsistencyProof::default()); }
        let mut view = View::<B>::new();
        let a = view.root(old,&self.program)?;
        let b = view.root(new,&self.program)?;
        let plan = view.cut(a,b)?;
        let cut = plan.cut.into_iter().map(|id| view.summary(id,self,new)).collect::<Result<_>>()?;
        Ok(ConsistencyProof { cut, old: plan.old, new: plan.new, refinement_splits: plan.splits })
    }
    pub fn canonical_inclusion(&self, size: u64, index: u64) -> Result<DigestProof> {
        let proof = self.inclusion(size,index)?;
        Ok(DigestProof { hashes: proof.steps.into_iter().flat_map(|step| step.siblings.into_iter().map(|s| s.digest)).collect() })
    }
    pub fn canonical_consistency(&self, old: u64, new: u64) -> Result<DigestProof> {
        Ok(DigestProof { hashes: self.consistency(old,new)?.cut.into_iter().map(|s| s.digest).collect() })
    }
}

/// Public deterministic topology replaces structural fields on the wire.
/// Building that topology costs O(log n) expected metadata work, even for
/// latest-item and one-append proofs; it is charged by the benchmark.
pub struct CanonicalVerifier<const B: usize> {
    inner: Verifier,
    program: Arc<Program>,
}
impl<const B: usize> CanonicalVerifier<B> {
    pub fn new(context: [u8;32], program: Arc<Program>) -> Self {
        Self { inner: Verifier::new(context), program }
    }
    pub fn inclusion(&self, cp: Summary, index: u64, record: &[u8], proof: &DigestProof) -> Result<()> {
        require(index < cp.size && cp.size <= CAPACITY, "inclusion endpoint/index")?;
        let mut view = View::<B>::new();
        let mut id = view.root(cp.size,&self.program)?;
        let mut steps = Vec::new();
        while view.nodes[id].size > 1 {
            let children = view.children(id)?;
            let slot = children.iter().position(|&child| {
                let node = view.nodes[child]; node.start <= index && index-node.start < node.size
            }).ok_or("inclusion shape coverage")?;
            let sizes = children.iter().enumerate().filter(|&(i,_)| i != slot)
                .map(|(_, &child)| view.nodes[child].size).collect::<Vec<_>>();
            steps.push((slot,sizes));
            id = children[slot];
        }
        steps.reverse();
        let expected: usize = steps.iter().map(|(_,sizes)| sizes.len()).sum();
        require(proof.hashes.len() == expected, "inclusion digest count")?;
        let mut at = 0;
        let steps = steps.into_iter().map(|(slot,sizes)| {
            let siblings = sizes.into_iter().map(|size| {
                let digest = proof.hashes[at]; at += 1; Summary { size, digest }
            }).collect();
            PathStep { slot: slot as u8, siblings }
        }).collect();
        self.inner.inclusion(cp,index,record,&InclusionProof { steps })
    }
    pub fn consistency(&self, old: Summary, new: Summary, proof: &DigestProof) -> Result<()> {
        require(old.size <= new.size && new.size <= CAPACITY, "consistency endpoints")?;
        if old.size == 0 || old.size == new.size {
            require(proof.hashes.is_empty(), "nonempty trivial proof")?;
            return self.inner.consistency(old,new,&ConsistencyProof::default());
        }
        let mut view = View::<B>::new();
        let a = view.root(old.size,&self.program)?;
        let b = view.root(new.size,&self.program)?;
        let plan = view.cut(a,b)?;
        require(proof.hashes.len() == plan.cut.len(), "consistency digest count")?;
        let cut = plan.cut.iter().zip(&proof.hashes).map(|(&id,&digest)| Summary { size: view.nodes[id].size, digest }).collect();
        self.inner.consistency(old,new,&ConsistencyProof {
            cut, old: plan.old, new: plan.new, refinement_splits: 0,
        })
    }
}
