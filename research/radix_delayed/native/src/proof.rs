use crate::{Archive, CAPACITY, Result, Summary, require};

#[derive(Clone, Debug)]
pub struct PathStep {
    /// Slot of the opened child in its parent. Other children remain in order.
    pub slot: u8,
    pub siblings: Vec<Summary>,
}
#[derive(Clone, Debug, Default)]
pub struct InclusionProof { pub steps: Vec<PathStep> }
impl InclusionProof {
    /// u64 step count, one combined arity/slot byte per step, sized digests.
    /// This is a specified logical format; no network parser is supplied.
    pub fn logical_bytes(&self) -> usize {
        8 + self.steps.iter().map(|step| 1 + 56*step.siblings.len()).sum::<usize>()
    }
    pub fn siblings(&self) -> usize { self.steps.iter().map(|step| step.siblings.len()).sum() }
}

#[derive(Clone, Debug, Default)]
pub struct ConsistencyProof {
    pub cut: Vec<Summary>,
    /// Bytecode: 0 consumes one cut item; 2 or 3 joins that many stack items.
    pub old: Vec<u8>,
    pub new: Vec<u8>,
    /// Prover instrumentation, neither serialized nor trusted by verification.
    pub refinement_splits: usize,
}
impl ConsistencyProof {
    /// Three u64 vector lengths and a byte per closing operation. This charges
    /// the deliberately simple encoding rather than claiming free topology.
    pub fn logical_bytes(&self) -> usize { 24 + 56*self.cut.len() + self.old.len() + self.new.len() }
    pub fn generation_node_visits(&self) -> usize {
        self.refinement_splits + self.old.len() + self.new.len()
    }
}

impl<const B: usize> Archive<B> {
    pub fn inclusion(&self, size: u64, index: u64) -> Result<InclusionProof> {
        require(index < size && size <= self.len(), "inclusion endpoint/index")?;
        let mut id = self.roots[size as usize-1];
        let mut at = index;
        let mut steps = Vec::new();
        while self.nodes[id].arity != 0 {
            let node = &self.nodes[id];
            let mut child = None;
            let mut siblings = Vec::with_capacity(node.arity as usize-1);
            for slot in 0..node.arity as usize {
                let child_id = node.children[slot];
                let summary = self.nodes[child_id].summary;
                if child.is_none() && at < summary.size {
                    child = Some((slot, child_id));
                } else {
                    if child.is_none() { at -= summary.size; }
                    siblings.push(summary);
                }
            }
            let (slot, child_id) = child.ok_or("path child coverage")?;
            steps.push(PathStep { slot: slot as u8, siblings });
            id = child_id;
        }
        require(at == 0 && self.nodes[id].summary.size == 1, "internal leaf count")?;
        steps.reverse();
        Ok(InclusionProof { steps })
    }

    fn split(&self, stack: &mut Vec<usize>) -> Result<()> {
        let id = stack.pop().ok_or("empty refinement stack")?;
        let node = &self.nodes[id];
        require(node.arity >= 2, "conflicting prefix leaf")?;
        stack.extend(node.children[..node.arity as usize].iter().rev().copied());
        Ok(())
    }
    fn program(&self, id: usize, cut: &[Summary], at: &mut usize, out: &mut Vec<u8>) -> Result<()> {
        let node = &self.nodes[id];
        if cut.get(*at) == Some(&node.summary) {
            out.push(0);
            *at += 1;
            return Ok(());
        }
        require(node.arity >= 2, "cut is not a refinement")?;
        for &child in &node.children[..node.arity as usize] {
            self.program(child, cut, at, out)?;
        }
        out.push(node.arity);
        Ok(())
    }
    pub fn consistency(&self, old: u64, new: u64) -> Result<ConsistencyProof> {
        require(old <= new && new <= self.len(), "consistency endpoints")?;
        if old == 0 || old == new { return Ok(ConsistencyProof::default()); }
        let old_root = self.roots[old as usize-1];
        let new_root = self.roots[new as usize-1];
        let mut a = vec![old_root];
        let mut b = vec![new_root];
        let mut proof = ConsistencyProof::default();
        while let Some(&left) = a.last() {
            let right = *b.last().ok_or("incomplete new frontier")?;
            let x = self.nodes[left].summary;
            let y = self.nodes[right].summary;
            if x == y {
                proof.cut.push(x); a.pop(); b.pop();
            } else {
                if x.size >= y.size { self.split(&mut a)?; } else { self.split(&mut b)?; }
                proof.refinement_splits += 1;
            }
        }
        let old_count = proof.cut.len();
        while let Some(id) = b.pop() { proof.cut.push(self.nodes[id].summary); }
        let mut at = 0;
        self.program(old_root, &proof.cut[..old_count], &mut at, &mut proof.old)?;
        require(at == old_count, "old closing coverage")?;
        at = 0;
        self.program(new_root, &proof.cut, &mut at, &mut proof.new)?;
        require(at == proof.cut.len(), "new closing coverage")?;
        Ok(proof)
    }
}

/// Detached verifier: it has no access to source records, archive nodes,
/// canonical tree shapes, the append manager, or previously verified queries.
#[derive(Clone, Copy)]
pub struct Verifier { context: [u8; 32] }
impl Verifier {
    pub fn new(context: [u8; 32]) -> Self { Self { context } }
    fn checkpoint(&self, cp: Summary) -> Result<()> {
        require(cp.size <= CAPACITY, "checkpoint capacity")?;
        require(cp.size != 0 || cp == Summary::empty(&self.context), "empty root")
    }
    pub fn inclusion(&self, cp: Summary, index: u64, record: &[u8], proof: &InclusionProof) -> Result<()> {
        self.checkpoint(cp)?;
        require(index < cp.size, "inclusion position")?;
        // Explicit capacity-wide resource cap, not a theorem about recency.
        require(proof.steps.len() <= 256, "path resource limit")?;
        let mut current = Summary::leaf(&self.context, record);
        let mut at = 0u64;
        for step in &proof.steps {
            let arity = step.siblings.len()+1;
            require(matches!(arity, 2 | 3), "path arity")?;
            let slot = step.slot as usize;
            require(slot < arity, "child slot")?;
            let mut children = [current; 3];
            let mut sibling = 0;
            for (i, child) in children[..arity].iter_mut().enumerate() {
                if i == slot { continue; }
                *child = step.siblings[sibling];
                sibling += 1;
                if i < slot { at = at.checked_add(child.size).ok_or("position overflow")?; }
            }
            current = Summary::join(&self.context, &children[..arity])?;
            require(current.size <= cp.size, "path exceeds checkpoint")?;
        }
        require(current == cp && at == index, "inclusion root/position mismatch")
    }
    fn close(&self, cut: &[Summary], program: &[u8]) -> Result<Summary> {
        let maximum = cut.len().checked_mul(2).and_then(|x| x.checked_sub(1)).ok_or("closing dimensions")?;
        require(program.len() <= maximum, "closing operation bound")?;
        let mut stack: Vec<Summary> = Vec::new();
        let mut cursor = 0;
        for &op in program {
            match op {
                0 => {
                    let node = *cut.get(cursor).ok_or("extra closing push")?;
                    require(node.size > 0, "zero-size cut")?;
                    stack.push(node); cursor += 1;
                }
                2 | 3 => {
                    let begin = stack.len().checked_sub(op as usize).ok_or("closing stack underflow")?;
                    let node = Summary::join(&self.context, &stack[begin..])?;
                    stack.truncate(begin); stack.push(node);
                }
                _ => return Err("closing opcode"),
            }
        }
        require(cursor == cut.len() && stack.len() == 1, "incomplete closing program")?;
        Ok(stack[0])
    }
    pub fn consistency(&self, old: Summary, new: Summary, proof: &ConsistencyProof) -> Result<()> {
        self.checkpoint(old)?;
        self.checkpoint(new)?;
        require(old.size <= new.size, "rollback")?;
        if old.size == 0 || old.size == new.size {
            require(proof.cut.is_empty() && proof.old.is_empty() && proof.new.is_empty(), "nonempty trivial proof")?;
            return require(old.size == 0 || old == new, "equal-size conflict");
        }
        // Work is linear in supplied proof length. A network layer must impose
        // a frame bound before allocation; that layer is outside this screen.
        let mut total = 0u64;
        let mut old_count = None;
        for (i, node) in proof.cut.iter().enumerate() {
            require(node.size > 0, "zero-size cut")?;
            total = total.checked_add(node.size).ok_or("cut size overflow")?;
            require(total <= new.size, "cut exceeds checkpoint")?;
            if total == old.size { old_count = Some(i+1); }
        }
        require(total == new.size, "cut coverage")?;
        let count = old_count.ok_or("cut crosses old boundary")?;
        require(self.close(&proof.cut[..count], &proof.old)? == old, "old root mismatch")?;
        require(self.close(&proof.cut, &proof.new)? == new, "new root mismatch")
    }
}
