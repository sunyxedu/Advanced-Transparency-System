use crate::{CAPACITY, Mode, Result, Summary, require};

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
    pub fn branch_blocks(&self) -> usize {
        self.steps.iter().map(|step| if step.siblings.len()==1 { 1 } else { 2 }).sum()
    }
}

#[derive(Clone, Debug, Default)]
pub struct ConsistencyProof {
    pub cut: Vec<Summary>,
    /// Bytecode: 0 consumes one cut item; 2, 3 or 4 joins that many stack items.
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
    pub fn closure_blocks(&self) -> usize {
        self.old.iter().chain(&self.new).map(|&op| match op { 0=>0,2=>1,3|4=>2,_=>0 }).sum()
    }
}

/// Detached verifier: it has no access to source records, archive nodes,
/// canonical tree shapes, the append manager, or previously verified queries.
#[derive(Clone, Copy)]
pub struct Verifier { context: [u8; 32], radix: usize, levels: usize, mode: Mode }
impl Verifier {
    pub fn new(context: [u8; 32], radix: usize, levels: usize, mode: Mode) -> Self {
        assert!((2..=4).contains(&radix) && levels <= 20);
        Self { context, radix, levels, mode }
    }
    pub(crate) fn wrap(&self, raw: Summary) -> Result<Summary> { raw.wrap(&self.context,self.radix,self.levels,self.mode) }
    pub(crate) fn checkpoint(&self, cp: Summary) -> Result<()> {
        require(cp.size <= CAPACITY, "checkpoint capacity")?;
        require(cp.size != 0 || cp == self.wrap(Summary::empty(&self.context))?, "empty root")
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
            require(arity == 2 || arity == self.radix, "path arity")?;
            let slot = step.slot as usize;
            require(slot < arity, "child slot")?;
            let mut children = [current; 4];
            let mut sibling = 0;
            for (i, child) in children[..arity].iter_mut().enumerate() {
                if i == slot { continue; }
                *child = step.siblings[sibling];
                sibling += 1;
                if i < slot { at = at.checked_add(child.size).ok_or("position overflow")?; }
            }
            current = Summary::join(&children[..arity])?;
            require(current.size <= cp.size, "path exceeds checkpoint")?;
        }
        require(self.wrap(current)? == cp && at == index, "inclusion root/position mismatch")
    }
    pub(crate) fn close(&self, cut: &[Summary], program: &[u8]) -> Result<Summary> {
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
                op if op == 2 || op as usize == self.radix => {
                    let begin = stack.len().checked_sub(op as usize).ok_or("closing stack underflow")?;
                    let node = Summary::join(&stack[begin..])?;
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
        require(self.wrap(self.close(&proof.cut[..count], &proof.old)?)? == old, "old root mismatch")?;
        require(self.wrap(self.close(&proof.cut, &proof.new)?)? == new, "new root mismatch")
    }
}
