use crate::{Algorithm, Belt, Result, Summary, require};
#[derive(Clone, Debug)]
pub struct Sibling<A: Algorithm> {
    pub summary: Summary<A>,
    pub left: bool,
}
#[derive(Clone, Debug)]
pub struct InclusionProof<A: Algorithm> {
    pub siblings: Vec<Sibling<A>>,
}
impl<A: Algorithm> InclusionProof<A> {
    pub fn logical_bytes(&self) -> usize {
        8 + self.siblings.len() * (9 + A::BYTES)
    }
}
/// Postorder: zero consumes the next cut element, one joins the last two values.
/// The operation count is derived from the number of leaves, not prover input.
#[derive(Clone, Debug, Default)]
pub struct Program {
    pub bytes: Vec<u8>,
    bits: usize,
}
impl Program {
    fn push(&mut self, join: bool) {
        if self.bits % 8 == 0 {
            self.bytes.push(0);
        }
        self.bytes[self.bits / 8] |= u8::from(join) << (self.bits % 8);
        self.bits += 1;
    }
}
#[derive(Clone, Debug, Default)]
pub struct ConsistencyProof<A: Algorithm> {
    pub cut: Vec<Summary<A>>,
    pub old: Program,
    pub new: Program,
    /// Instrumentation only; neither serialized nor trusted by verification.
    pub refinement_splits: usize,
}
impl<A: Algorithm> ConsistencyProof<A> {
    pub fn logical_bytes(&self) -> usize {
        8 + self.cut.len() * (8 + A::BYTES) + self.old.bytes.len() + self.new.bytes.len()
    }
    pub fn generation_node_visits(&self) -> usize {
        self.refinement_splits + self.old.bits + self.new.bits
    }
}
impl<A: Algorithm> Belt<A> {
    pub fn inclusion(&self, size: u64, index: u64) -> Result<InclusionProof<A>> {
        require(
            index < size && size <= self.len(),
            "inclusion endpoint/index",
        )?;
        let mut id = self.roots[size as usize - 1];
        let mut at = index;
        let mut siblings = Vec::new();
        while let Some((left, right)) = self.nodes[id].children {
            let a = self.nodes[left].summary;
            if at < a.size {
                siblings.push(Sibling {
                    summary: self.nodes[right].summary,
                    left: false,
                });
                id = left;
            } else {
                at -= a.size;
                siblings.push(Sibling {
                    summary: a,
                    left: true,
                });
                id = right;
            }
        }
        require(
            at == 0 && self.nodes[id].summary.size == 1,
            "internal leaf count",
        )?;
        siblings.reverse();
        Ok(InclusionProof { siblings })
    }
    fn split(&self, stack: &mut Vec<usize>) -> Result<()> {
        let id = stack.pop().ok_or("empty refinement stack")?;
        let (a, b) = self.nodes[id].children.ok_or("conflicting prefix leaf")?;
        stack.push(b);
        stack.push(a);
        Ok(())
    }
    fn program(
        &self,
        id: usize,
        cut: &[Summary<A>],
        at: &mut usize,
        out: &mut Program,
    ) -> Result<()> {
        if cut.get(*at) == Some(&self.nodes[id].summary) {
            out.push(false);
            *at += 1;
            return Ok(());
        }
        let (a, b) = self.nodes[id].children.ok_or("cut is not a refinement")?;
        self.program(a, cut, at, out)?;
        self.program(b, cut, at, out)?;
        out.push(true);
        Ok(())
    }
    pub fn consistency(&self, old: u64, new: u64) -> Result<ConsistencyProof<A>> {
        require(old <= new && new <= self.len(), "consistency endpoints")?;
        if old == 0 || old == new {
            return Ok(ConsistencyProof::default());
        }
        let old_root = self.roots[old as usize - 1];
        let new_root = self.roots[new as usize - 1];
        let mut a = vec![old_root];
        let mut b = vec![new_root];
        let mut proof = ConsistencyProof::default();
        while let Some(&left) = a.last() {
            let right = *b.last().ok_or("incomplete new frontier")?;
            let x = self.nodes[left].summary;
            let y = self.nodes[right].summary;
            if x == y {
                proof.cut.push(x);
                a.pop();
                b.pop();
            } else {
                if x.size >= y.size {
                    self.split(&mut a)?;
                } else {
                    self.split(&mut b)?;
                }
                proof.refinement_splits += 1;
            }
        }
        let old_count = proof.cut.len();
        while let Some(id) = b.pop() {
            proof.cut.push(self.nodes[id].summary);
        }
        let mut at = 0;
        self.program(old_root, &proof.cut[..old_count], &mut at, &mut proof.old)?;
        require(at == old_count, "old program did not consume cut")?;
        at = 0;
        self.program(new_root, &proof.cut, &mut at, &mut proof.new)?;
        require(at == proof.cut.len(), "new program did not consume cut")?;
        require(
            proof.refinement_splits == old_count + proof.cut.len() - 2,
            "refinement accounting",
        )?;
        Ok(proof)
    }
}
#[derive(Clone, Copy)]
pub struct Verifier<A: Algorithm> {
    context: [u8; 32],
    marker: std::marker::PhantomData<A>,
}
impl<A: Algorithm> Verifier<A> {
    pub fn new(context: [u8; 32]) -> Self {
        Self {
            context,
            marker: std::marker::PhantomData,
        }
    }
    fn checkpoint(&self, cp: Summary<A>) -> Result<()> {
        require(cp.size < u64::MAX / 8, "checkpoint capacity")?;
        require(
            cp.size != 0 || cp == Summary::empty(&self.context),
            "empty root",
        )
    }
    pub fn inclusion(
        &self,
        cp: Summary<A>,
        index: u64,
        record: &[u8],
        proof: &InclusionProof<A>,
    ) -> Result<()> {
        self.checkpoint(cp)?;
        require(index < cp.size, "inclusion position")?;
        let l = (cp.size - index).ilog2() as usize;
        // One shared verifier for both benchmark topologies. This is a resource
        // limit; binding follows from the size-bound hash computations below.
        let bound = (2 * l + 3).max(l + 4 * (l + 1).ilog2() as usize + 7 + 2 * 8);
        require(proof.siblings.len() <= bound, "inclusion path bound")?;
        let mut current = Summary::leaf(&self.context, record);
        let mut at = 0u64;
        for sibling in &proof.siblings {
            current = if sibling.left {
                at = at
                    .checked_add(sibling.summary.size)
                    .ok_or("position overflow")?;
                Summary::join(&self.context, sibling.summary, current)?
            } else {
                Summary::join(&self.context, current, sibling.summary)?
            };
            require(current.size <= cp.size, "path exceeds checkpoint")?;
        }
        require(
            current == cp && at == index,
            "inclusion root/position mismatch",
        )
    }
    fn close(&self, cut: &[Summary<A>], program: &Program) -> Result<Summary<A>> {
        let operations = cut
            .len()
            .checked_mul(2)
            .and_then(|x| x.checked_sub(1))
            .ok_or("closing dimensions")?;
        require(
            program.bytes.len() == operations.div_ceil(8),
            "closing byte length",
        )?;
        if operations % 8 != 0 {
            require(
                program.bytes.last().unwrap() >> (operations % 8) == 0,
                "closing padding",
            )?;
        }
        let mut stack = Vec::new();
        let mut cursor = 0;
        for i in 0..operations {
            if program.bytes[i / 8] >> (i % 8) & 1 == 0 {
                let leaf = *cut.get(cursor).ok_or("extra closing push")?;
                require(leaf.size > 0, "zero-size cut")?;
                stack.push(leaf);
                cursor += 1;
            } else {
                let right = stack.pop().ok_or("closing stack underflow")?;
                let left = stack.pop().ok_or("closing stack underflow")?;
                stack.push(Summary::join(&self.context, left, right)?);
            }
        }
        require(
            cursor == cut.len() && stack.len() == 1,
            "incomplete closing program",
        )?;
        Ok(stack[0])
    }
    pub fn consistency(
        &self,
        old: Summary<A>,
        new: Summary<A>,
        proof: &ConsistencyProof<A>,
    ) -> Result<()> {
        self.checkpoint(old)?;
        self.checkpoint(new)?;
        require(old.size <= new.size, "rollback")?;
        if old.size == 0 || old.size == new.size {
            require(
                proof.cut.is_empty() && proof.old.bytes.is_empty() && proof.new.bytes.is_empty(),
                "nonempty trivial proof",
            )?;
            return require(old.size == 0 || old == new, "equal-size conflict");
        }
        // Runtime on malformed inputs is linear in their supplied length. The
        // network parser must impose its own frame budget before allocation.
        let mut total = 0u64;
        let mut old_count = None;
        for (i, node) in proof.cut.iter().enumerate() {
            require(node.size > 0, "zero-size cut")?;
            total = total.checked_add(node.size).ok_or("cut size overflow")?;
            require(total <= new.size, "cut exceeds checkpoint")?;
            if total == old.size {
                old_count = Some(i + 1);
            }
        }
        require(total == new.size, "cut coverage")?;
        let count = old_count.ok_or("cut crosses old boundary")?;
        require(
            self.close(&proof.cut[..count], &proof.old)? == old,
            "old root mismatch",
        )?;
        require(
            self.close(&proof.cut, &proof.new)? == new,
            "new root mismatch",
        )
    }
}
