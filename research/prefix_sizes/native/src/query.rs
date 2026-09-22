use crate::{Archive, ConsistencyProof, InclusionProof, PathStep, Result, Summary, require};

impl Archive {
    pub fn inclusion(&self, size: u64, index: u64) -> Result<InclusionProof> {
        require(index < size && size <= self.len(), "inclusion endpoint/index")?;
        let mut id = self.roots[size as usize-1];
        let mut at = index;
        let mut steps = Vec::new();
        while !self.children(id).is_empty() {
            let children = self.children(id);
            let mut child = None;
            let mut siblings = Vec::with_capacity(children.len()-1);
            for slot in 0..children.len() {
                let child_id = children[slot];
                let summary = self.summary(child_id);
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
        require(at == 0 && self.summary(id).size == 1, "internal leaf count")?;
        steps.reverse();
        Ok(InclusionProof { steps })
    }

    fn split(&self, stack: &mut Vec<usize>) -> Result<()> {
        let id = stack.pop().ok_or("empty refinement stack")?;
        let children = self.children(id);
        require(children.len() >= 2, "conflicting prefix leaf")?;
        stack.extend(children[..].iter().rev().copied());
        Ok(())
    }
    fn program(&self, id: usize, cut: &[Summary], at: &mut usize, out: &mut Vec<u8>) -> Result<()> {
        let children = self.children(id);
        if cut.get(*at) == Some(&self.summary(id)) {
            out.push(0);
            *at += 1;
            return Ok(());
        }
        require(children.len() >= 2, "cut is not a refinement")?;
        for &child in &children[..] {
            self.program(child, cut, at, out)?;
        }
        out.push(children.len() as u8);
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
            let x = self.summary(left);
            let y = self.summary(right);
            if x == y {
                proof.cut.push(x); a.pop(); b.pop();
            } else {
                if x.size >= y.size { self.split(&mut a)?; } else { self.split(&mut b)?; }
                proof.refinement_splits += 1;
            }
        }
        let old_count = proof.cut.len();
        while let Some(id) = b.pop() { proof.cut.push(self.summary(id)); }
        let mut at = 0;
        self.program(old_root, &proof.cut[..old_count], &mut at, &mut proof.old)?;
        require(at == old_count, "old closing coverage")?;
        at = 0;
        self.program(new_root, &proof.cut, &mut at, &mut proof.new)?;
        require(at == proof.cut.len(), "new closing coverage")?;
        Ok(proof)
    }
}

