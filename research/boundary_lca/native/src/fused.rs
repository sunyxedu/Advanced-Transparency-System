//! Ordinary single-traversal emission of the original explicit proof.
use crate::{Archive,ConsistencyProof,Result,require};

// Every archive pool element occupies at least 48 bytes. Rust Vec allocations
// are bounded by isize::MAX bytes, so four-times-pool-index references cannot
// have the top usize bit set. That bit can encode an internal return frame.
const RETURN: usize=1usize<<(usize::BITS-1);
fn first(frontier: &[usize]) -> Result<usize> {
    frontier.last().copied().filter(|id| id & RETURN==0).ok_or("missing fused frontier node")
}
fn consume(frontier: &mut Vec<usize>,program: &mut Vec<u8>) -> Result<()> {
    require(frontier.pop().is_some_and(|id| id & RETURN==0),"fused consume node")?;
    program.push(0);
    while frontier.last().is_some_and(|id| id & RETURN!=0) {
        program.push((frontier.pop().unwrap() & !RETURN) as u8);
    }
    Ok(())
}

#[derive(Clone,Debug,Default)]
pub struct FusedProof {
    pub proof: ConsistencyProof,
    /// Actual archive summary accesses in this generator; never serialized.
    pub summary_reads: usize,
    pub closing_operations: usize,
}
impl Archive {
    pub fn fused_consistency(&self,old: u64,new: u64) -> Result<FusedProof> {
        require(old<=new && new<=self.len(),"fused archive endpoints")?;
        let mut out=FusedProof::default();
        if old==0 || old==new { return Ok(out); }
        let mut a=vec![self.roots[old as usize-1]];
        let mut b=vec![self.roots[new as usize-1]];
        while !a.is_empty() {
            let left=first(&a)?; let right=first(&b)?;
            let x=self.summary(left); let y=self.summary(right); out.summary_reads+=2;
            if x==y {
                out.proof.cut.push(x);
                consume(&mut a,&mut out.proof.old)?; consume(&mut b,&mut out.proof.new)?;
            } else {
                let target=if x.size>=y.size { &mut a } else { &mut b };
                let id=first(target)?; target.pop(); let children=self.children(id);
                require(children.len()>=2,"fused conflicting leaf")?;
                target.push(RETURN | children.len());
                target.extend(children.iter().rev().copied());
                out.proof.refinement_splits+=1;
            }
        }
        while !b.is_empty() {
            out.proof.cut.push(self.summary(first(&b)?)); out.summary_reads+=1;
            consume(&mut b,&mut out.proof.new)?;
        }
        out.closing_operations=out.proof.old.len()+out.proof.new.len();
        Ok(out)
    }
}
