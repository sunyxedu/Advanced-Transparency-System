use crate::{Archive, ConsistencyProof, Mode, Profile, Result, Summary, Verifier, Work, guided_plan, require};

#[derive(Clone, Debug, Default)]
pub struct GuidedProof {
    pub digests: Vec<[u8;48]>,
    pub flags: Vec<u8>,
    /// Instrumentation is neither serialized nor trusted by the verifier.
    pub refinement_splits: usize,
    pub flags_emitted: usize,
}
impl GuidedProof {
    fn bit(&mut self,reuse: bool) {
        if self.flags_emitted%8==0 { self.flags.push(0); }
        if reuse { *self.flags.last_mut().unwrap() |= 1<<(7-self.flags_emitted%8); }
        self.flags_emitted+=1;
    }
    pub fn logical_bytes(&self) -> usize { 8+48*self.digests.len()+self.flags.len() }
    pub fn encode(&self) -> Vec<u8> {
        let mut out=Vec::with_capacity(self.logical_bytes());
        out.extend_from_slice(&(self.digests.len() as u64).to_be_bytes());
        for digest in &self.digests { out.extend_from_slice(digest); }
        out.extend_from_slice(&self.flags); out
    }
    /// A caller supplies a frame/digest limit before allocations. Endpoint
    /// geometry and exact flag consumption are checked by verification.
    pub fn decode(bytes: &[u8],maximum_digests: usize) -> Result<Self> {
        require(bytes.len()>=8,"short guided frame")?;
        let count=usize::try_from(u64::from_be_bytes(bytes[..8].try_into().unwrap())).map_err(|_| "guided count overflow")?;
        require(count<=maximum_digests,"guided frame limit")?;
        let end=count.checked_mul(48).and_then(|x| x.checked_add(8)).ok_or("guided frame dimensions")?;
        require(end<=bytes.len(),"truncated guided digests")?;
        let max_flags=if count==0 { 0 } else { count.checked_mul(2).and_then(|x| x.checked_sub(1)).ok_or("guided bit dimensions")?.div_ceil(8) };
        require(bytes.len()-end<=max_flags,"guided frame flag bound")?;
        let digests=bytes[8..end].chunks_exact(48).map(|d| d.try_into().unwrap()).collect();
        Ok(Self { digests,flags:bytes[end..].to_vec(),..Self::default() })
    }
}

impl Archive {
    pub fn guided_consistency(&self,old: u64,new: u64) -> Result<GuidedProof> {
        require(old<=new && new<=self.len(),"guided archive endpoints")?;
        let mut proof=GuidedProof::default();
        if old==0 || old==new { return Ok(proof); }
        let mut a=vec![self.roots[old as usize-1]]; let mut b=vec![self.roots[new as usize-1]];
        while let Some(&left)=a.last() {
            let right=*b.last().ok_or("missing archive frontier")?;
            let x=self.summary(left); let y=self.summary(right); let reuse=x==y;
            if x.size==y.size { proof.bit(reuse); }
            if reuse { proof.digests.push(x.digest); a.pop(); b.pop(); }
            else {
                let target=if x.size>=y.size { &mut a } else { &mut b };
                let id=target.pop().unwrap(); let children=self.children(id);
                require(children.len()>=2,"conflicting archive leaf")?;
                target.extend(children.iter().rev().copied()); proof.refinement_splits+=1;
            }
        }
        for id in b.into_iter().rev() { proof.digests.push(self.summary(id).digest); }
        Ok(proof)
    }
}

pub struct GuidedVerifier { base: Verifier, profile: Profile, mode: Mode }
impl GuidedVerifier {
    pub fn new(context: [u8;32],radix: usize,levels: usize,mode: Mode) -> Self {
        Self { base:Verifier::new(context,radix,levels,mode),profile:Profile::new(radix,levels),mode }
    }
    pub fn translate(&self,m: u64,n: u64,proof: &GuidedProof) -> Result<(ConsistencyProof,Work)> {
        let plan=guided_plan(m,n,&self.profile,self.mode,proof.digests.len(),&proof.flags)?;
        let cut=plan.intervals.iter().zip(&proof.digests).map(|(&(a,b),&digest)| Summary { size:b-a,digest }).collect();
        Ok((ConsistencyProof { cut,old:plan.old,new:plan.new,refinement_splits:plan.work.refinement_splits },plan.work))
    }
    pub fn consistency(&self,old: Summary,new: Summary,proof: &GuidedProof) -> Result<Work> {
        self.base.checkpoint(old)?; self.base.checkpoint(new)?;
        require(old.size<=new.size,"guided rollback")?;
        if old.size==0 || old.size==new.size {
            require(proof.digests.is_empty() && proof.flags.is_empty(),"nonempty trivial guided proof")?;
            require(old.size==0 || old==new,"guided equal-size conflict")?; return Ok(Work::default());
        }
        let plan=guided_plan(old.size,new.size,&self.profile,self.mode,proof.digests.len(),&proof.flags)?;
        let cut: Vec<_>=plan.intervals.iter().zip(&proof.digests).map(|(&(a,b),&digest)| Summary { size:b-a,digest }).collect();
        require(self.base.wrap(self.base.close(&cut[..plan.prefix],&plan.old)?)?==old,"guided old root mismatch")?;
        require(self.base.wrap(self.base.close(&cut,&plan.new)?)?==new,"guided new root mismatch")?;
        Ok(plan.work)
    }
}
