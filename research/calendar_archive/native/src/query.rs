use crate::{Archive,ConsistencyProof,InclusionProof,PathStep,Result,Summary,require};

impl Archive {
    pub fn inclusion(&self,n:u64,index:u64) -> Result<InclusionProof> {
        require(index<n && n<=self.len(),"inclusion endpoint/index")?;
        let mut id=self.root_id(n); let mut at=index; let mut steps=Vec::new();
        while let Some(children)=self.children(id) {
            let left=self.summary(children[0]); let slot=usize::from(at>=left.size);
            let sibling=if slot==1 { at-=left.size; left } else { self.summary(children[1]) };
            steps.push(PathStep { slot:slot as u8,siblings:vec![sibling] }); id=children[slot];
        }
        require(at==0,"inclusion leaf position")?; steps.reverse(); Ok(InclusionProof { steps })
    }
    /// Coarsest shared cut with closing programs emitted in the same traversal.
    pub fn consistency(&self,m:u64,n:u64) -> Result<ConsistencyProof> {
        require(m<=n && n<=self.len(),"consistency endpoints")?;
        if m==0 || m==n { return Ok(ConsistencyProof::default()); }
        const CLOSE:usize=1usize<<(usize::BITS-1);
        fn drain(stack:&mut Vec<usize>,program:&mut Vec<u8>) {
            while stack.last()==Some(&CLOSE) { stack.pop(); program.push(2); }
        }
        let mut old=vec![self.root_id(m)]; let mut new=vec![self.root_id(n)];
        let mut proof=ConsistencyProof::default();
        while let Some(&a)=old.last() {
            let b=*new.last().ok_or("new cut coverage")?;
            let x=self.summary(a); let y=self.summary(b);
            if x==y {
                proof.cut.push(x); old.pop(); new.pop(); proof.old.push(0); proof.new.push(0);
                drain(&mut old,&mut proof.old); drain(&mut new,&mut proof.new);
            } else {
                let stack=if x.size>=y.size { &mut old } else { &mut new };
                let id=stack.pop().unwrap(); let children=self.children(id).ok_or("conflicting prefix leaf")?;
                stack.push(CLOSE); stack.push(children[1]); stack.push(children[0]); proof.refinement_splits+=1;
            }
        }
        while let Some(id)=new.pop() {
            require(id!=CLOSE,"unclosed suffix frame")?;
            proof.cut.push(self.summary(id)); proof.new.push(0); drain(&mut new,&mut proof.new);
        }
        Ok(proof)
    }
    pub fn ordered_root_children(&self,n:u64) -> Result<Option<[Summary;2]>> {
        require(n>0 && n<=self.len(),"root child endpoint")?;
        Ok(self.children(self.root_id(n)).map(|ids|ids.map(|id|self.summary(id))))
    }
}
