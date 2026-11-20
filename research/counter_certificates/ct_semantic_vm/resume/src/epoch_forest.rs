//! Skew binary blocks over nonempty runs of adjacent SystemSplit proofs.
use anyhow::{ensure,Context,Result};
use serde::{Deserialize,Serialize};

#[derive(Clone,Serialize,Deserialize)]
pub struct Block<T> {
    pub height:u32,
    pub segments:u64,
    pub proof:T,
    pub prefix:Option<T>,
}

#[derive(Clone,Serialize,Deserialize)]
pub struct Runs<T> {pub blocks:Vec<Block<T>>}

impl<T> Default for Runs<T> {
    fn default()->Self {Self{blocks:Vec::new()}}
}

impl<T> Runs<T> {
    pub fn root(&self)->Option<&T> {
        self.blocks.last().map(|p|p.prefix.as_ref().unwrap_or(&p.proof))
    }
    pub fn shape(&self)->Result<(u64,u64)> {
        let (mut runs,mut segments)=(0u64,0u64);
        for (i,b) in self.blocks.iter().enumerate() {
            ensure!(b.height<32 && (i==0)==b.prefix.is_none(),"invalid cached run or prefix");
            if i>0 {
                let prev=self.blocks[i-1].height;
                ensure!(prev>b.height || (prev==b.height && i+1==self.blocks.len()),"invalid skew run order");
            }
            let weight=(1u64<<(b.height+1))-1;
            ensure!(b.segments>=weight,"run with missing segments");
            runs=runs.checked_add(weight).context("too many cached runs")?;
            segments=segments.checked_add(b.segments).context("too many cached segments")?;
        }
        Ok((runs,segments))
    }

    pub fn push(&mut self,mut segments:u64,mut proof:T,mut join:impl FnMut(&T,&T)->Result<T>)->Result<()> {
        ensure!(segments>0,"empty run");
        let n=self.blocks.len();
        let mut height=0;
        let merge=n>=2 && self.blocks[n-1].height==self.blocks[n-2].height;
        let keep=if merge {
            let left=&self.blocks[n-2];
            let right=&self.blocks[n-1];
            height=left.height.checked_add(1).context("run height overflow")?;
            ensure!(height<32,"too many nonempty publication intervals");
            segments=segments.checked_add(left.segments).and_then(|x|x.checked_add(right.segments)).context("segment count overflow")?;
            let earlier=join(&left.proof,&right.proof)?;
            proof=join(&earlier,&proof)?;
            n-2
        } else {n};
        let prefix=if keep==0 {None} else {
            let p=&self.blocks[keep-1];
            Some(join(p.prefix.as_ref().unwrap_or(&p.proof),&proof)?)
        };
        self.blocks.truncate(keep);
        self.blocks.push(Block{height,segments,proof,prefix});
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[derive(Clone)]
    struct Interval(u64,u64,u32);
    #[test]
    fn ordered_roots_and_worst_case_joins() {
        let mut runs=Runs::default();
        let mut end=0;
        for i in 1u64..=8192 {
            let n=1+i.wrapping_mul(2654435761)%67;
            let mut calls=0;
            runs.push(n,Interval(end,end+n,n.next_power_of_two().ilog2()),|a,b|{
                assert_eq!(a.1,b.0);
                calls+=1;
                Ok(Interval(a.0,b.1,1+a.2.max(b.2)))
            }).unwrap();
            end+=n;
            let head=runs.root().unwrap();
            assert_eq!((head.0,head.1),(0,end));
            assert!(calls<=3 && head.2<=3*(i+1).ilog2()+8);
            assert_eq!(runs.shape().unwrap(),(i,end));
        }
    }
}
