//! Direct adjacent-boundary LCAs and size-only cut proofs.
use crate::{Archive, CAPACITY, ConsistencyProof, Mode, Result, Summary, Verifier, require};
use std::collections::BTreeMap;

#[derive(Clone,Copy,Debug,Default)]
pub struct Work {
    pub selections: usize, pub selection_steps: usize, pub low_count_steps: usize,
    pub lca_calls: usize, pub meta_lca_calls: usize, pub reductions: usize,
}

/// Only fixed low-level widths are stored; no table of the high forest.
pub struct GeometryProfile { radix: usize, levels: usize, low: Vec<u64>, scale: u64, shift: u64 }
impl GeometryProfile {
    pub fn new(radix: usize,levels: usize) -> Self {
        assert!((2..=4).contains(&radix) && levels<=20);
        let mut low=vec![1];
        for _ in 0..levels { low.push(low.last().unwrap()*radix as u64); }
        let scale=*low.last().unwrap(); let shift=((radix as u64-2)*scale+1)/(radix as u64-1);
        Self { radix,levels,low,scale,shift }
    }
    fn radix(&self) -> usize { self.radix }
    fn levels(&self) -> usize { self.levels }
    fn arity(&self,h: usize) -> usize { if h<=self.levels { self.radix } else { 2 } }
    fn width(&self,h: usize) -> u64 { if h<=self.levels { self.low[h] } else { self.scale<<(h-self.levels) } }
    fn delay(&self,h: usize) -> u64 {
        if h<=self.levels+1 { (self.width(h-1)-1)/(self.radix as u64-1) } else { self.width(h-1)-self.shift }
    }
    pub fn allocated_bytes(&self) -> usize { size_of::<Self>()+self.low.capacity()*size_of::<u64>() }
}

#[derive(Clone, Copy, Debug)]
struct Binary { n: u64, x: u64, t: u32, cuts: u128 }
impl Binary {
    fn new(n: u64) -> Self {
        assert!(n>0 && n<=CAPACITY);
        let x=n+1; let t=x.ilog2();
        let cuts=((x>>1) & !(x & (x>>2)) & ((1u64<<(t-1))-1)) as u128;
        Self { n,x,t,cuts }
    }
    fn tail(self,k: u32) -> u64 { let mask=(1u64<<k)-1; mask+(self.x & mask) }
    fn height(self,j: u32) -> u32 { j+((self.x>>j)&1) as u32 }
}

struct Source {
    n: u64, scale: u64, levels: u32, core: Option<Binary>,
    low: Vec<u32>, low_tail: Vec<u64>, t: u32, cuts: u128,
    boundaries: BTreeMap<u32,u32>,
}
impl Source {
    fn new(n: u64,p: &GeometryProfile,work: &mut Work) -> Self {
        let b=p.radix() as u64; let levels=p.levels() as u32;
        let scale=b.pow(levels); let shift=((b-2)*scale+1)/(b-1);
        let core_n=if levels==0 { n } else { ((n+shift)/scale).saturating_sub(1) };
        let core=(core_n>0).then(|| Binary::new(core_n));
        let mut low=Vec::new(); let mut low_tail=vec![0];
        let completed=|h: usize| {
            if h==0 { n } else { n.saturating_sub(p.delay(h))/p.width(h) }
        };
        if levels>0 {
            for h in 0..=levels {
                work.low_count_steps+=1;
                let count=completed(h as usize)-p.arity(h as usize+1) as u64*completed(h as usize+1)
                    -if h==levels { core_n%2 } else { 0 };
                assert!(count<=p.arity(h as usize+1) as u64);
                for _ in 0..count {
                    low.push(h); low_tail.push(low_tail.last().unwrap()+p.width(h as usize));
                }
            }
        }
        assert_eq!(scale*core_n+low_tail.last().unwrap(),n);
        let t=low.len() as u32+core.map_or(0,|c| c.t);
        assert!(t>0 && t<128);
        let cuts=core.map_or(0,|c| c.cuts<<low.len());
        let mut this=Self { n,scale,levels,core,low,low_tail,t,cuts,boundaries:BTreeMap::new() };
        for j in 0..(t-1).min(this.low.len() as u32+2) {
            this.cuts &= !(1u128<<j);
            let left=this.height(j+1); let right=this.height(j);
            let arity=p.arity(left as usize+1) as u32;
            if left-right==2 || (j+arity<t && this.height(j+arity)==left) { this.cuts |= 1u128<<j; }
        }
        this
    }
    fn tail(&self,k: u32) -> u64 {
        if k<=self.low.len() as u32 { self.low_tail[k as usize] }
        else { self.low_tail.last().unwrap()+self.scale*self.core.unwrap().tail(k-self.low.len() as u32) }
    }
    fn height(&self,j: u32) -> u32 {
        if j<self.low.len() as u32 { self.low[j as usize] }
        else { self.levels+self.core.unwrap().height(j-self.low.len() as u32) }
    }
    fn ranges(&self) -> u32 { self.cuts.count_ones()+1 }
    fn boundary(&mut self,a: u32,work: &mut Work) -> u32 {
        if a==0 { return self.t; }
        if a==self.ranges() { return 0; }
        if let Some(&j)=self.boundaries.get(&a) { return j; }
        let mut rank=self.ranges()-a; let mut mask=self.cuts; let mut offset=0;
        let mut width=(128-mask.leading_zeros()).next_power_of_two();
        work.selections+=1;
        while width>1 {
            work.selection_steps+=1;
            let half=width/2; let low=mask & ((1u128<<half)-1);
            let count=low.count_ones();
            if rank<=count { mask=low; }
            else { mask >>= half; offset+=half; rank-=count; }
            width=half;
        }
        assert_eq!((mask,rank),(1,1));
        self.boundaries.insert(a,offset+1); offset+1
    }
}

#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub struct Ancestor { pub start: u64, pub end: u64, pub arity: usize }
impl Ancestor { fn size(self) -> u64 { self.end-self.start } }
fn binary_locate(layout: Binary,index: u64) -> (u32,u64,u64) {
    let recency=layout.n-index; let k=(recency+1).ilog2();
    let j=if layout.tail(k)>=recency { k-1 } else { k };
    (j,layout.n-layout.tail(j+1),layout.n-layout.tail(j))
}
fn range_bounds(cuts: u128,t: u32,j: u32) -> (u32,u32) {
    let below=cuts & ((1u128<<j)-1); let above=cuts & !((1u128<<j)-1);
    let lo=128-below.leading_zeros(); let hi=if above==0 { t-1 } else { above.trailing_zeros() };
    (hi,lo)
}
fn meta_lca(n: u64,boundary: u64,limit: u64) -> Ancestor {
    if n<=limit { return Ancestor { start:0,end:boundary+1,arity:2 }; }
    let layout=Binary::new(n); let (j,start,end)=binary_locate(layout,boundary);
    if start<boundary {
        let k=boundary-start; let width=1u64<<(k.trailing_zeros()+1);
        let at=start+(k-1)/width*width;
        return Ancestor { start:at,end:at+width,arity:2 };
    }
    let (hi,lo)=range_bounds(layout.cuts,layout.t,j);
    if (layout.cuts>>j)&1==1 { Ancestor { start:0,end:n-layout.tail(lo),arity:2 } }
    else { Ancestor { start:n-layout.tail(hi+1),end,arity:2 } }
}
fn locate(source: &Source,index: u64) -> (u32,u64,u64) {
    let recency=source.n-index; let low_total=*source.low_tail.last().unwrap();
    let j=if recency<=low_total {
        source.low_tail.partition_point(|&x| x<recency) as u32-1
    } else {
        let scaled=(recency-low_total).div_ceil(source.scale); let core=source.core.unwrap();
        binary_locate(core,core.n-scaled).0+source.low.len() as u32
    };
    (j,source.n-source.tail(j+1),source.n-source.tail(j))
}
fn ancestor(source: &mut Source,p: &GeometryProfile,mode: Mode,boundary: u64,work: &mut Work) -> Ancestor {
    work.lca_calls+=1;
    let (j,start,end)=locate(source,boundary);
    if start<boundary {
        let k=boundary-start; let mut h=1;
        while h<=p.levels && k%p.width(h)==0 { h+=1; }
        if h>p.levels { h=p.levels+(k/p.scale).trailing_zeros() as usize+1; }
        let width=p.width(h); let at=start+(k-1)/width*width;
        return Ancestor { start:at,end:at+width,arity:p.arity(h) };
    }
    let (hi,lo)=range_bounds(source.cuts,source.t,j); let across=(source.cuts>>j)&1==1;
    if mode==Mode::Flat {
        return if across { Ancestor { start:0,end:source.n-source.tail(lo),arity:2 } }
        else { Ancestor { start:source.n-source.tail(hi+1),end,arity:2 } };
    }
    let limit=if mode==Mode::Nested8 { 8 } else { 0 }; work.meta_lca_calls+=1;
    if !across {
        let node=meta_lca((hi-lo+1) as u64,(hi-j) as u64,limit);
        return Ancestor { start:source.n-source.tail(hi+1-node.start as u32),end:source.n-source.tail(hi+1-node.end as u32),arity:node.arity };
    }
    let mut length=source.ranges() as u64;
    let at=length-(source.cuts & ((1u128<<(j+1))-1)).count_ones() as u64;
    if mode==Mode::Buffered {
        if at==length-1 { return Ancestor { start:0,end:source.n,arity:2 }; }
        length-=1;
    }
    let node=meta_lca(length,at,limit);
    let a=source.boundary(node.start as u32,work); let b=source.boundary(node.end as u32,work);
    Ancestor { start:source.n-source.tail(a),end:source.n-source.tail(b),arity:node.arity }
}
pub fn boundary_lca(n: u64,boundary: u64,p: &GeometryProfile,mode: Mode) -> Result<Ancestor> {
    require(0<boundary && boundary<n && n<=CAPACITY,"LCA boundary range")?;
    let mut work=Work::default(); let mut source=Source::new(n,p,&mut work);
    Ok(ancestor(&mut source,p,mode,boundary,&mut work))
}

struct Pending { ancestor: Ancestor, separators: usize }
fn reduce<const RECORD: bool>(values: &mut Vec<Summary>,operators: &mut Vec<Pending>,covered: u64,p: &GeometryProfile,
    program: &mut Vec<u8>,work: &mut Work) -> Result<()> {
    let pending=operators.pop().ok_or("missing boundary operator")?;
    let arity=pending.separators+1;
    require(arity==pending.ancestor.arity && (arity==2 || arity==p.radix),"boundary arity")?;
    let begin=values.len().checked_sub(arity).ok_or("boundary values underflow")?;
    let value=Summary::join(&values[begin..])?;
    require(pending.ancestor.end==covered && pending.ancestor.start.checked_add(value.size)==Some(covered),"boundary reduction interval")?;
    values.truncate(begin); values.push(value); work.reductions+=1;
    if RECORD { program.push(arity as u8); }
    Ok(())
}
fn close<const RECORD: bool>(n: u64,cut: &[Summary],p: &GeometryProfile,mode: Mode) -> Result<(Summary,Vec<u8>,Work)> {
    require(!cut.is_empty(),"empty boundary cut")?;
    let mut program=Vec::new(); let mut work=Work::default();
    if RECORD { program.push(0); }
    if cut.len()==1 { require(cut[0].size==n,"single boundary cut size")?; return Ok((cut[0],program,work)); }
    let mut source=Source::new(n,p,&mut work);
    let mut values=vec![cut[0]]; let mut operators: Vec<Pending>=Vec::new(); let mut covered=cut[0].size;
    for &value in &cut[1..] {
        require(covered<n,"exhausted boundary cut")?;
        let key=ancestor(&mut source,p,mode,covered,&mut work);
        while operators.last().is_some_and(|x| x.ancestor.size()<key.size()) {
            reduce::<RECORD>(&mut values,&mut operators,covered,p,&mut program,&mut work)?;
        }
        if operators.last().is_some_and(|x| x.ancestor.size()==key.size()) {
            let top=operators.last_mut().unwrap(); require(top.ancestor==key,"conflicting ancestor intervals")?; top.separators+=1;
        } else { operators.push(Pending { ancestor:key,separators:1 }); }
        values.push(value); covered=covered.checked_add(value.size).ok_or("boundary cut overflow")?;
        if RECORD { program.push(0); }
    }
    while !operators.is_empty() { reduce::<RECORD>(&mut values,&mut operators,covered,p,&mut program,&mut work)?; }
    require(covered==n && values.len()==1 && values[0].size==n,"boundary root coverage")?;
    Ok((values[0],program,work))
}

#[derive(Clone,Debug,Default)]
pub struct BoundaryProof { pub cut: Vec<Summary> }
impl BoundaryProof {
    pub fn logical_bytes(&self) -> usize { 8+56*self.cut.len() }
    pub fn encode(&self) -> Vec<u8> {
        let mut out=Vec::with_capacity(self.logical_bytes()); out.extend_from_slice(&(self.cut.len() as u64).to_be_bytes());
        for node in &self.cut { out.extend_from_slice(&node.size.to_be_bytes()); out.extend_from_slice(&node.digest); } out
    }
    pub fn decode(bytes: &[u8],maximum_cut: usize) -> Result<Self> {
        require(bytes.len()>=8,"short boundary frame")?;
        let count=usize::try_from(u64::from_be_bytes(bytes[..8].try_into().unwrap())).map_err(|_| "boundary count overflow")?;
        require(count<=maximum_cut,"boundary frame limit")?;
        let length=count.checked_mul(56).and_then(|x| x.checked_add(8)).ok_or("boundary frame dimensions")?;
        require(bytes.len()==length,"boundary frame length")?;
        let cut=bytes[8..].chunks_exact(56).map(|x| Summary { size:u64::from_be_bytes(x[..8].try_into().unwrap()),digest:x[8..].try_into().unwrap() }).collect();
        Ok(Self { cut })
    }
}
impl Archive {
    pub fn boundary_consistency(&self,old: u64,new: u64) -> Result<BoundaryProof> {
        require(old<=new && new<=self.len(),"boundary archive endpoints")?;
        let mut proof=BoundaryProof::default(); if old==0 || old==new { return Ok(proof); }
        let mut a=vec![self.roots[old as usize-1]]; let mut b=vec![self.roots[new as usize-1]];
        while let Some(&left)=a.last() {
            let right=*b.last().ok_or("missing boundary frontier")?;
            let x=self.summary(left); let y=self.summary(right);
            if x==y { proof.cut.push(x); a.pop(); b.pop(); }
            else {
                let target=if x.size>=y.size { &mut a } else { &mut b };
                let id=target.pop().unwrap(); let children=self.children(id);
                require(children.len()>=2,"boundary conflicting leaf")?; target.extend(children.iter().rev().copied());
            }
        }
        for id in b.into_iter().rev() { proof.cut.push(self.summary(id)); }
        Ok(proof)
    }
}

pub struct BoundaryVerifier { base: Verifier, profile: GeometryProfile, mode: Mode }
impl BoundaryVerifier {
    pub fn new(context: [u8;32],radix: usize,levels: usize,mode: Mode) -> Self {
        Self { base:Verifier::new(context,radix,levels,mode),profile:GeometryProfile::new(radix,levels),mode }
    }
    pub fn geometry_allocated_bytes(&self) -> usize { self.profile.allocated_bytes() }
    fn prefix(&self,m: u64,n: u64,proof: &BoundaryProof) -> Result<usize> {
        let mut at=0u64; let mut prefix=None;
        for (i,node) in proof.cut.iter().enumerate() {
            require(node.size>0,"zero-size boundary cut")?;
            at=at.checked_add(node.size).ok_or("boundary size overflow")?; require(at<=n,"boundary cut exceeds endpoint")?;
            if at==m { prefix=Some(i+1); }
        }
        require(at==n,"boundary cut total")?; prefix.ok_or("boundary cut crosses old endpoint")
    }
    pub fn translate(&self,m: u64,n: u64,proof: &BoundaryProof) -> Result<ConsistencyProof> {
        require(0<m && m<n && n<=CAPACITY,"boundary translation endpoints")?;
        let prefix=self.prefix(m,n,proof)?;
        let (_,old,_)=close::<true>(m,&proof.cut[..prefix],&self.profile,self.mode)?;
        let (_,new,_)=close::<true>(n,&proof.cut,&self.profile,self.mode)?;
        Ok(ConsistencyProof { cut:proof.cut.clone(),old,new,refinement_splits:0 })
    }
    pub fn consistency(&self,old: Summary,new: Summary,proof: &BoundaryProof) -> Result<(Work,Work)> {
        self.base.checkpoint(old)?; self.base.checkpoint(new)?; require(old.size<=new.size,"boundary rollback")?;
        if old.size==0 || old.size==new.size {
            require(proof.cut.is_empty() && (old.size==0 || old==new),"boundary trivial proof")?;
            return Ok((Work::default(),Work::default()));
        }
        let prefix=self.prefix(old.size,new.size,proof)?;
        let (first,_,a)=close::<false>(old.size,&proof.cut[..prefix],&self.profile,self.mode)?;
        require(self.base.wrap(first)?==old,"boundary old root mismatch")?;
        let (last,_,b)=close::<false>(new.size,&proof.cut,&self.profile,self.mode)?;
        require(self.base.wrap(last)?==new,"boundary new root mismatch")?;
        Ok((a,b))
    }
}
