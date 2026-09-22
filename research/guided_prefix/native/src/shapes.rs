//! Arithmetic partial trees. No structural keys or subtree equality oracle.
use crate::{CAPACITY, Mode, Profile, Result, require};
use std::collections::BTreeMap;

#[derive(Clone, Copy, Debug, Default)]
pub struct Work {
    pub nodes: usize,
    pub selections: usize,
    pub selection_steps: usize,
    pub low_count_steps: usize,
    pub refinement_splits: usize,
    pub flags_consumed: usize,
    pub arena_capacity_bytes: usize,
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
    fn new(n: u64,p: &Profile,work: &mut Work) -> Self {
        let b=p.radix() as u64; let levels=p.levels() as u32;
        let scale=b.pow(levels); let shift=((b-2)*scale+1)/(b-1);
        let core_n=if levels==0 { n } else { ((n+shift)/scale).saturating_sub(1) };
        let core=(core_n>0).then(|| Binary::new(core_n));
        let mut low=Vec::new(); let mut low_tail=vec![0];
        let completed=|h: usize| {
            if h==0 { n } else { n.saturating_sub(p.delay(h).unwrap())/p.width(h).unwrap() }
        };
        if levels>0 {
            for h in 0..=levels {
                work.low_count_steps+=1;
                let count=completed(h as usize)-p.arity(h as usize+1) as u64*completed(h as usize+1)
                    -if h==levels { core_n%2 } else { 0 };
                assert!(count<=p.arity(h as usize+1) as u64);
                for _ in 0..count {
                    low.push(h); low_tail.push(low_tail.last().unwrap()+p.width(h as usize).unwrap());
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

#[derive(Clone, Copy, Debug)]
enum Layout { Source(usize), Meta(Binary) }
#[derive(Clone, Copy, Debug)]
enum Seq {
    Leaves { source: usize },
    Peaks { source: usize, hi: u32, lo: u32 },
    Ranges { source: usize, limit: u64, length: u64 },
}
#[derive(Clone, Copy, Debug)]
enum Kind {
    Physical { height: u32 },
    Perfect { seq: Seq, first: u64, height: u32 },
    Range { seq: Seq, layout: Layout, hi: u32, lo: u32 },
    Belt { seq: Seq, layout: Layout, lo: u32 },
    Flat { seq: Seq, end: u64 },
    Buffered { source: usize },
}
#[derive(Clone, Copy, Debug)]
struct Node { start: u64, end: u64, kind: Kind }
impl Node { fn size(self) -> u64 { self.end-self.start } }
struct Entry { node: Node, children: [usize;4], arity: usize, label: Option<usize> }
struct Factory<'a> { profile: &'a Profile, source: Vec<Source>, work: Work, arena: Vec<Entry> }
impl<'a> Factory<'a> {
    fn new(profile: &'a Profile,m: u64,n: u64) -> Self {
        let mut work=Work::default();
        let source=vec![Source::new(m,profile,&mut work),Source::new(n,profile,&mut work)];
        Self { profile,source,work,arena:Vec::new() }
    }
    fn retain(&mut self,node: Node) -> usize {
        let id=self.arena.len(); self.work.nodes+=1;
        self.arena.push(Entry { node,children:[0;4],arity:0,label:None }); id
    }
    fn length(&self,seq: Seq) -> u64 {
        match seq { Seq::Leaves { source }=>self.source[source].n,
            Seq::Peaks { hi,lo,.. }=>(hi-lo+1) as u64,Seq::Ranges { length,.. }=>length }
    }
    fn boundary(&mut self,seq: Seq,a: u64) -> u64 {
        match seq {
            Seq::Leaves {..}=>a,
            Seq::Peaks { source,hi,.. }=>self.source[source].n-self.source[source].tail(hi+1-a as u32),
            Seq::Ranges { source,.. }=>{
                let j=self.source[source].boundary(a as u32,&mut self.work);
                self.source[source].n-self.source[source].tail(j)
            }
        }
    }
    fn physical(&self,start: u64,height: u32) -> Node {
        Node { start,end:start+self.profile.width(height as usize).unwrap(),kind:Kind::Physical { height } }
    }
    fn input(&mut self,seq: Seq,a: u64) -> Node {
        match seq {
            Seq::Leaves {..}=>self.physical(a,0),
            Seq::Peaks { source,hi,.. }=>{
                let start=self.boundary(seq,a); let height=self.source[source].height(hi-a as u32);
                self.physical(start,height)
            }
            Seq::Ranges { source,limit,.. }=>{
                let hi=self.source[source].boundary(a as u32,&mut self.work)-1;
                let lo=self.source[source].boundary(a as u32+1,&mut self.work);
                self.bag(Seq::Peaks { source,hi,lo },limit)
            }
        }
    }
    fn dimensions(&self,layout: Layout) -> (u64,u32,u128) {
        match layout { Layout::Source(i)=>{ let s=&self.source[i]; (s.n,s.t,s.cuts) },
            Layout::Meta(c)=>(c.n,c.t,c.cuts) }
    }
    fn tail(&self,layout: Layout,k: u32) -> u64 {
        match layout { Layout::Source(i)=>self.source[i].tail(k),Layout::Meta(c)=>c.tail(k) }
    }
    fn height(&self,layout: Layout,k: u32) -> u32 {
        match layout { Layout::Source(i)=>self.source[i].height(k),Layout::Meta(c)=>c.height(k) }
    }
    fn perfect(&mut self,seq: Seq,first: u64,height: u32) -> Node {
        if let Seq::Leaves {..}=seq { return self.physical(first,height); }
        if height==0 { return self.input(seq,first); }
        Node { start:self.boundary(seq,first),end:self.boundary(seq,first+(1u64<<height)),
            kind:Kind::Perfect { seq,first,height } }
    }
    fn range(&mut self,seq: Seq,layout: Layout,hi: u32,lo: u32) -> Node {
        let n=self.dimensions(layout).0; let a=n-self.tail(layout,hi+1); let b=n-self.tail(layout,lo);
        let h=self.height(layout,lo);
        if hi==lo { return self.perfect(seq,a,h); }
        if hi==lo+1 && self.height(layout,hi)==h &&
            (!matches!(seq,Seq::Leaves {..}) || self.profile.arity(h as usize+1)==2) {
            return self.perfect(seq,a,h+1);
        }
        Node { start:self.boundary(seq,a),end:self.boundary(seq,b),kind:Kind::Range { seq,layout,hi,lo } }
    }
    fn belt(&mut self,seq: Seq,layout: Layout,lo: u32) -> Node {
        let (n,t,cuts)=self.dimensions(layout); let above=cuts & !((1u128<<lo)-1);
        let hi=if above==0 { t-1 } else { above.trailing_zeros() };
        if hi==t-1 { return self.range(seq,layout,hi,lo); }
        Node { start:self.boundary(seq,0),end:self.boundary(seq,n-self.tail(layout,lo)),kind:Kind::Belt { seq,layout,lo } }
    }
    fn flat(&mut self,seq: Seq,end: u64) -> Node {
        if end==1 { return self.input(seq,0); }
        Node { start:self.boundary(seq,0),end:self.boundary(seq,end),kind:Kind::Flat { seq,end } }
    }
    fn bag(&mut self,seq: Seq,limit: u64) -> Node {
        let n=self.length(seq);
        if n<=limit { self.flat(seq,n) } else { self.belt(seq,Layout::Meta(Binary::new(n)),0) }
    }
    fn root(&mut self,source: usize,mode: Mode) -> Node {
        if mode==Mode::Flat { return self.belt(Seq::Leaves { source },Layout::Source(source),0); }
        let limit=if mode==Mode::Nested8 { 8 } else { 0 };
        let seq=Seq::Ranges { source,limit,length:self.source[source].ranges() as u64 };
        if mode==Mode::Buffered {
            if self.length(seq)==1 { return self.input(seq,0); }
            return Node { start:0,end:self.source[source].n,kind:Kind::Buffered { source } };
        }
        self.bag(seq,limit)
    }
    fn split(&mut self,id: usize) -> Result<()> {
        let node=self.arena[id].node;
        require(node.size()>1 && self.arena[id].arity==0,"cannot refine leaf or twice")?;
        let children=match node.kind {
            Kind::Physical { height }=>{
                require(height>0,"physical leaf")?;
                let width=self.profile.width(height as usize-1).unwrap();
                (0..self.profile.arity(height as usize)).map(|j| self.physical(node.start+j as u64*width,height-1)).collect::<Vec<_>>()
            }
            Kind::Perfect { seq,first,height }=>vec![self.perfect(seq,first,height-1),self.perfect(seq,first+(1u64<<(height-1)),height-1)],
            Kind::Range { seq,layout,hi,lo }=>{
                let right=self.dimensions(layout).0-self.tail(layout,lo+1);
                vec![self.range(seq,layout,hi,lo+1),self.perfect(seq,right,self.height(layout,lo))]
            }
            Kind::Belt { seq,layout,lo }=>{
                let (_,t,cuts)=self.dimensions(layout); let above=cuts & !((1u128<<lo)-1);
                let hi=if above==0 { t-1 } else { above.trailing_zeros() };
                vec![self.belt(seq,layout,hi+1),self.range(seq,layout,hi,lo)]
            }
            Kind::Flat { seq,end }=>vec![self.flat(seq,end-1),self.input(seq,end-1)],
            Kind::Buffered { source }=>{
                let length=self.source[source].ranges() as u64;
                let seq=Seq::Ranges { source,limit:0,length };
                vec![self.bag(Seq::Ranges { source,limit:0,length:length-1 },0),self.input(seq,length-1)]
            }
        };
        let mut at=node.start; let arity=children.len();
        require((2..=4).contains(&arity),"public shape arity")?;
        let mut ids=[0;4];
        for (i,child) in children.into_iter().enumerate() {
            require(child.start==at && child.end>at,"public child coverage")?;
            at=child.end; ids[i]=self.retain(child);
        }
        require(at==node.end,"public child total")?;
        self.arena[id].children=ids; self.arena[id].arity=arity; Ok(())
    }
    fn program(&self,root: usize,begin: usize,end: usize) -> Result<Vec<u8>> {
        let mut todo=vec![(root,false)]; let mut out=Vec::new(); let mut cursor=begin;
        while let Some((id,finish))=todo.pop() {
            let entry=&self.arena[id];
            if finish { out.push(entry.arity as u8); }
            else if let Some(label)=entry.label {
                require(label==cursor && cursor<end,"cut program order")?;
                cursor+=1; out.push(0);
            } else {
                require(entry.arity>=2,"unexpanded closing node")?;
                todo.push((id,true));
                todo.extend(entry.children[..entry.arity].iter().rev().map(|&child| (child,false)));
            }
        }
        require(cursor==end,"closing cut coverage")?; Ok(out)
    }
}

#[derive(Debug)]
pub struct Plan {
    pub intervals: Vec<(u64,u64)>, pub prefix: usize,
    pub old: Vec<u8>, pub new: Vec<u8>, pub work: Work,
}

pub fn guided_plan(m: u64,n: u64,p: &Profile,mode: Mode,count: usize,flags: &[u8]) -> Result<Plan> {
    require(0<m && m<n && n<=CAPACITY,"guided endpoints")?;
    require(count>=2 && count as u64<=n,"guided digest count")?;
    let maximum=count.checked_mul(2).and_then(|x| x.checked_sub(1)).ok_or("guided dimensions")?;
    require(flags.len()<=maximum.div_ceil(8),"guided flag budget")?;
    let mut f=Factory::new(p,m,n);
    let old_node=f.root(0,mode); let new_node=f.root(1,mode);
    let old=f.retain(old_node); let new=f.retain(new_node);
    let mut a=vec![old]; let mut b=vec![new]; let mut cut=Vec::new();
    while let Some(&left)=a.last() {
        let right=*b.last().ok_or("missing new frontier")?;
        let x=f.arena[left].node; let y=f.arena[right].node;
        require(x.start==y.start,"unaligned prefix frontier")?;
        let mut reuse=false;
        if x.size()==y.size() {
            let bit=f.work.flags_consumed;
            let byte=*flags.get(bit/8).ok_or("missing guided flag")?;
            reuse=(byte>>(7-bit%8))&1==1; f.work.flags_consumed+=1;
        }
        if reuse {
            require(cut.len()<count,"excess guided cut")?;
            f.arena[left].label=Some(cut.len()); f.arena[right].label=Some(cut.len());
            cut.push((x.start,x.end)); a.pop(); b.pop();
        } else {
            require(f.work.refinement_splits<maximum-1,"guided split budget")?;
            let target=if x.size()>=y.size() { &mut a } else { &mut b };
            let id=target.pop().unwrap(); f.split(id)?;
            let entry=&f.arena[id]; target.extend(entry.children[..entry.arity].iter().rev().copied());
            f.work.refinement_splits+=1;
        }
    }
    let prefix=cut.len();
    for id in b.into_iter().rev() {
        f.arena[id].label=Some(cut.len()); let node=f.arena[id].node; cut.push((node.start,node.end));
    }
    require(cut.len()==count && prefix>0 && prefix<count,"guided coverage dimensions")?;
    let used=f.work.flags_consumed;
    require(flags.len()==used.div_ceil(8) && used<=2*prefix-1,"guided flag coverage")?;
    if used%8!=0 { require(flags.last().unwrap() & ((1<<(8-used%8))-1)==0,"nonzero flag padding")?; }
    let mut at=0;
    for &(start,end) in &cut { require(start==at && end>start,"guided cut order")?; at=end; }
    require(at==n && cut[prefix-1].1==m,"guided endpoint coverage")?;
    let first=f.program(old,0,prefix)?; let last=f.program(new,0,count)?;
    f.work.arena_capacity_bytes=f.arena.capacity()*size_of::<Entry>();
    Ok(Plan { intervals:cut,prefix,old:first,new:last,work:f.work })
}
