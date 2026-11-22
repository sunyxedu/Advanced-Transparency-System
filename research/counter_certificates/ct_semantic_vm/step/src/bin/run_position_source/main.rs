//! Certify maximal coordinate runs in original semantic groups and preserve all original cut projections.
#![no_main]
use risc0_zkvm::{guest::env,sha::Digest};
use std::collections::{BTreeMap,BTreeSet};
use std::io::Read;
#[allow(dead_code)]
#[path="../monotone_graph/wire.rs"]
mod wire;
mod index;
mod contract;
#[allow(dead_code)]
#[path="../../../../checkpoint_hash.rs"]
mod native;
use wire::{h,hash,Hash,Input};
use native::History;
use index::{merge,Runs,Tree};

#[derive(Default)]
struct Peaks(Vec<(u32,Hash)>);
impl Peaks {
    fn push(&mut self,mut height:u32,mut node:Hash){
        while self.0.last().is_some_and(|(h,_)|*h==height){
            node=h(&[1],&[&self.0.pop().unwrap().1,&node]);height+=1;
        }
        assert!(self.0.last().is_none_or(|(h,_)|*h>height));
        self.0.push((height,node));
    }
    fn root(&self)->Hash{
        self.0.iter().rev().map(|(_,v)|*v).reduce(|b,a|h(&[1],&[&a,&b])).unwrap_or_else(||hash(b""))
    }
}

fn descriptor(r:&mut Input)->History{
    let kind=r.byte();let first=r.u64();
    let (last,count)=match kind {0=>(first,1),1=>(r.u64(),r.u64()),_=>panic!("original group tag")};
    assert_eq!(kind==0,count==1);
    let result=History{first,last,count,root:r.hash()};result.check();result
}

fn natural(r:&mut Input)->u64 {
    let mut out=0u64;
    for i in 0..10 {
        let x=r.byte();
        if i==9 {assert!(x<=1);}
        out|=u64::from(x&127)<<(7*i);
        if x&128==0 {assert!(i==0||x!=0);return out;}
    }
    panic!("oversized coordinate")
}

fn project(r:&mut Input, a:u64,b:u64,n:u64, expected:Option<Hash>, key:&mut Runs, leaf:Hash, empty:Hash)->History{
    assert!(a<=b&&b<u64::MAX&&n>0&&n<=b-a+1&&(n==1)==(a==b));
    if n<=2||n==b-a+1{
        if n==2&&n<b-a+1{
            key.add(a,a,leaf,empty);
            key.add(b,b,leaf,empty);
        } else {key.add(a,b,leaf,empty);}
        return History{first:a,last:b,count:n,root:expected.unwrap_or_else(||r.hash())};
    }
    let m=1u64<<(63-(n-1).leading_zeros());
    let k=n-m;
    let l=a.checked_add(m-1).unwrap().checked_add(if m>1{natural(r)}else{0}).unwrap();
    let right=b.checked_sub(k-1).unwrap().checked_sub(if k>1{natural(r)}else{0}).unwrap();
    assert!(l<right);
    let x=project(r,a,l,m,None,key,leaf,empty);
    let y=project(r,right,b,k,None,key,leaf,empty);
    let v=History::join(x,y);
    if let Some(d)=expected{assert_eq!(v.root,d);}
    v
}

risc0_zkvm::guest::entry!(main);
fn main(){
    let mut data=Vec::new();env::stdin().read_to_end(&mut data).unwrap();
    let mut r=Input(&data);
    let strict=match r.take(8){b"RCinput1"=>false,b"RCinput2"=>true,_=>panic!("invalid coordinate source ABI")};
    let policy=r.hash();
    let n=r.byte();assert!((1..=2).contains(&n));
    let mut priors=Vec::new();
    let mut pinned=None;
    let mut kind=BTreeSet::new();
    for _ in 0..n{
        let id=r.hash();let journal=r.field();
        env::verify(Digest::from(id),journal).unwrap();
        if strict{
            let (ordinary,profile,tip)=contract::read(journal);
            assert!(kind.insert(ordinary));
            assert!(pinned.is_none_or(|prior|prior==(profile,tip)));
            pinned=Some((profile,tip));
        }
        priors.extend(id);priors.extend(hash(journal));
    }
    let epochs=r.u32();assert!(epochs>0);
    let mut chain=hash(b"CPCHAIN0");let mut raw=Peaks::default();let mut cuts=Peaks::default();
    let mut keys=BTreeMap::<Hash,Runs>::new();let mut index:Option<Box<Tree>>=None;
    let mut size=0u64;let mut total=0u64;let mut last=Vec::new();
    let leaf=hash(b"RCleaf01");let empty=hash(b"RCbag000");
    for epoch in 1..=epochs{
        let count=r.u32();let groups=r.u32();let base=size;
        assert!((1..=1<<20).contains(&count));size=base.checked_add(u64::from(count)).unwrap();
        let mut tiles=Vec::new();
        for width in native::widths(base,u64::from(count)){
            let value=r.hash();tiles.push(value);raw.push(width.ilog2(),value);
        }
        let mut rows=Vec::new();let mut seen=BTreeSet::new();
        for _ in 0..groups {
            let key=r.hash();assert!(seen.insert(key));
            let desc=descriptor(&mut r);assert!(base<=desc.first&&desc.last<size);
            rows.push((key,desc));
        }
        chain=h(b"CPCHAIN1",&[&chain,&native::statement(policy,base,u64::from(count),&tiles,&rows)]);
        let mut updates=Vec::new();
        for (key,g) in rows{
            let hist=keys.entry(key).or_default();
            assert_eq!(project(&mut r,g.first,g.last,g.count,Some(g.root),hist,leaf,empty),g);
            total=total.checked_add(g.count).unwrap();
            updates.push((key,hist.head(key,empty)));
        }
        updates.sort_unstable_by_key(|(k,_)|*k);
        index=merge(index,&updates);
        let dir=index.as_deref().map_or_else(||hash(b"BMEMPTY1"),|t|t.digest());
        last.clear();last.extend(epoch.to_be_bytes());last.extend(size.to_be_bytes());last.extend(raw.root());
        last.extend(chain);last.extend(total.to_be_bytes());last.extend(dir);
        cuts.push(0,h(&[0],&[b"RCcut001",&last]));
    }
    r.done();
    if let Some((_,tip))=pinned{
        assert_eq!(tip,contract::Cut{epoch:u64::from(epochs),size,raw:raw.root(),chain});
    }
    let mut out=(if strict{b"RCclaim2"}else{b"RCclaim1"}).to_vec();out.extend(policy);out.extend(last);out.extend(cuts.root());out.push(n);out.extend(priors);
    env::commit_slice(&out);
}
