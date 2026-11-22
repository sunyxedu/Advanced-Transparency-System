//! Derive a normalized earlier stop from a genuine source assumption and its native occurrence trees.
#![no_main]

use risc0_zkvm::{guest::env,sha::Digest};
use std::io::Read;

#[allow(dead_code)]
#[path="../monotone_graph/wire.rs"]
mod wire;
pub mod index { pub use super::wire::{hash,Hash}; }
#[allow(dead_code)]
#[path="../../../../checkpoint_hash.rs"]
mod original;
#[path="../../../../checkpoint_carry.rs"]
mod carry;
use original::History;
use wire::{h,hash,Hash,Input};

fn occurrence(r:&mut Input)->History {
    let tag=r.byte();
    let first=r.u64();
    let (last,count)=match tag {0=>(first,1),1=>(r.u64(),r.u64()),_=>panic!("incorrect occurrence tag")};
    let out=History{first,last,count,root:r.hash()};
    out.check();
    assert_eq!(tag==0,count==1);
    out
}

fn prefix(parent:History,cut:u64,proof:&mut Input)->Option<History> {
    if parent.last<cut {return Some(parent);}
    if parent.first>=cut {return None;}
    let left=occurrence(proof);
    let right=occurrence(proof);
    assert_eq!(left.count,1u64<<(parent.count-1).ilog2());
    assert_eq!(History::join(left,right),parent);
    match (prefix(left,cut,proof),prefix(right,cut,proof)) {
        (Some(a),Some(b))=>Some(History::join(a,b)),
        (a,b)=>a.or(b),
    }
}

#[derive(Clone,Default)]
struct Frontier(Vec<(u64,Hash)>);

impl Frontier {
    fn push(&mut self,mut width:u64,mut node:Hash) {
        while self.0.last().is_some_and(|p|p.0==width) {
            node=h(&[1],&[&self.0.pop().unwrap().1,&node]);
            width=width.checked_mul(2).unwrap();
        }
        assert!(self.0.last().is_none_or(|p|p.0>width));
        self.0.push((width,node));
    }
    fn root(&self)->Hash {
        self.0.iter().rev().map(|p|p.1).reduce(|right,left|h(&[1],&[&left,&right])).unwrap()
    }
}

fn raw_cut(a:u64,w:u64,cut:u64,proof:&mut Input,inside:&mut Vec<Hash>)->Hash {
    if a+w<=cut || a>=cut {
        let v=proof.hash();
        if a<cut {inside.push(v);}
        return v;
    }
    let left=raw_cut(a,w/2,cut,proof,inside);
    let right=raw_cut(a+w/2,w/2,cut,proof,inside);
    h(&[1],&[&left,&right])
}

fn opaque(policy:&Hash,base:u64,n:u32,groups:u32,tiles:&[Hash],names:&Hash)->Vec<u8> {
    let mut raw=b"CPRAWS01".to_vec();
    raw.extend((tiles.len() as u32).to_be_bytes());
    for tile in tiles {raw.extend(tile);}
    let mut value=b"CPSRC001".to_vec();
    value.extend(policy);value.extend(base.to_be_bytes());value.extend(u64::from(n).to_be_bytes());
    value.extend(groups.to_be_bytes());value.extend(hash(&raw));value.extend(names);
    value
}

risc0_zkvm::guest::entry!(main);
fn main() {
    let mut input=Vec::new();
    env::stdin().read_to_end(&mut input).unwrap();
    let mut r=Input(&input);
    assert_eq!(r.take(8),b"UCinput1");
    let image=r.hash();
    let source=r.take(84);
    let mut statement=Input(source);
    assert_eq!(statement.take(8),b"CPCARRY1");
    let policy=statement.hash();
    let size=statement.u64();
    let epochs=statement.u32();
    let expected_chain=statement.hash();
    let cut=r.u64();
    assert!(0<cut && cut<=size && epochs>0);
    env::verify(Digest::from(image),source).unwrap();
    let mut postings=Input(r.field());
    let mut raw=Input(r.field());
    let mut base=0u64;
    let mut chain=hash(b"CPCHAIN0");
    let mut whole=Frontier::default();
    let mut projected=None;
    for epoch in 1..=epochs {
        let n=r.u32();
        let terms=r.u32();
        assert!((1..=1<<20).contains(&n));
        let stop=base.checked_add(u64::from(n)).unwrap();
        let widths=original::widths(base,u64::from(n));
        let tiles:Vec<_>=widths.iter().map(|_|r.hash()).collect();
        let frame=if base<cut && cut<=stop {
            let mut old=Vec::new();let mut selected=Vec::new();
            for _ in 0..terms {
                let key=r.hash();let group=occurrence(&mut r);
                assert!(base<=group.first && group.last<stop);
                if let Some(v)=prefix(group,cut,&mut postings) {selected.push((key,v));}
                old.push((key,group));
            }
            let mut inside=Vec::new();
            let mut i=base;
            for (w,v) in widths.iter().copied().zip(&tiles) {
                if i+w<=cut {inside.push(*v);}
                else if i<cut {assert_eq!(raw_cut(i,w,cut,&mut raw,&mut inside),*v);}
                i+=w;
            }
            let natural=original::widths(base,cut-base);
            assert_eq!(natural.len(),inside.len());
            let mut first=whole.clone();
            for (w,v) in natural.into_iter().zip(&inside) {first.push(w,*v);}
            let normalized=original::catalog_statement(policy,base,cut-base,&inside,&selected,false);
            let next=carry::add(chain,normalized.as_slice().try_into().unwrap(),hash);
            projected=Some((carry::journal(policy,cut,epoch,next),first.root()));
            original::catalog_statement(policy,base,u64::from(n),&tiles,&old,false)
        } else {opaque(&policy,base,n,terms,&tiles,&r.hash())};
        chain=carry::add(chain,frame.as_slice().try_into().unwrap(),hash);
        for (w,v) in widths.into_iter().zip(tiles) {whole.push(w,v);}
        base=stop;
    }
    r.done();raw.done();postings.done();
    assert_eq!((base,chain),(size,expected_chain));
    let (earlier,root)=projected.unwrap();
    let mut output=b"UCcert01".to_vec();
    output.extend(image);output.extend(source);output.extend(whole.root());output.extend(earlier);output.extend(root);
    env::commit_slice(&output);
}
