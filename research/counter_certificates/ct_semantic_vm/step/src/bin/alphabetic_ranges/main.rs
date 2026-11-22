//! Join an ordered cover of previously proved normalized ranges to the genuine original issuer claims.
#![no_main]
use risc0_zkvm::{guest::env,sha::Digest};
use std::io::Read;
#[allow(dead_code)]
#[path="../monotone_graph/wire.rs"]
mod wire;
use wire::{h,hash,Input,Hash};

risc0_zkvm::guest::entry!(main);
fn main(){
    let mut bytes=Vec::new();
    env::stdin().read_to_end(&mut bytes).unwrap();
    let mut r=Input(&bytes);
    let check_raw=match r.take(8) {
        b"ARfuse01"=>false, b"ARfuse02"=>true, _=>panic!("wrong range certificate input"),
    };
    let policy=r.hash();
    let image=r.hash();
    let raw=r.hash();
    let claims=r.byte();
    assert!((1..=2).contains(&claims));
    let mut prior=Vec::new();
    for _ in 0..claims {
        let original=r.hash();
        let journal=r.field();
        env::verify(Digest::from(original),journal).unwrap();
        prior.extend(original);
        prior.extend(hash(journal));
    }
    let count=r.u32();
    assert!(count>0);
    let (mut epoch,mut size,mut chain)=(0u32,0u64,hash(b"CPCHAIN0"));
    let mut peaks:Vec<Hash>=Vec::new();
    for i in 0..count {
        let statement=r.field();
        env::verify(Digest::from(image),statement).unwrap();
        let mut q=Input(statement);
        assert_eq!(q.take(8),b"ARclaim1");
        assert_eq!(q.hash(),policy);
        let first=q.u32();
        let base=q.u64();
        assert_eq!((first,base,q.hash()),(epoch,size,chain));
        epoch=q.u32(); size=q.u64(); chain=q.hash();
        assert!(first<epoch && base<size);
        let entries=q.u64();
        let regular=q.hash();
        let weighted=q.hash();
        q.done();
        let mut value=h(&[0], &[b"ARview01",&first.to_be_bytes(),&epoch.to_be_bytes(),&base.to_be_bytes(),
                               &size.to_be_bytes(),&entries.to_be_bytes(),&regular,&weighted]);
        for _ in 0..i.trailing_ones() {value=h(&[1],&[&peaks.pop().unwrap(),&value]);}
        peaks.push(value);
    }
    if check_raw {
        let (mut checked,mut at)=(hash(b"CPCHAIN0"),0u64);
        let mut forest:Vec<(u32,Hash)>=Vec::new();
        for _ in 0..epoch {
            let first=at;
            let n=r.u32();
            let groups=r.u32();
            let names=r.hash();
            assert!((1..=1<<20).contains(&n));
            let end=at.checked_add(u64::from(n)).unwrap();
            let mut roots=Vec::new();
            while at<end {
                let level=(end-at).ilog2().min(at.trailing_zeros());
                let mut k=level;
                let mut v=r.hash();
                roots.extend(v);
                while forest.last().is_some_and(|(j,_)|*j==k) {
                    v=h(&[1],&[&forest.pop().unwrap().1,&v]); k+=1;
                }
                forest.push((k,v));
                at+=1u64<<level;
            }
            let cells=h(b"CPRAWS01",&[&((roots.len()/32) as u32).to_be_bytes(),&roots]);
            checked=h(b"CPCHAIN1",&[&checked,b"CPSRC001",&policy,&first.to_be_bytes(),&u64::from(n).to_be_bytes(),
                                   &groups.to_be_bytes(),&cells,&names]);
        }
        let canonical=forest.into_iter().rev().map(|(_,v)|v).reduce(|right,left|h(&[1],&[&left,&right])).unwrap();
        assert_eq!((checked,at,canonical),(chain,size,raw));
    }
    r.done();
    let catalogue=peaks.into_iter().rev().reduce(|right,left|h(&[1],&[&left,&right])).unwrap();
    let mut claim=(if check_raw {b"ARcover2"} else {b"ARcover1"}).to_vec();
    claim.extend(image); claim.extend(policy); claim.extend(size.to_be_bytes()); claim.extend(epoch.to_be_bytes());
    claim.extend(chain); claim.extend(raw); claim.extend(u64::from(count).to_be_bytes()); claim.extend(catalogue);
    claim.push(claims); claim.extend(prior);
    env::commit_slice(&claim);
}
