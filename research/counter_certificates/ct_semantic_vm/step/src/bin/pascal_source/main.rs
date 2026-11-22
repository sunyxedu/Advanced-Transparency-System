//! Certify a deterministic Pascal-capacity bracketing over the exact ordered flat-source leaves.
#![no_main]

use risc0_zkvm::{guest::env,sha::Digest};
use std::io::Read;

#[allow(dead_code)]
#[path="../monotone_graph/wire.rs"]
mod wire;
use wire::{h,hash,Hash,Input};

type Node=(u64,Hash);

fn branch(a:Node,b:Node)->Node {
    (a.0.checked_add(b.0).unwrap(),h(b"ASbranch",&[&a.0.to_be_bytes(),&a.1,&b.0.to_be_bytes(),&b.1]))
}

fn capacities(n:u64)->Vec<Vec<u64>> {
    let mut levels=vec![vec![1u64]];
    while levels.last().unwrap()[(levels.len()-1)/2]<n {
        let prior=levels.last().unwrap();
        let mut row=vec![1];
        for pair in prior.windows(2) {row.push(pair[0].saturating_add(pair[1]).min(n));}
        row.push(1);
        levels.push(row);
    }
    levels
}

fn shape(values:&[Hash],a:usize,b:usize,cap:&[Vec<u64>])->Node {
    if values.len()==1 {return (1,values[0]);}
    assert!(a>0 && b>0);
    let n=values.len() as u64;
    let left_cap=cap[a+b-1][a-1];let right_cap=cap[a+b-1][a];
    let split=(n/2).clamp(n.saturating_sub(right_cap).max(1),left_cap.min(n-1)) as usize;
    branch(shape(&values[..split],a-1,b,cap),shape(&values[split..],a,b-1,cap))
}

fn rfc(values:&[Hash])->Node {
    if values.len()==1 {return (1,values[0]);}
    let split=1usize<<(values.len()-1).ilog2();
    branch(rfc(&values[..split]),rfc(&values[split..]))
}

risc0_zkvm::guest::entry!(main);
fn main() {
    let mut data=Vec::new();
    env::stdin().read_to_end(&mut data).unwrap();
    let mut r=Input(&data);
    assert_eq!(r.take(8),b"PVinput1");
    let mode=r.byte();assert!(mode<=1);
    let issuer=r.hash();
    let journal=r.field();
    env::verify(Digest::from(issuer),journal).unwrap();
    let mut j=Input(journal);
    assert_eq!(j.take(8),b"BHclaim1");
    let _policy=j.hash();let epoch=j.u32();let size=j.u64();
    let _raw=j.hash();let _chain=j.hash();let n=j.u64();let old=j.hash();let _catalogue=j.hash();
    let roles=j.byte();assert!((1..=2).contains(&roles) && epoch>0 && size>0);
    j.take(64*usize::from(roles));j.done();
    let count=usize::try_from(n).unwrap();
    let bits=count.checked_mul(2).unwrap().saturating_sub(1);
    let tape=r.take(bits.div_ceil(8));
    if bits%8!=0 {assert_eq!(tape.last().unwrap() & ((1u8<<(8-bits%8))-1),0);}
    assert_eq!(r.0.len(),count.checked_mul(32).unwrap());
    let leaves:Vec<Hash>=(0..count).map(|_|r.hash()).collect();r.done();
    let new=if count==0 {assert_eq!(old,hash(b""));old} else {
        let mut heads=Vec::new();let mut at=0;
        for step in 0..bits {
            if (tape[step/8]>>(7-step%8))&1==0 {
                heads.push((1,leaves[at]));at+=1;
            } else {
                let right=heads.pop().unwrap();let left=heads.pop().unwrap();
                heads.push(branch(left,right));
            }
        }
        assert_eq!(at,count);assert_eq!(heads.as_slice(),[(n,old)]);
        if mode==0 {
            let levels=capacities(n);
            let h=levels.len()-1;
            shape(&leaves,h/2,h-h/2,&levels).1
        } else {rfc(&leaves).1}
    };
    let mut result=b"PVclaim1".to_vec();
    result.push(mode);result.extend(issuer);result.extend(hash(journal));result.extend(n.to_be_bytes());result.extend(new);
    env::commit_slice(&result);
}
