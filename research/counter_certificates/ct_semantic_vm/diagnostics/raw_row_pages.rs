#![no_main]

use risc0_zkvm::{guest::env, sha::{Digest,Impl,Sha256}};
use std::io::{BufReader,Read};

risc0_zkvm::guest::entry!(main);

fn word(r: &mut impl Read) -> u32 {
    let mut b = [0;4]; r.read_exact(&mut b).unwrap(); u32::from_be_bytes(b)
}

fn join(a: Digest, b: Digest) -> Digest {
    let mut v=[1;65];v[1..33].copy_from_slice(a.as_bytes());v[33..].copy_from_slice(b.as_bytes());
    *Impl::hash_bytes(&v)
}

fn main() {
    let mut r=BufReader::with_capacity(8192,env::stdin());
    let mut magic=[0;8];r.read_exact(&mut magic).unwrap();assert_eq!(&magic,b"RRpgJob1");
    let pages=word(&mut r);assert!(pages<=1<<24);
    let mut raw=Vec::new();let mut mask=Vec::new();let mut page=Vec::new();let mut peaks=Vec::new();
    for i in 0..pages {
        let count=word(&mut r);assert!((1..=256).contains(&count));
        page.clear();page.extend_from_slice(b"\0RRbatch1");page.extend_from_slice(&count.to_be_bytes());
        for _ in 0..count {
            let n=word(&mut r) as usize;assert!(n<=4*1024*1024-12);
            let blocks=(n+1)/64;
            mask.resize(blocks.div_ceil(8),0);r.read_exact(&mut mask).unwrap();
            assert!(mask.iter().any(|b| *b!=0) && (blocks%8==0 || mask.last().unwrap() >> (blocks%8)==0));
            raw.resize(n+1,0);raw[0]=0;r.read_exact(&mut raw[1..]).unwrap();
            page.extend_from_slice(Impl::hash_bytes(&raw).as_bytes());
            page.extend_from_slice(&(n as u32).to_be_bytes());page.extend_from_slice(&mask);
            let mut begin=1;
            for j in 0..blocks {
                if mask[j/8] & (1<<(j%8))!=0 {
                    if begin<64*j {page.extend_from_slice(&raw[begin..64*j]);}
                    begin=64*(j+1);
                }
            }
            page.extend_from_slice(&raw[begin..]);
            assert!(page.len()<=8*1024*1024);
        }
        let mut root=*Impl::hash_bytes(&page);let mut idx=i;
        while idx&1!=0 {root=join(peaks.pop().unwrap(),root);idx>>=1;}
        peaks.push(root);
    }
    assert_eq!(r.read(&mut [0;1]).unwrap(),0);
    let root=match peaks.pop() {
        Some(last)=>peaks.into_iter().rev().fold(last,|r,l|join(l,r)),None=>*Impl::hash_bytes(&[]),
    };
    env::commit_slice(b"RRpages1");env::commit_slice(&pages.to_be_bytes());env::commit_slice(root.as_bytes());
}
