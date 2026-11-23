#![no_main]
// Resolve an already certified byte projection, then compute an independently bound native expression cut.
use risc0_zkvm::{guest::env,sha::{Digest,Impl,Sha256}};
use risc0_zkvm::sha::rust_crypto::{Digest as HashTrait,Sha256 as Stream};
use std::io::{BufReader,Read};

risc0_zkvm::guest::entry!(main);
const PARENT:[u8;32]=*include_bytes!("parent.id");

fn word(f:&mut impl Read)->u32{let mut b=[0;4];f.read_exact(&mut b).unwrap();u32::from_be_bytes(b)}
fn bytes(f:&mut impl Read,n:usize)->Vec<u8>{let mut b=vec![0;n];f.read_exact(&mut b).unwrap();b}
fn digest(f:&mut impl Read)->Digest{let mut b=[0;32];f.read_exact(&mut b).unwrap();Digest::from_bytes(b)}

fn natural(shape:&[u8],at:&mut usize)->usize{
    let mut v=0u32;
    for s in (0..32).step_by(7) {
        let b=shape[*at];*at+=1;assert!(s<28 || b<16);v|=u32::from(b&127)<<s;
        if b<128 {assert!(s==0 || b!=0);return v as usize;}
    }
    panic!("bad integer")
}

fn visible(n:usize,s:&[u8])->usize {
    if s.is_empty(){return n;}
    let classes=s[0] as usize;assert!(classes<=254);
    let mut at=1+32*classes;assert!(at<s.len());
    let count=natural(s,&mut at);assert!((1..=n).contains(&count));
    let mut prev=0;let mut hidden=0;
    for _ in 0..count{
        let gap=natural(s,&mut at);let len=natural(s,&mut at);assert!(len>0 && gap<=n-prev);
        prev+=gap;assert!(len<=n-prev);prev+=len;hidden+=len;
        if classes>0{assert!(s[at] as usize<=classes);at+=1;}
    }
    assert_eq!(at,s.len());n-hidden
}

fn join(a:Digest,b:Digest)->Digest{
    let mut v=[1u8;65];v[1..33].copy_from_slice(a.as_bytes());v[33..].copy_from_slice(b.as_bytes());*Impl::hash_bytes(&v)
}
fn push(peaks:&mut Vec<(u32,Digest)>,mut h:Digest){
    let mut w=1;
    while peaks.last().is_some_and(|(v,_)|*v==w){h=join(peaks.pop().unwrap().1,h);w*=2;}
    peaks.push((w,h));
}
fn root(peaks:Vec<(u32,Digest)>)->Digest{
    let mut h=peaks.into_iter().rev().map(|(_,v)|v);
    match h.next(){Some(r)=>h.fold(r,|r,l|join(l,r)),None=>*Impl::hash_bytes(&[])}
}
fn header(n:u32)->Stream {
    let mut v=Stream::new();v.update(b"\0BYbatch1");v.update(n.to_be_bytes());v
}

fn main(){
    let mut f=BufReader::with_capacity(8192,env::stdin());
    assert_eq!(bytes(&mut f,8),b"BHjob001");
    let parent=bytes(&mut f,44);assert_eq!(&parent[..8],b"BYpages1");
    env::verify(Digest::from_bytes(PARENT),&parent[..]).unwrap();
    let pages_count=u32::from_be_bytes(parent[8..12].try_into().unwrap());assert!(pages_count<=1<<24);
    let len=word(&mut f);assert!(len<=1<<24);
    let counts=(0..pages_count).map(|_|{let n=word(&mut f);assert!((1..=256).contains(&n));n}).collect::<Vec<_>>();
    let mut page_id=0;let mut in_page=0;
    let mut old_hash=header(counts.first().copied().unwrap_or(0));
    let mut review=Stream::new();review.update(b"BHview01");review.update(len.to_be_bytes());
    let mut raw_peaks=Vec::new();let mut parent_peaks=Vec::new();let mut values=Vec::new();
    for _ in 0..len{
        let n=word(&mut f);let size=word(&mut f);
        assert!(n<=4*1024*1024-12 && size<=12*n+8200);
        let shape=bytes(&mut f,size as usize);let amount=visible(n as usize,&shape);
        let shown=bytes(&mut f,amount);
        review.update(n.to_be_bytes());review.update(size.to_be_bytes());review.update(&shape);review.update(&shown);
        let h=if shape.is_empty(){
            let mut calc=Stream::new();calc.update([0]);calc.update(&shown);
            Digest::from_bytes(calc.finalize().into())
        } else {
            assert!(page_id<counts.len());
            let h=digest(&mut f);old_hash.update(h.as_bytes());old_hash.update(n.to_be_bytes());
            old_hash.update(size.to_be_bytes());old_hash.update(&shape);old_hash.update(&shown);
            in_page+=1;
            if in_page==counts[page_id]{
                let done=std::mem::replace(&mut old_hash,header(counts.get(page_id+1).copied().unwrap_or(0)));
                push(&mut parent_peaks,Digest::from_bytes(done.finalize().into()));in_page=0;page_id+=1;
            }
            h
        };
        push(&mut raw_peaks,h);values.push(h);
    }
    assert!(page_id==counts.len() && in_page==0 && root(parent_peaks).as_bytes()==&parent[12..]);
    let mut program=Stream::new();let mut boundary=Stream::new();
    #[cfg(not(feature="two-way"))]
    {program.update(b"BHplan01");boundary.update(b"BHsend01");}
    #[cfg(feature="two-way")]
    {
        program.update(b"BHplan02");boundary.update(b"BHsend02");
        let reverse=word(&mut f);assert!(reverse<=1<<24);
        program.update(reverse.to_be_bytes());boundary.update(reverse.to_be_bytes());
        for _ in 0..reverse{
            let supplied=digest(&mut f);values.push(supplied);boundary.update(supplied.as_bytes());
        }
    }
    let ops=word(&mut f);assert!(ops<=1<<25);program.update(ops.to_be_bytes());
    let mut expr=Vec::new();
    for _ in 0..ops{
        let num=word(&mut f);assert!((1..=32).contains(&num));program.update(num.to_be_bytes());expr.clear();
        for _ in 0..num{
            let mut code=[0];f.read_exact(&mut code).unwrap();let val=word(&mut f);
            program.update(code);program.update(val.to_be_bytes());
            match code[0]{
                0=>{assert!(val<=4096);let lit=bytes(&mut f,val as usize);program.update(&lit);expr.extend_from_slice(&lit);},
                1=>{let h=values[val as usize];expr.extend_from_slice(h.as_bytes());},
                _=>panic!("bad gate field")
            }
        }
        values.push(*Impl::hash_bytes(&expr));
    }
    let k=word(&mut f);assert!(k as usize<=values.len());program.update(k.to_be_bytes());
    for _ in 0..k{
        let j=word(&mut f);program.update(j.to_be_bytes());boundary.update(values[j as usize].as_bytes());
    }
    assert_eq!(f.read(&mut [0;1]).unwrap(),0);
    env::commit_slice(b"BHvalid1");env::commit_slice(&len.to_be_bytes());env::commit_slice(root(raw_peaks).as_bytes());
    env::commit_slice(&review.finalize());env::commit_slice(&program.finalize());env::commit_slice(&boundary.finalize());
}
