//! Bind either global-rank or append-oriented per-key successor chains to genuine flat-source preimages.
#![no_main]
use risc0_zkvm::{guest::env,sha::Digest};
use std::collections::BTreeMap;
use std::io::Read;
#[allow(dead_code)]
#[path="../monotone_graph/wire.rs"]
mod wire;
use wire::{h,hash,Hash,Input};

fn nat(r:&mut Input)->u64 {
    let mut result=0u64;
    for j in 0..10 {
        let b=r.byte();
        if j==9 {assert!(b<=1);}
        result|=u64::from(b&127)<<(7*j);
        if b<128 {assert!(j==0||b!=0);return result;}
    }
    panic!("excess variable integer")
}
fn fork(a:(u64,Hash),b:(u64,Hash))->(u64,Hash){
    (a.0.checked_add(b.0).unwrap(),h(b"ASbranch",&[&a.0.to_be_bytes(),&a.1,&b.0.to_be_bytes(),&b.1]))
}
fn mt(v:&[Hash])->Hash{
    match v.len(){
        0=>hash(b""),1=>v[0],n=>{
            let m=1usize<<(n-1).ilog2();h(&[1],&[&mt(&v[..m]),&mt(&v[m..])])
        }
    }
}
fn optimal(values:&[Hash])->Hash{
    let n=values.len();
    if n<=2{return mt(values);}
    let mut base=2usize;
    while base.saturating_add(base/2)<n {base=base.checked_mul(2).unwrap();}
    if n<=base{return mt(values);}
    let extra=n-base;
    fn position(j:usize,e:usize)->usize{j+(j/2).min(e)}
    fn group(values:&[Hash],start:usize,width:usize,e:usize)->Hash{
        if width==1{return mt(values);}
        let mid=width/2;
        let split=position(start+mid,e)-position(start,e);
        h(&[1],&[&group(&values[..split],start,mid,e),&group(&values[split..],start+mid,mid,e)])
    }
    group(values,0,base,extra)
}

fn terminal(key:Option<Hash>,after:Option<Hash>,pos:u64,chain:Hash)->Hash{
    let mut b=vec![u8::from(key.is_some())+2*u8::from(after.is_some())];
    if let Some(k)=key{b.extend(k);}
    if let Some(k)=after{b.extend(k);}
    b.extend(pos.to_be_bytes());b.extend(chain);h(b"KSt1",&[&b])
}

risc0_zkvm::guest::entry!(main);
fn main(){
    let mut data=Vec::new();env::stdin().read_to_end(&mut data).unwrap();
    let mut r=Input(&data);assert_eq!(r.take(8),b"SCinput1");
    let mode=r.byte();assert!(mode<=2);
    let issuer=r.hash();let journal=r.field();env::verify(Digest::from(issuer),journal).unwrap();
    let mut orig=Input(journal);assert_eq!(orig.take(8),b"BHclaim1");
    orig.hash();let epoch=orig.u32();let size=orig.u64();orig.hash();orig.hash();
    let n=orig.u64();let old=orig.hash();orig.hash();let roles=orig.byte();assert!((1..=2).contains(&roles)&&epoch>0&&size>0);
    orig.take(64*usize::from(roles));orig.done();
    let count=usize::try_from(n).unwrap();
    let bits=count.checked_mul(2).unwrap().saturating_sub(1);let ops=r.take(bits.div_ceil(8));
    if bits%8!=0 {assert_eq!(ops.last().unwrap()&((1u8<<(8-bits%8))-1),0);}
    let groups=r.u32() as usize;assert!(groups<=count);
    let mut old_leaves=Vec::with_capacity(count);
    let mut by_position=BTreeMap::<u64,Hash>::new();let mut prior_key=None;
    let mut global=hash(b"GCh0");let start=hash(b"KCh0");
    let mut global_values=Vec::new();let mut rows=Vec::new();
    let mut bounds=Vec::<(Hash,u64,u64,Hash)>::new();
    for _ in 0..groups {
        let k=r.hash();assert!(prior_key.is_none_or(|x|x<k));prior_key=Some(k);
        let m=usize::try_from(nat(&mut r)).unwrap();
        assert!(m>0 && m<=count-old_leaves.len());
        let mut last=0u64;let mut chain=start;let mut first=0;
        for j in 0..m {
            let pos=last.checked_add(nat(&mut r)).unwrap();assert!(pos<size);
            if j==0 {first=pos;}
            let raw=*by_position.entry(pos).or_insert_with(||r.hash());
            old_leaves.push(h(&[0],&[b"BHentry1",&k,&pos.to_be_bytes(),&raw]));
            if mode!=1 {
                global=h(b"GCh1",&[&global,&k,&pos.to_be_bytes(),&raw]);
                global_values.push(global);
            } else {
                let row=h(b"KSc1",&[&k,&pos.to_be_bytes(),&last.to_be_bytes(),&chain]);
                rows.push((pos,k,row));
                chain=h(b"KCh1",&[&last.to_be_bytes(),&chain,&pos.to_be_bytes(),&raw]);
            }
            last=pos+1;
        }
        if mode==1 {bounds.push((k,first,last,chain));}
    }
    r.done();assert_eq!(old_leaves.len(),count);
    let mut stack=Vec::new();let mut read=0;
    for i in 0..bits {
        if ops[i/8]&(128>>(i%8))==0 {stack.push((1,old_leaves[read]));read+=1;}
        else {let b=stack.pop().unwrap();let a=stack.pop().unwrap();stack.push(fork(a,b));}
    }
    if n==0 {assert_eq!(old,hash(b""));} else {assert_eq!(stack.as_slice(),[(n,old)]);}
    let (occurrences,heads)=if mode!=1 {(if mode==0{mt(&global_values)}else{optimal(&global_values)},hash(b""))}else{
        rows.sort_unstable_by_key(|(p,k,_)|(*p,*k));
        let values=rows.into_iter().map(|(_,_,v)|v).collect::<Vec<_>>();
        let lower=terminal(None,bounds.first().map(|z|z.0),0,start);
        let mut by_birth=Vec::new();
        for (j,&(k,first,last,chain)) in bounds.iter().enumerate() {
            by_birth.push((first,k,terminal(Some(k),bounds.get(j+1).map(|z|z.0),last,chain)));
        }
        by_birth.sort_unstable_by_key(|(p,k,_)|(*p,*k));
        let terms=std::iter::once(lower).chain(by_birth.into_iter().map(|(_,_,v)|v)).collect::<Vec<_>>();
        (mt(&values),mt(&terms))
    };
    let mut claim=b"SCclaim1".to_vec();claim.push(mode);claim.extend(issuer);claim.extend(hash(journal));
    claim.extend(n.to_be_bytes());claim.extend((groups as u64).to_be_bytes());claim.extend(occurrences);claim.extend(heads);
    env::commit_slice(&claim);
}
