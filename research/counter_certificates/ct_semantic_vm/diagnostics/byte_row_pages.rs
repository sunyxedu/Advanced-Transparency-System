#![no_main]

use risc0_zkvm::{guest::env,sha::{Digest,Impl,Sha256}};
use std::io::{BufReader,Read};

risc0_zkvm::guest::entry!(main);

fn word(input: &mut impl Read) -> u32 {
    let mut bytes=[0;4];input.read_exact(&mut bytes).unwrap();u32::from_be_bytes(bytes)
}

fn natural(bytes:&[u8], at:&mut usize) -> usize {
    let mut value=0u32;
    for shift in (0..32).step_by(7) {
        let v=bytes[*at];*at+=1;
        assert!(shift<28 || v<16);
        value|=u32::from(v&127)<<shift;
        if v<128 {assert!(shift==0 || v!=0);return value as usize;}
    }
    panic!("invalid run coordinate")
}

fn join(left:Digest,right:Digest)->Digest {
    let mut b=[1u8;65];b[1..33].copy_from_slice(left.as_bytes());b[33..].copy_from_slice(right.as_bytes());
    *Impl::hash_bytes(&b)
}

fn emit(row:&[u8],shape:&[u8],page:&mut Vec<u8>) {
    let n=row.len()-1;let count=shape[0] as usize;assert!(count<=254);
    let dict_end=1+32*count;assert!(dict_end<=shape.len());
    let mut previous:&[u8]=&[0;32];
    for i in 0..count {
        let mask=&shape[1+32*i..33+32*i];assert!(mask>previous);previous=mask;
    }
    page.extend_from_slice(Impl::hash_bytes(row).as_bytes());
    page.extend_from_slice(&(n as u32).to_be_bytes());
    page.extend_from_slice(&(shape.len() as u32).to_be_bytes());page.extend_from_slice(shape);
    let mut at=dict_end;let runs=natural(shape,&mut at);assert!((1..=n).contains(&runs));
    let mut end=0usize;let mut prev_class=usize::MAX;let mut used=[false;255];
    for _ in 0..runs {
        let gap=natural(shape,&mut at);let length=natural(shape,&mut at);let start=end.checked_add(gap).unwrap();
        let next=start.checked_add(length).unwrap();assert!(length>0 && next<=n);
        let class=if count==0 {0} else {let z=shape[at] as usize;at+=1;z};
        assert!(class<=count && (gap!=0 || class!=prev_class));used[class]=true;
        page.extend_from_slice(&row[1+end..1+start]);
        if class!=0 {
            let forbidden=&shape[1+32*(class-1)..1+32*class];
            for &byte in &row[1+start..1+next] {
                assert!(forbidden[(byte/8) as usize] & (1<<(byte%8))==0);
            }
        }
        end=next;prev_class=class;
    }
    assert!(at==shape.len() && used[1..=count].iter().all(|v| *v));
    page.extend_from_slice(&row[1+end..]);
}

fn main(){
    let mut input=BufReader::with_capacity(8192,env::stdin());
    let mut tag=[0u8;8];input.read_exact(&mut tag).unwrap();assert_eq!(&tag,b"BYpgJob1");
    let count=word(&mut input);assert!(count<=1<<24);
    let mut peaks=Vec::new();let mut row=Vec::new();let mut shape=Vec::new();let mut page=Vec::new();
    for i in 0..count {
        let members=word(&mut input);assert!((1..=256).contains(&members));
        page.clear();page.extend_from_slice(b"\0BYbatch1");page.extend_from_slice(&members.to_be_bytes());
        for _ in 0..members {
            let n=word(&mut input) as usize;let size=word(&mut input) as usize;
            assert!(n<=4*1024*1024-12 && size>0 && size<=12*n+8200);
            shape.resize(size,0);input.read_exact(&mut shape).unwrap();row.resize(n+1,0);row[0]=0;
            input.read_exact(&mut row[1..]).unwrap();emit(&row,&shape,&mut page);
            assert!(page.len()<=64*1024*1024);
        }
        let mut h=*Impl::hash_bytes(&page);let mut left=i;
        while left&1!=0 {h=join(peaks.pop().unwrap(),h);left>>=1;}peaks.push(h);
    }
    assert_eq!(input.read(&mut [0u8;1]).unwrap(),0);
    let root=match peaks.pop(){None=>*Impl::hash_bytes(&[]),Some(r)=>peaks.into_iter().rev().fold(r,|r,l|join(l,r))};
    env::commit_slice(b"BYpages1");env::commit_slice(&count.to_be_bytes());env::commit_slice(root.as_bytes());
}
