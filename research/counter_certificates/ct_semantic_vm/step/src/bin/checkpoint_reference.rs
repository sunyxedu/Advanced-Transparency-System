#![no_main]
use risc0_zkvm::guest::env;
use std::io::Read;
risc0_zkvm::guest::entry!(main);

#[allow(dead_code)]
mod index { include!("../../../guest/src/index.rs"); }
use ct_semantic_step::balance::checkpoint::{History,source_statement,source_widths,refined_packets};
#[path="../merkle_square.rs"]
mod merkle_square;
mod carry {include!("../../../checkpoint_carry.rs");}

use index::{hash,Hash};
use merkle_square::{Algorithm,Entry};

const POLICY: Hash = include!("../../../policy_id.rs");

fn read<const N:usize>(r:&mut impl Read) -> [u8;N] {
    let mut out=[0;N];
    r.read_exact(&mut out).unwrap();
    out
}

fn history(r:&mut impl Read) -> History {
    let tag=read::<1>(r)[0];
    let first=u64::from_be_bytes(read(r));
    let (last,count)=match tag {
        0 => (first,1),
        1 => {
            let last=u64::from_be_bytes(read(r));
            let count=u64::from_be_bytes(read(r));
            assert!(count>1);
            (last,count)
        }
        _ => panic!("invalid history tag"),
    };
    let h=History { first,last,count,root:read(r) };
    h.check();
    h
}

fn join(a:Hash,b:Hash) -> Hash {
    let mut msg=[0;65];
    msg[0]=1;
    msg[1..33].copy_from_slice(&a);
    msg[33..].copy_from_slice(&b);
    hash(&msg)
}

fn append(peaks:&mut Vec<(u64,Hash)>,mut width:u64,mut value:Hash) {
    while peaks.last().is_some_and(|p|p.0==width) {
        value=join(peaks.pop().unwrap().1,value);
        width=width.checked_mul(2).unwrap();
    }
    assert!(peaks.last().is_none_or(|p|p.0>width));
    peaks.push((width,value));
}

fn fold(peaks:&[(u64,Hash)]) -> Hash {
    peaks.iter().rev().map(|p|p.1).reduce(|b,a|join(a,b)).unwrap_or_else(||hash(&[]))
}

fn main() {
    let mut r=env::stdin();
    let magic=read::<8>(&mut r);
    let (cumulative,refined,output)=match &magic {
        b"MSQIN001"=>(false,false,b"MSQROOT1"), b"MSQIN002"=>(true,false,b"MSQROOT2"),
        b"MSQIN003"=>(false,true,b"MSQROOT3"), b"MSQIN004"=>(true,true,b"MSQROOT4"),
        _=>panic!("unknown reference source format"),
    };
    let kind=read::<1>(&mut r);
    let algorithm=match kind[0] { 1=>Algorithm::Shake,2=>Algorithm::Sha,_=>panic!("unknown reference hash") };
    let batches=u32::from_be_bytes(read(&mut r));
    assert!(batches <= 1 << 20);
    let image=ct_semantic_step::source_id();
    let mut raw=Vec::new();
    let mut offsets=Vec::new();
    let mut entries=Vec::new();
    let mut size=0u64;
    let mut epoch_count=0u32;
    let mut chain=hash(b"CPCHAIN0");
    for _ in 0..batches {
        let journal=read::<124>(&mut r);
        assert_eq!(&journal[..8],b"CPSRC001");
        assert_eq!(journal[8..40],POLICY);
        let start=u64::from_be_bytes(journal[40..48].try_into().unwrap());
        let n=u64::from_be_bytes(journal[48..56].try_into().unwrap());
        let k=u32::from_be_bytes(journal[56..60].try_into().unwrap());
        assert_eq!(start,size);
        assert!((1..=1 << 20).contains(&n) && k<=1 << 24);
        size=start.checked_add(n).unwrap();
        if cumulative {
            chain=carry::add(chain,&journal,hash);
        } else {
            env::verify(image,&journal[..]).unwrap();
        }
        let mut forest=Vec::new();
        for w in source_widths(start,n) {
            let root=read(&mut r);
            append(&mut raw,w,root);
            forest.push(root);
        }
        let rows:Vec<_>=(0..k).map(|_|(read(&mut r),history(&mut r))).collect();
        assert_eq!(&source_statement(POLICY,start,n,&forest,&rows)[..],&journal[..]);
        let (stride,packets)=if refined {
            let stride=u32::from_be_bytes(read(&mut r));
            (u64::from(stride),refined_packets(&mut r,start,n,stride,&rows))
        } else {(n,vec![rows])};
        let mut at=start;
        for packet in packets {
            let stop=at+(size-at).min(stride);
            let from=u32::try_from(entries.len()).unwrap();
            for (key,h) in packet {
                let pos=u32::try_from(entries.len()).unwrap();
                let mut value=Vec::new();
                h.compact(&mut value);
                entries.push(Entry::new(algorithm,&key,&value,pos));
            }
            let to=u32::try_from(entries.len()).unwrap();
            let mut boundary=vec![0];
            boundary.extend_from_slice(&at.to_be_bytes());
            boundary.extend_from_slice(&stop.to_be_bytes());
            boundary.extend_from_slice(&from.to_be_bytes());
            boundary.extend_from_slice(&to.to_be_bytes());
            append(&mut offsets,1,hash(&boundary));
            epoch_count=epoch_count.checked_add(1).unwrap();
            at=stop;
        }
        assert_eq!(at,size);
    }
    assert_eq!(r.read(&mut [0]).unwrap(),0);
    if cumulative {env::verify(image,&carry::journal(POLICY,size,batches,chain)[..]).unwrap();}
    env::commit_slice(output);
    env::commit_slice(&POLICY);
    env::commit_slice(&kind);
    env::commit_slice(&size.to_be_bytes());
    env::commit_slice(&fold(&raw));
    env::commit_slice(&epoch_count.to_be_bytes());
    env::commit_slice(&fold(&offsets));
    env::commit_slice(&u32::try_from(entries.len()).unwrap().to_be_bytes());
    for root in merkle_square::roots(algorithm,&entries) {
        env::commit_slice(&root);
    }
}
