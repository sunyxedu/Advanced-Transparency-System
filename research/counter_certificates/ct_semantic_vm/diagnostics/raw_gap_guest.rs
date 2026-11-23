#![no_main]
// Prove only the SHA-256 compression transitions that a raw observer did not replay.
use risc0_zkvm::{guest::env,sha::{Digest,Impl,Sha256,SHA256_INIT}};
use std::io::Read;

risc0_zkvm::guest::entry!(main);

fn word(r:&mut impl Read)->u32 {
    let mut b=[0u8;4];r.read_exact(&mut b).unwrap();u32::from_be_bytes(b)
}

fn main(){
    let mut r=env::stdin();
    let mut tag=[0u8;8];r.read_exact(&mut tag).unwrap();
    assert_eq!(&tag,b"RGjob001");
    let n=word(&mut r);assert!(n<=1<<24);
    let mut peaks=Vec::new();
    for _ in 0..n {
        let start=word(&mut r);
        let count=word(&mut r);
        assert!(count>0 && start.checked_add(count).is_some());
        let mut b=[0u8;32];r.read_exact(&mut b).unwrap();
        let before=Digest::from_bytes(b);
        if start==0 {assert_eq!(before,SHA256_INIT);}
        let mut state=before;
        let mut block=[0u8;64];
        for i in 0..count {
            r.read_exact(&mut block).unwrap();
            if i==0 && start==0 {assert_eq!(block[0],0);}
            let left=Digest::try_from(&block[..32]).unwrap();
            let right=Digest::try_from(&block[32..]).unwrap();
            state=*Impl::compress(&state,&left,&right);
        }
        let mut record=[0u8;81];
        record[1..9].copy_from_slice(b"RGedge01");
        record[9..13].copy_from_slice(&start.to_be_bytes());
        record[13..17].copy_from_slice(&count.to_be_bytes());
        record[17..49].copy_from_slice(before.as_bytes());
        record[49..].copy_from_slice(state.as_bytes());
        let mut leaf=*Impl::hash_bytes(&record);
        let mut w=1;
        while peaks.last().is_some_and(|(width,_)| *width==w) {
            let (_,left)=peaks.pop().unwrap();
            leaf=join(left,leaf);w*=2;
        }
        peaks.push((w,leaf));
    }
    assert_eq!(r.read(&mut [0u8;1]).unwrap(),0);
    env::commit_slice(b"RGvalid1");
    env::commit_slice(&n.to_be_bytes());
    let mut hashes=peaks.into_iter().rev().map(|(_,h)|h);
    let journal=match hashes.next() {
        None=>*Impl::hash_bytes(&[]),
        Some(right)=>hashes.fold(right,|right,left|join(left,right)),
    };
    env::commit_slice(journal.as_bytes());
}

fn join(left:Digest,right:Digest)->Digest {
    let mut block=[1u8;65];
    block[1..33].copy_from_slice(left.as_bytes());block[33..].copy_from_slice(right.as_bytes());
    *Impl::hash_bytes(&block)
}
