#![no_main]
use risc0_zkvm::{guest::env,sha::{Digest,Impl,Sha256,SHA256_INIT}};
use risc0_zkvm_platform::syscall::sys_sha_buffer;
use std::io::{BufReader,Read};

risc0_zkvm::guest::entry!(main);

#[repr(align(4))]
struct Aligned([u8;4096]);

fn compress(s:&mut [u32;8], data:&[u8]) {
    assert!(data.len()%64==0 && data.as_ptr().align_offset(4)==0);
    if !data.is_empty() {
        let state=s as *mut [u32;8];
        unsafe {sys_sha_buffer(state,state.cast_const(),data.as_ptr(),(data.len()/64) as u32)}
    }
}

struct Page {
    state:[u32;8], pending:Aligned, used:usize, length:u64,
}

impl Page {
    fn new()->Self {
        Self{state:SHA256_INIT.into(),pending:Aligned([0;4096]),used:0,length:0}
    }
    fn update(&mut self,mut v:&[u8]) {
        self.length+=v.len() as u64;
        while !v.is_empty() {
            let n=v.len().min(4096-self.used);
            self.pending.0[self.used..self.used+n].copy_from_slice(&v[..n]);
            self.used+=n;v=&v[n..];
            if self.used==4096 {
                compress(&mut self.state,&self.pending.0);
                self.used=0;
            }
        }
    }
    fn finish(mut self)->Digest {
        let bits=(self.length*8).to_be_bytes();
        let zeros=(55+64-self.used%64)%64;
        self.update(&[0x80]);self.update(&[0;64][..zeros]);self.update(&bits);
        compress(&mut self.state,&self.pending.0[..self.used]);Digest::from(self.state)
    }
}

fn u32_be(r:&mut impl Read)->u32 {
    let mut b=[0;4];r.read_exact(&mut b).unwrap();u32::from_be_bytes(b)
}

fn join(a:Digest,b:Digest)->Digest {
    let mut v=[1u8;65];
    v[1..33].copy_from_slice(a.as_bytes());v[33..].copy_from_slice(b.as_bytes());
    *Impl::hash_bytes(&v)
}

fn main() {
    let mut r=BufReader::with_capacity(8192,env::stdin());
    let mut tag=[0u8;8];r.read_exact(&mut tag).unwrap();assert_eq!(&tag,b"RGpgJob1");
    let pages=u32_be(&mut r);assert!(pages<=1<<24);
    let mut peaks=Vec::new();let mut private=Aligned([0;4096]);
    for _ in 0..pages {
        let n=u32_be(&mut r);assert!(n>0 && n<=1<<24);
        let mut digest=Page::new();
        digest.update(b"\0RGbatch1");digest.update(&n.to_be_bytes());
        for _ in 0..n {
            let start=u32_be(&mut r);let count=u32_be(&mut r);
            assert!(count>0 && start.checked_add(count).is_some());
            let mut b=[0;32];r.read_exact(&mut b).unwrap();let before=Digest::from_bytes(b);
            if start==0 {assert_eq!(before,SHA256_INIT);}
            let mut state:[u32;8]=before.into();
            let mut left=count;
            while left>0 {
                let take=left.min(64);
                let data=&mut private.0[..64*take as usize];r.read_exact(data).unwrap();
                if start==0 && left==count {assert_eq!(data[0],0);}
                compress(&mut state,data);left-=take;
            }
            digest.update(&start.to_be_bytes());digest.update(&count.to_be_bytes());
            digest.update(before.as_bytes());digest.update(Digest::from(state).as_bytes());
        }
        let mut value=digest.finish();let mut w=1u32;
        while peaks.last().is_some_and(|(width,_)| *width==w) {
            let (_,left)=peaks.pop().unwrap();value=join(left,value);w*=2;
        }
        peaks.push((w,value));
    }
    assert_eq!(r.read(&mut [0;1]).unwrap(),0);
    let mut h=peaks.into_iter().rev().map(|(_,v)|v);
    let root=match h.next(){None=>*Impl::hash_bytes(&[]),Some(r)=>h.fold(r,|r,l|join(l,r))};
    env::commit_slice(b"RGpages1");env::commit_slice(&pages.to_be_bytes());env::commit_slice(root.as_bytes());
}
