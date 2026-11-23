#![no_main]
// Authenticate a span with public islands between the private block runs.
use std::io::{BufReader,Read};
use risc0_zkvm::{guest::env,sha::{Digest,Impl,Sha256,SHA256_INIT}};
use risc0_zkvm::sha::rust_crypto::{Digest as HashTrait,Sha256 as StreamHash};
use risc0_zkvm_platform::syscall::sys_sha_buffer;

risc0_zkvm::guest::entry!(main);
#[repr(align(4))]
struct Blocks([u8;4096]);

fn word(r:&mut impl Read)->u32 {
    let mut b=[0;4];r.read_exact(&mut b).unwrap();u32::from_be_bytes(b)
}
fn join(l:Digest,r:Digest)->Digest {
    let mut b=[1u8;65];b[1..33].copy_from_slice(l.as_bytes());b[33..].copy_from_slice(r.as_bytes());*Impl::hash_bytes(&b)
}
fn main(){
    let mut r=BufReader::with_capacity(8192,env::stdin());let mut tag=[0;8];
    r.read_exact(&mut tag).unwrap();assert_eq!(&tag,b"RSspJob1");
    let np=word(&mut r);assert!(np<=1<<24);
    let mut peaks=Vec::new();let mut buf=Blocks([0;4096]);
    for _ in 0..np {
        let n=word(&mut r);assert!(n>0 && n<=1<<24);
        let mut h=StreamHash::new();
        h.update(b"\0RSbatch1");h.update(n.to_be_bytes());
        for _ in 0..n {
            let a=word(&mut r);let len=word(&mut r);let runs=word(&mut r);
            assert!(runs>0 && runs%2==1 && runs<=len && a.checked_add(len).is_some());
            let mut before=[0;32];r.read_exact(&mut before).unwrap();
            let initial=Digest::from_bytes(before);if a==0{assert_eq!(initial,SHA256_INIT);}
            h.update(a.to_be_bytes());h.update(len.to_be_bytes());h.update(runs.to_be_bytes());h.update(before);
            let mut state:[u32;8]=initial.into();let mut total=0u32;
            for j in 0..runs {
                let count=word(&mut r);assert!(count>0 && count<=len-total);h.update(count.to_be_bytes());
                let mut done=0;
                while done<count {
                    let blocks=(count-done).min(64);let data=&mut buf.0[..64*blocks as usize];
                    r.read_exact(data).unwrap();
                    if a==0 && total==0 && done==0{assert_eq!(data[0],0);}
                    let p=&mut state as *mut [u32;8];
                    unsafe {sys_sha_buffer(p,p.cast_const(),data.as_ptr(),blocks);}
                    if j%2==1 {h.update(&*data);}
                    done+=blocks;
                }
                total+=count;
            }
            assert_eq!(total,len);h.update(Digest::from(state).as_bytes());
        }
        let mut value=Digest::from_bytes(h.finalize().into());let mut w=1u32;
        while peaks.last().is_some_and(|(x,_)|*x==w){let (_,l)=peaks.pop().unwrap();value=join(l,value);w*=2;}
        peaks.push((w,value));
    }
    assert_eq!(r.read(&mut [0;1]).unwrap(),0);
    let mut hashes=peaks.into_iter().rev().map(|(_,v)|v);
    let root=match hashes.next(){Some(r)=>hashes.fold(r,|r,l|join(l,r)),None=>*Impl::hash_bytes(&[])};
    env::commit_slice(b"RSspan01");env::commit_slice(&np.to_be_bytes());env::commit_slice(root.as_bytes());
}
