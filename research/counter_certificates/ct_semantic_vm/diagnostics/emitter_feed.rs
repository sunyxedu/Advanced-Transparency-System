#![no_main]

use risc0_zkvm::{guest::env,sha::{Digest,Impl,Sha256}};
use std::io::{BufReader,Read};

#[cfg(not(feature="sparse"))] risc0_zkvm::guest::entry!(main);

fn word(r:&mut impl Read)->u32 {let mut t=[0;4];r.read_exact(&mut t).unwrap();u32::from_be_bytes(t)}
fn hash(b:&[u8])->Digest {*Impl::hash_bytes(b)}
fn join(l:Digest,r:Digest)->Digest {
    let mut b=[1;65];b[1..33].copy_from_slice(l.as_bytes());b[33..].copy_from_slice(r.as_bytes());hash(&b)
}
fn append<T:Copy>(peaks:&mut Vec<T>,mut n:usize,mut x:T,f:fn(T,T)->T) {
    while n&1!=0 {x=f(peaks.pop().unwrap(),x);n>>=1;}peaks.push(x);
}
fn root<T:Copy>(peaks:&[T],f:fn(T,T)->T)->T {
    let (r,l)=peaks.split_last().unwrap();l.iter().rev().fold(*r,|acc,x|f(*x,acc))
}
#[derive(Copy,Clone)]
struct Ref {lo:u64,hi:u64,n:u64,h:Digest}
impl Ref {
    fn fields(self,b:&mut Vec<u8>){
        b.extend(self.lo.to_be_bytes());b.extend(self.hi.to_be_bytes());b.extend(self.n.to_be_bytes());
        b.extend(self.h.as_bytes());
    }
}
fn posting(p:u64,h:Digest)->Ref{
    let mut b=[0;48];b[..8].copy_from_slice(b"NPATOM01");b[8..16].copy_from_slice(&p.to_be_bytes());
    b[16..].copy_from_slice(h.as_bytes());Ref{lo:p,hi:p,n:1,h:hash(&b)}
}
fn fork(l:Ref,r:Ref)->Ref{
    assert!(l.hi<r.lo);let mut b=Vec::with_capacity(120);b.extend(b"NPJOIN01");l.fields(&mut b);r.fields(&mut b);
    Ref{lo:l.lo,hi:r.hi,n:l.n+r.n,h:hash(&b)}
}
fn varint(b:&[u8],cursor:&mut usize)->usize {
    let mut n=0u32;
    for shift in (0..32).step_by(7){
        let v=b[*cursor];*cursor+=1;assert!(shift!=28||v<16);
        n|=u32::from(v&127)<<shift;
        if v<128 {assert!(shift==0||v>0);return n as usize;}
    }
    panic!("invalid projection coordinate")
}
fn visible(original:&[u8],shape:&[u8])->Vec<u8>{
    if shape.is_empty(){return original.to_vec();}
    let classes=usize::from(shape[0]);let start=1+32*classes;
    assert!(classes<255 && start<=shape.len());
    let dict:Vec<_>=shape[1..start].chunks_exact(32).collect();
    assert!(dict.iter().all(|m|m.iter().any(|&v|v!=0)) && dict.windows(2).all(|w|w[0]<w[1]));
    let mut used=vec![false;classes];let mut i=start;let runs=varint(shape,&mut i);
    assert!(runs>0 && runs<=original.len());
    let mut out=Vec::new();let mut past=0usize;let mut last=None;
    for _ in 0..runs{
        let gap=varint(shape,&mut i);let len=varint(shape,&mut i);
        let a=past.checked_add(gap).unwrap();let z=a.checked_add(len).unwrap();
        let class=if classes==0 {0} else {let v=usize::from(shape[i]);i+=1;v};
        assert!(class<=classes && len>0 && z<=original.len() && (gap>0||last!=Some(class)));
        out.extend(&original[past..a]);
        if class>0 {
            used[class-1]=true;let mask=dict[class-1];
            for &v in &original[a..z]{assert!(mask[(v/8) as usize]&(1<<(v%8))==0);}
        }
        past=z;last=Some(class);
    }
    assert!(i==shape.len() && used.iter().all(|&v|v));out.extend(&original[past..]);out
}
fn page_start()->Vec<u8>{let mut p=b"\0SFobpg01".to_vec();p.extend([0;4]);p}
fn close_page(page:&mut Vec<u8>,items:&mut usize,peaks:&mut Vec<Digest>,count:&mut usize){
    if *items>0 {
        page[9..13].copy_from_slice(&(*items as u32).to_be_bytes());append(peaks,*count,hash(page),join);
        *count+=1;*items=0;*page=page_start();
    }
}
fn main(){
    let mut rd=BufReader::with_capacity(8192,env::stdin());let mut tag=[0;8];
    rd.read_exact(&mut tag).unwrap();assert_eq!(&tag,b"SFinput1");
    let epochs=word(&mut rd);assert!(epochs>0);
    let mut raw_peaks=Vec::new();let mut cut_peaks=Vec::new();let mut seen=0usize;
    let mut raw_root=hash(&[]);
    for e in 0..epochs{
        let base=seen;let count=word(&mut rd) as usize;assert!((1..=1<<20).contains(&count));
        let mut page=page_start();let mut pages=Vec::new();let mut pcount=0;let mut inpage=0;
        let mut kept=b"SFleav01".to_vec();kept.extend([0;4]);let mut n_kept=0u32;
        let mut hashes=Vec::with_capacity(count);
        for j in 0..count{
            let n=word(&mut rd) as usize;let d=word(&mut rd) as usize;let mut flag=[0];
            rd.read_exact(&mut flag).unwrap();assert!(n<=4*1024*1024-12 && d<=12*n+8200 && flag[0]<2);
            let mut shape=vec![0;d];let mut row=vec![0;1+n];
            rd.read_exact(&mut shape).unwrap();rd.read_exact(&mut row[1..]).unwrap();
            let h=hash(&row);hashes.push(h);append(&mut raw_peaks,seen,h,join);seen=seen.checked_add(1).unwrap();
            let v=visible(&row[1..],&shape);
            if inpage==256 || page.len()+8+d+v.len()>64*1024*1024{close_page(&mut page,&mut inpage,&mut pages,&mut pcount);}
            page.extend((n as u32).to_be_bytes());page.extend((d as u32).to_be_bytes());page.extend(&shape);page.extend(v);
            assert!(page.len()<=64*1024*1024);inpage+=1;
            if flag[0]==1 {kept.extend((j as u32).to_be_bytes());kept.extend(h.as_bytes());n_kept+=1;}
        }
        close_page(&mut page,&mut inpage,&mut pages,&mut pcount);
        kept[8..12].copy_from_slice(&n_kept.to_be_bytes());
        let groups=word(&mut rd);let mut desc=b"SFgrps01".to_vec();desc.extend(groups.to_be_bytes());
        let mut previous=None;
        for _ in 0..groups{
            let mut key=[0;32];rd.read_exact(&mut key).unwrap();
            assert!(previous.is_none_or(|old|old<key));previous=Some(key);
            let k=word(&mut rd) as usize;assert!(k>0 && k<=count);
            desc.extend(key);desc.extend((k as u32).to_be_bytes());let mut forest=Vec::new();let mut last=None;
            for i in 0..k{
                let p=word(&mut rd) as usize;assert!(p<count && last.is_none_or(|z|z<p));last=Some(p);
                desc.extend((p as u32).to_be_bytes());append(&mut forest,i,posting((base+p) as u64,hashes[p]),fork);
            }
            desc.extend(root(&forest,fork).h.as_bytes());
        }
        raw_root=root(&raw_peaks,join);
        let mut frame=b"\0SFframe1".to_vec();frame.extend((e+1).to_be_bytes());frame.extend((base as u64).to_be_bytes());
        frame.extend((seen as u64).to_be_bytes());frame.extend(raw_root.as_bytes());frame.extend(root(&pages,join).as_bytes());
        frame.extend(hash(&kept).as_bytes());frame.extend(hash(&desc).as_bytes());append(&mut cut_peaks,e as usize,hash(&frame),join);
    }
    assert_eq!(rd.read(&mut [0;1]).unwrap(),0);
    env::commit_slice(b"SFclaim1");env::commit_slice(&epochs.to_be_bytes());env::commit_slice(&(seen as u64).to_be_bytes());
    env::commit_slice(raw_root.as_bytes());env::commit_slice(root(&cut_peaks,join).as_bytes());
}

#[cfg(feature="sparse")]
mod sparse;
