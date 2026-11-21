#![no_main]
use risc0_zkvm::guest::env;
use std::io::Read;

#[path="../class_sha.rs"]
mod index;
#[path="../class_dictionary.rs"]
mod dictionary;
#[allow(dead_code)]
mod source { include!("../../../checkpoint_hash.rs"); }
#[cfg(feature="integrated-source")]
#[path="../integrated_log.rs"]
mod integrated;

use dictionary::Dictionary;
use index::{hash,Hash};
use source::History;

risc0_zkvm::guest::entry!(main);

const POLICY:Hash=include!("../../../policy_id.rs");
const SLAB:usize=4*1024*1024;

unsafe extern "C" {
    fn ct_mapper_start();
    fn ct_mapper_record(raw:*const u8,len:u32,output:*mut *const u8)->u32;
}

#[no_mangle]
pub extern "C" fn ct_mapping_abort(code:u32)->! { panic!("mapper stopped with code {code}"); }
#[no_mangle]
pub extern "C" fn __assert_func(_: *const u8,_:i32,_:*const u8,_:*const u8)->! {
    panic!("translated Wasm assertion");
}

fn read<const N:usize>(input:&mut impl Read)->[u8;N] {
    let mut data=[0;N];
    input.read_exact(&mut data).unwrap();
    data
}

fn word(r:&mut impl Read)->usize {u32::from_le_bytes(read(r)) as usize}

fn valid(name:&[u8])->bool {
    (1..=1024).contains(&name.len()) && name.iter().all(|v|(0x21..=0x7e).contains(v))
}

fn visit_keys(raw:&[u8],mut emit:impl FnMut(&[u8])) {
    let mut ptr=std::ptr::null();
    // The pinned WASM bridge validates the returned span. Borrow it only until the next mapper call.
    let n=unsafe {ct_mapper_record(raw.as_ptr(),raw.len().try_into().unwrap(),&mut ptr)} as usize;
    assert!(!ptr.is_null() && (8..=SLAB).contains(&n));
    let mut packet=unsafe {std::slice::from_raw_parts(ptr,n)};
    assert_eq!(word(&mut packet),1);
    let keys=word(&mut packet);
    assert!(keys<=packet.len()/5);
    for _ in 0..keys {
        let length=word(&mut packet);
        let (name,rest)=packet.split_at(length);
        emit(name);
        packet=rest;
    }
    assert!(packet.is_empty());
}

struct Frontier<T> { size:u64, peaks:Vec<T> }

impl<T:Copy> Frontier<T> {
    fn new()->Self { Self{size:0,peaks:Vec::new()} }
    fn push(&mut self,mut next:T,mut join:impl FnMut(T,T)->T) {
        for _ in 0..self.size.trailing_ones() {
            next=join(self.peaks.pop().unwrap(),next);
        }
        self.peaks.push(next);
        self.size+=1;
    }
    fn fold(&self,mut join:impl FnMut(T,T)->T)->T {
        self.peaks.iter().rev().copied().reduce(|r,l|join(l,r)).unwrap()
    }
}

fn raw_join(a:Hash,b:Hash)->Hash {
    let mut data=[0;65];
    data[0]=1;
    data[1..33].copy_from_slice(&a);
    data[33..].copy_from_slice(&b);
    hash(&data)
}

fn join(a:History,b:History,scratch:&mut Vec<u8>)->History {
    assert!(a.last<b.first);
    scratch.clear();
    scratch.extend_from_slice(b"NPJOIN01");
    a.full(scratch);
    b.full(scratch);
    History{first:a.first,last:b.last,count:a.count.checked_add(b.count).unwrap(),root:hash(scratch)}
}

fn collect(input:&mut impl Read,base:u64,n:usize)->(Vec<Hash>,Vec<(Hash,History)>) {
    assert!((1..=1<<20).contains(&n));
    let mut dict=Dictionary::load(input);
    let c=dict.members.len();
    let mut groups:Vec<_>=(0..c).map(|_|Frontier::<History>::new()).collect();
    let mut hits=vec![0usize;c];
    let mut touched=Vec::new();
    let mut raw=Vec::new();
    let mut scratch=Vec::with_capacity(120);
    let mut roots=Vec::new();
    let mut at=base;
    let mut piece=Frontier::new();
    for width in source::widths(base,n as u64) {
        piece.size=0;
        piece.peaks.clear();
        for _ in 0..width {
            let len=word(input);
            assert!(len<=SLAB-12);
            raw.resize(len+1,0);
            input.read_exact(&mut raw[1..]).unwrap();
            let leaf=hash(&raw);
            piece.push(leaf,raw_join);
            visit_keys(&raw[1..],|name|{
                let rank=dict.lookup(name);
                let s=&mut dict.slots[rank];
                if s.last!=Some(at) {
                    s.last=Some(at);
                    if hits[s.class]==0 { touched.push(s.class); }
                    hits[s.class]+=1;
                }
            });
            if !touched.is_empty() {
                let atom=History::atom(at,leaf);
                for i in touched.drain(..) {
                    assert_eq!(hits[i],dict.members[i]);
                    hits[i]=0;
                    groups[i].push(atom,|l,r|join(l,r,&mut scratch));
                }
            }
            at+=1;
        }
        roots.push(piece.fold(raw_join));
    }
    let values:Vec<_>=groups.iter().map(|g|g.fold(|l,r|join(l,r,&mut scratch))).collect();
    let mut entries=Vec::with_capacity(dict.slots.len());
    for slot in dict.slots {
        assert!(slot.last.is_some());
        scratch.clear();
        scratch.extend_from_slice(b"BRROUT01");
        scratch.extend_from_slice(&slot.name);
        entries.push((hash(&scratch),values[slot.class]));
    }
    (roots,entries)
}

#[cfg(not(any(feature="integrated-source",feature="catalogued-source")))]
fn block(input:&mut impl Read,base:u64,n:usize)->Vec<u8> {
    let (roots,entries)=collect(input,base,n);
    source::statement(POLICY,base,n as u64,&roots,&entries)
}

#[cfg(not(any(feature="resumable-source",feature="forked-source")))] fn main() {
    let mut input=env::stdin();
    assert_eq!(&read::<8>(&mut input),b"CPCLASS1");
    let base=u64::from_be_bytes(read(&mut input));
    let count=word(&mut input);
    unsafe {ct_mapper_start();}
    let output=block(&mut input,base,count);
    assert_eq!(input.read(&mut [0]).unwrap(),0);
    env::commit_slice(&output);
}

#[cfg(feature="resumable-source")]
fn main() {
    let mut next=0u64;
    unsafe {ct_mapper_start();}
    loop {
        let mut input=env::stdin();
        assert_eq!(&read::<8>(&mut input),b"CPCLASS1");
        let base=u64::from_be_bytes(read(&mut input));
        assert_eq!(base,next);
        let count=word(&mut input);
        next=base.checked_add(count as u64).unwrap();
        let output=block(&mut input,base,count);
        assert_eq!(input.read(&mut [0]).unwrap(),0);
        env::commit_slice(&output);
        drop(output);
        env::pause(0);
    }
}

#[cfg(feature="forked-source")]
#[no_mangle]
pub static mut LOG_FRAME_ACTIVE:u32=0;

#[cfg(feature="forked-source")]
fn main() {
    let mut input=env::stdin();
    let mut next=0u64;
    let mut epoch=0u32;
    #[cfg(not(feature="integrated-source"))]
    let mut chain=hash(b"CPCHAIN0");
    #[cfg(feature="integrated-source")]
    let mut directory=integrated::Log::new();
    #[cfg(feature="catalogued-source")]
    let mut catalogue=ct_semantic_step::balance::checkpoint::catalogue::Catalogue::new();
    let mut frame=Vec::new();
    unsafe {ct_mapper_start();}
    loop {
        let length=u32::from_be_bytes(read(&mut input)) as usize;
        let padding=u32::from_be_bytes(read(&mut input));
        frame.resize(length,0);
        input.read_exact(&mut frame).unwrap();
        let mut private=frame.as_slice();
        assert_eq!(&read::<8>(&mut private),b"CPCLASS1");
        let base=u64::from_be_bytes(read(&mut private));
        let count=word(&mut private);
        assert_eq!(base,next);
        next=base.checked_add(count as u64).unwrap();
        epoch=epoch.checked_add(1).unwrap();
        // All remaining source bytes are in guest RAM. A normal interior VM split while this
        // marker is set can be replayed with the next private byte at the decision boundary.
        unsafe {std::ptr::write_volatile(&raw mut LOG_FRAME_ACTIVE,epoch);}
        #[cfg(not(feature="integrated-source"))]
        {
            #[cfg(not(feature="catalogued-source"))]
            let journal=block(&mut private,base,count);
            #[cfg(feature="catalogued-source")]
            let (roots,entries)=collect(&mut private,base,count);
            #[cfg(feature="catalogued-source")]
            let journal=source::statement(POLICY,base,count as u64,&roots,&entries);
            let mut message=[0u8;164];
            message[..8].copy_from_slice(b"CPCHAIN1");
            message[8..40].copy_from_slice(&chain);
            message[40..].copy_from_slice(&journal);
            chain=hash(&message);
            #[cfg(feature="catalogued-source")]
            {
                use ct_semantic_step::balance::checkpoint::History as Head;
                let rows:Vec<_>=entries.iter().map(|(k,r)|(*k,Head{first:r.first,last:r.last,count:r.count,root:r.root})).collect();
                catalogue.append(epoch,base,count as u64,&roots,&rows,chain);
            }
        }
        #[cfg(feature="integrated-source")]
        {
            let (roots,entries)=collect(&mut private,base,count);
            let mode=read::<1>(&mut private)[0];
            directory.apply(mode,base,count as u64,&roots,&entries,&mut private);
        }
        assert!(private.is_empty());
        for i in 0..padding { std::hint::black_box(i); }
        unsafe {std::ptr::write_volatile(&raw mut LOG_FRAME_ACTIVE,0);}
        match read::<1>(&mut input)[0] {
            0=>{
                #[cfg(not(feature="integrated-source"))]
                {
                    #[cfg(feature="catalogued-source")]
                    env::commit_slice(b"CPSCAT01");
                    env::commit_slice(b"CPCARRY1");
                    env::commit_slice(&POLICY);
                    env::commit_slice(&next.to_be_bytes());
                    env::commit_slice(&epoch.to_be_bytes());
                    env::commit_slice(&chain);
                    #[cfg(feature="catalogued-source")]
                    env::commit_slice(&catalogue.journal(POLICY,next,epoch));
                }
                #[cfg(feature="integrated-source")]
                env::commit_slice(&directory.journal(next,epoch));
                return;
            }
            1=>(),
            _=>panic!("unknown checkpoint decision"),
        }
    }
}
