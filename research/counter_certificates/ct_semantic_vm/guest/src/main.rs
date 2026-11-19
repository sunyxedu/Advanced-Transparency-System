#![no_main]

mod index;

use std::io::Read;
use risc0_zkvm::guest::env;
use index::{hash, maps, valid_key, Frontier, Hash, Occurrence};

risc0_zkvm::guest::entry!(main);

const SLAB: usize = 4*1024*1024;
const MAPPER: Hash =
    include!("../../policy_id.rs");
const MAGIC: &[u8;8] = b"CTVX0001";

unsafe extern "C" {
    fn ct_mapper_start();
    fn ct_mapper_record(raw: *const u8, len: u32, output: *mut *const u8) -> u32;
}

#[no_mangle]
pub extern "C" fn ct_mapping_abort(code: u32) -> ! {
    panic!("mapper stopped with code {code}");
}

#[no_mangle]
pub extern "C" fn __assert_func(_: *const u8, _: i32, _: *const u8, _: *const u8) -> ! {
    panic!("translated Wasm assertion");
}

fn word(source: &mut impl Read) -> u32 {
    let mut bytes=[0u8;4];
    source.read_exact(&mut bytes).unwrap();
    u32::from_le_bytes(bytes)
}

fn mapped(raw: &[u8], position: u64, raw_leaf: Hash, events: &mut Vec<Occurrence>) {
    let mut ptr=std::ptr::null();
    // The pinned bridge checks the returned region in the fixed Wasm memory.
    // Copy keys before calling the mapper again, which reuses its output slab.
    let len=unsafe { ct_mapper_record(raw.as_ptr(),raw.len().try_into().unwrap(),&mut ptr) };
    assert!(!ptr.is_null() && (8..=SLAB).contains(&(len as usize)));
    let mut out=unsafe { std::slice::from_raw_parts(ptr,len as usize) };
    assert_eq!(word(&mut out),1);
    let count=word(&mut out) as usize;
    assert!(count<=out.len()/5);
    for _ in 0..count {
        let size=word(&mut out) as usize;
        let (key,rest)=out.split_at(size);
        assert!(valid_key(key));
        events.push(Occurrence{key:key.to_vec(),position,raw_leaf});
        out=rest;
    }
    assert!(out.is_empty());
}

#[cfg(not(feature = "checkpoint-source"))] fn main() {
    let mut input=env::stdin();
    let count=word(&mut input);
    assert!(count<=1<<20);
    let mut raw=Frontier::default();
    let mut events=Vec::new();
    if count>0 { unsafe { ct_mapper_start() } }
    for position in 0..count {
        let len=word(&mut input) as usize;
        assert!(len<=SLAB-12);
        let mut record=vec![0u8;len+1];
        input.read_exact(&mut record[1..]).unwrap();
        let digest=hash(&record);
        raw.append(digest);
        mapped(&record[1..],u64::from(position),digest,&mut events);
    }
    let mut tail=[0;1];
    assert_eq!(input.read(&mut tail).unwrap(),0);
    let roots=maps(&events);
    env::commit_slice(MAGIC);
    env::commit_slice(&MAPPER);
    env::commit_slice(&u64::from(count).to_be_bytes());
    env::commit_slice(&raw.root());
    env::commit_slice(&roots.native);
    env::commit_slice(&roots.payload);
}

#[cfg(feature = "checkpoint-source")]
mod checkpoint;

#[cfg(feature = "checkpoint-source")]
fn main() {
    checkpoint::run();
}
