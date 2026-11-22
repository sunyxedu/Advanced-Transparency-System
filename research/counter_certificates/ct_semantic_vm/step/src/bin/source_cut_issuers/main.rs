//! Bind retrospective normalized source cuts to the same raw and stateful endpoints in both original native directories.
#![no_main]

use risc0_zkvm::{guest::env,sha::Digest};
use std::io::Read;
#[allow(dead_code)]
#[path="../monotone_graph/wire.rs"]
mod wire;
pub mod index {pub use crate::wire::{hash,Hash};}
#[allow(dead_code)]
#[path="../../../../checkpoint_hash.rs"]
mod native;
#[allow(dead_code)]
#[path="../sorted_edit_source/edit.rs"]
mod edit;
#[allow(dead_code)]
#[path="../sorted_edit_source/transition.rs"]
mod transition;
use wire::{hash,Input};

risc0_zkvm::guest::entry!(main);
fn main(){
    let mut bytes=Vec::new();
    env::stdin().read_to_end(&mut bytes).unwrap();
    let mut r=Input(&bytes);
    assert_eq!(r.take(8),b"BNinput1");
    let projection=r.hash();
    let journal=r.take(192);
    env::verify(Digest::from(projection),journal).unwrap();
    let mut p=Input(journal);
    assert_eq!(p.take(8),b"BUcert01");
    let source=p.hash();
    assert_eq!(p.take(8),b"CPCARRY1");
    let _policy=p.hash();
    let size=p.u64();
    let epoch=p.u32();
    let chain=p.hash();
    let raw=p.hash();
    assert!(p.u32()>0);
    p.hash(); p.done();
    let cut=transition::Cut{epoch,size,raw,chain,flat:edit::Node::empty()};
    let mut out=b"BNclaim1".to_vec();
    out.extend(projection); out.extend(journal);
    let mut profile=None;
    for ordinary in [true,false] {
        let image=r.hash(); let j=r.field();
        env::verify(Digest::from(image),j).unwrap();
        let (kind,actual)=transition::issuer(j,cut);
        assert_eq!((kind,actual.2),(ordinary,source));
        assert!(profile.is_none_or(|v|v==actual));
        profile=Some(actual);
        out.extend(image); out.extend(hash(j));
    }
    r.done(); env::commit_slice(&out);
}
