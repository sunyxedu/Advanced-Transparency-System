//! Conjoin a genuine fanout projection and both native issuances at the same terminal raw root.
#![no_main]

#[allow(dead_code)]
#[path = "../monotone_graph/wire.rs"]
mod wire;
use risc0_zkvm::{guest::env, sha::Digest};
use std::io::Read;
use wire::{hash, Input};

risc0_zkvm::guest::entry!(main);
fn main() {
    let mut data=Vec::new();
    env::stdin().read_to_end(&mut data).unwrap();
    let mut r=Input(&data);
    assert_eq!(r.take(8), b"MIinput1");
    let fan_image=r.hash();
    let fan=r.take(188);
    let views_image=r.hash();
    let views=r.take(184);
    r.done();
    assert_eq!(&fan[..8],b"MFclaim1");
    assert_eq!(&fan[40..48],b"CPCARRY1");
    assert_eq!(&views[..8],b"DYpair01");
    assert_eq!(&views[8..40],views_image);
    assert_eq!(fan[80..88],views[80..88]);
    assert_eq!(u64::from(u32::from_be_bytes(fan[88..92].try_into().unwrap())),
               u64::from_be_bytes(views[72..80].try_into().unwrap()));
    assert_eq!(fan[124..156],views[88..120]);
    env::verify(Digest::from(fan_image),fan).unwrap();
    env::verify(Digest::from(views_image),views).unwrap();
    let mut out=b"MIclaim1".to_vec();
    out.extend(fan_image);out.extend(hash(fan));out.extend(views_image);out.extend(hash(views));
    env::commit_slice(&out);
}
