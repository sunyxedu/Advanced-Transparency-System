#![no_main]
use risc0_zkvm::{guest::env,sha::Digest,ExitCode,MaybePruned,ReceiptClaim,SystemState};
use std::io::Read;
#[allow(dead_code)]
#[path="../monotone_graph/wire.rs"]
mod wire;

risc0_zkvm::guest::entry!(main);
fn main(){
    let mut data=Vec::new();env::stdin().read_to_end(&mut data).unwrap();let mut r=wire::Input(&data);
    assert_eq!(r.take(8),b"LSsrcin1");let source=r.hash();let ram=r.hash();let issuer=r.hash();let native=r.field();r.done();
    assert!(native.len()>=8 && &native[..8]==b"BIclaim1");
    let split=ReceiptClaim{pre:MaybePruned::Pruned(Digest::from(source)),post:MaybePruned::Value(SystemState{pc:0,merkle_root:Digest::from(ram)}),
        input:MaybePruned::Value(None),output:MaybePruned::Value(None),exit_code:ExitCode::SystemSplit};
    env::verify_integrity(&split).unwrap();
    env::verify(Digest::from(issuer),native).unwrap();
    env::commit_slice(b"LSauth01");env::commit_slice(&source);env::commit_slice(&ram);
    env::commit_slice(&issuer);env::commit_slice(&wire::hash(native));
}
