//! Compare pinned native transition statements and the represented entering-page and I/O guards.
use anyhow::{ensure,Context,Result};
use bincode::Options;
use risc0_circuit_rv32im::execute::Segment;
use risc0_zkvm::{sha::{Digest,Digestible,Impl,Sha256},ExitCode,MaybePruned,Output,ReceiptClaim,SuccinctReceipt,SystemState,VerifierContext};
use serde::{de::DeserializeOwned,Deserialize};
use serde_json::json;
use std::{env,fs,path::Path};

#[derive(Deserialize)]
struct Trace { index:u32,inner:Segment,output:Option<Output> }

fn read<T:DeserializeOwned>(file:&Path)->Result<T> {
    let raw=fs::read(file)?;
    Ok(bincode::DefaultOptions::new().with_fixint_encoding().with_limit(raw.len() as u64).reject_trailing_bytes().deserialize(&raw)?)
}

fn hexhash(bytes:&[u8])->String {hex::encode(Impl::hash_bytes(bytes).as_bytes())}

fn main()->Result<()> {
    let args:Vec<_>=env::args().skip(1).collect();
    let [dir,mode]=args.as_slice() else {anyhow::bail!("expected CAPTURE sealed|execute");};
    ensure!(mode=="sealed" || mode=="execute","unknown provenance mode");
    let dir=Path::new(dir);
    let mut paths=fs::read_dir(dir)?.map(|item|item.map(|item|item.path())).collect::<std::io::Result<Vec<_>>>()?;
    paths.retain(|p|p.extension().is_some_and(|v|v=="segment")); paths.sort();
    ensure!(!paths.is_empty(),"no original native trace");
    let verifier=VerifierContext::default();
    for (i,path) in paths.iter().enumerate() {
        let trace:Trace=read(path)?;
        let mut seg=trace.inner;
        ensure!(trace.index as usize==i,"unexpected segment ordinal");
        let start=seg.claim.pre_state;
        let exit=match seg.claim.terminate_state {None=>ExitCode::SystemSplit,Some(t)=>ExitCode::from_pair(t.a0.into(),t.a1.into())?};
        let claim=ReceiptClaim{pre:SystemState{pc:0,merkle_root:start}.into(),
            post:SystemState{pc:0,merkle_root:if matches!(exit,ExitCode::Halted(_)){Digest::ZERO}else{seg.claim.post_state}}.into(),
            input:MaybePruned::Pruned(seg.claim.input),output:trace.output.into(),exit_code:exit};
        let bound=claim.digest();
        if mode=="sealed" {
            let saved=dir.join(format!("{i:05}.lifted"));
            let cert:SuccinctReceipt<ReceiptClaim>=read(&saved).with_context(||format!("missing certified segment {i}"))?;
            cert.verify_integrity_with_context(&verifier)?;
            ensure!(cert.claim.digest()==bound,"cached stock statement differs");
        }
        let mut local=Vec::new();
        let indices=seg.partial_image.get_page_indexes();
        for idx in &indices {
            local.extend(idx.to_be_bytes());
            local.extend(seg.partial_image.get_page(*idx)?.data());
        }
        let entering=hexhash(&local);
        local.extend(bincode::serialize(&seg.read_record)?);
        println!("{}",json!({"index":i,"user_cycles":seg.suspend_cycle,"pages":indices.len(),
            "entering_native_root":hex::encode(start.as_bytes()),"stock_claim":hex::encode(bound.as_bytes()),
            "page_values":entering,"page_values_and_recorded_reads":hexhash(&local),"verified_stock":mode=="sealed"}));
    }
    Ok(())
}
