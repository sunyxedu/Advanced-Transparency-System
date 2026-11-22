//! Execute the original approved BI issuer and require its single externally established original source claim.
use anyhow::{ensure,Context,Result};
use risc0_binfmt::ProgramBinary;
use risc0_zkvm::{compute_image_id,sha::{Digest,Digestible},ExecutorEnv,ExecutorImpl,ExitCode,NullSegmentRef,ReceiptClaim};
use std::{env,fs,time::Instant};

fn id(s:&str)->Result<Digest>{Ok(Digest::from(<[u8;32]>::try_from(hex::decode(s)?).ok().context("invalid approved program ID")?))}
fn main()->Result<()>{
    let a=env::args().skip(1).collect::<Vec<_>>();
    ensure!(a.len()==6,"expected BI_IMAGE BI_PROGRAM PRIVATE_TAPE ORIGINAL_SOURCE_IMAGE ORIGINAL_JOURNAL OUTPUT");
    let code=fs::read(&a[1])?;ensure!(compute_image_id(&code)?==id(&a[0])?,"different original issuer binary");
    let tape=fs::read(&a[2])?;let source=fs::read(&a[4])?;
    ensure!(source.len()==84 && &source[..8]==b"CPCARRY1","different source statement");
    let claim=ReceiptClaim::ok(id(&a[3])?,source);let hash=claim.digest();
    let start=Instant::now();
    let mut cfg=ExecutorEnv::builder();cfg.write_slice(&tape).add_assumption(claim).segment_limit_po2(19).session_limit(Some(8_000_000_000));
    let s=ExecutorImpl::new(cfg.build()?,ProgramBinary::decode(&code)?.to_image()?)?.run_with_callback(|_|Ok(Box::new(NullSegmentRef)))?;
    ensure!(s.exit_code==ExitCode::Halted(0) && s.input==Digest::ZERO,"registered original BI issuer did not finish");
    let mut seen=Vec::new();
    for (assume,receipt) in &s.assumptions{
        ensure!(assume.claim==hash && assume.control_root==Digest::ZERO,"different native dependency");
        seen.push(receipt.claim_digest()?);
    }
    for receipt in &s.mmr_assumptions{seen.push(receipt.claim_digest()?);}
    ensure!(seen==[hash],"the unmodified original issuer did not consume exactly the separately verified source claim");
    let output=s.journal.context("empty original native output")?.bytes;
    fs::write(&a[5],&output)?;
    println!("{}",serde_json::json!({"image":&a[0],"source_image":&a[3],"single_checked_external_dependency":hex::encode(hash.as_bytes()),
            "user_cycles":s.user_cycles,"paging_cycles":s.paging_cycles,"segments":s.segments.len(),
            "seconds":start.elapsed().as_secs_f64(),"native_journal":hex::encode(output),"is_new_stock_receipt":false}));
    Ok(())
}
