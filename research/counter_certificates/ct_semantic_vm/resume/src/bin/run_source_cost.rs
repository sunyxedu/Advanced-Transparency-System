//! Execute unmodified source guests on public terminal claim declarations. Never produces a receipt.
use anyhow::{ensure,Result};
use risc0_zkvm::{default_executor,sha::Digest,ExecutorEnv,ExitCode,ReceiptClaim};
use std::{env,fs};
fn main()->Result<()> {
    let args:Vec<_>=env::args().skip(1).collect();
    ensure!(args.len()>=5 && args.len()%2==1,"PROGRAM INPUT OUTPUT IMAGE JOURNAL [IMAGE JOURNAL ...]");
    let program=fs::read(&args[0])?;let input=fs::read(&args[1])?;
    let mut b=ExecutorEnv::builder();b.write_slice(&input).segment_limit_po2(19);
    for pair in args[3..].chunks_exact(2) {
        let image:[u8;32]=hex::decode(&pair[0])?.try_into().map_err(|_|anyhow::anyhow!("image ID"))?;
        b.add_assumption(ReceiptClaim::ok(Digest::from(image),fs::read(&pair[1])?));
    }
    let s=default_executor().execute(b.build()?,&program)?;
    ensure!(s.exit_code==ExitCode::Halted(0),"guest did not halt normally");
    fs::write(&args[2],s.journal.bytes.clone())?;
    println!("conditional_execution_only=true user_cycles={} segments={}",s.cycles(),s.segments.len());
    Ok(())
}
