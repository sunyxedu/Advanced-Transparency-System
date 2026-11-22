//! Measure a real RV32 execution against declared parent claims; this binary emits no receipt.
use anyhow::{ensure, Result};
use risc0_zkvm::{default_executor, sha::Digest, ExecutorEnv, ExitCode, ReceiptClaim};
use std::{env, fs};

fn main() -> Result<()> {
    let args: Vec<_> = env::args().skip(1).collect();
    ensure!(
        args.len() == 7,
        "expected FLAT_PROGRAM PRIVATE PUBLIC_JOURNAL BI_IMAGE BI_JOURNAL BG_IMAGE BG_JOURNAL"
    );
    let program = fs::read(&args[0])?;
    let private = fs::read(&args[1])?;
    let mut builder = ExecutorEnv::builder();
    builder.write_slice(&private).segment_limit_po2(19);
    for pair in args[3..].chunks_exact(2) {
        let image: [u8; 32] = hex::decode(&pair[0])?
            .try_into()
            .map_err(|_| anyhow::anyhow!("invalid expected image ID"))?;
        let journal = fs::read(&pair[1])?;
        builder.add_assumption(ReceiptClaim::ok(Digest::from(image), journal));
    }
    let session = default_executor().execute(builder.build()?, &program)?;
    ensure!(
        session.exit_code == ExitCode::Halted(0),
        "flat guest execution failed"
    );
    fs::write(&args[2], &session.journal.bytes)?;
    println!(
        "conditional_execution_only=true user_cycles={} segments={}",
        session.cycles(),
        session.segments.len()
    );
    Ok(())
}
