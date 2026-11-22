//! Measure two explicit RISC Zero receipt backends against the same independently pinned journal.
use anyhow::{bail, ensure, Context, Result};
use bincode::Options;
use risc0_zkvm::{default_prover, sha::Digest, InnerReceipt, ProverOpts, Receipt};
use std::{env, fs, hint::black_box, time::Instant};

fn decode(path: &str) -> Result<Receipt> {
    let bytes = fs::read(path)?;
    Ok(bincode::DefaultOptions::new().with_fixint_encoding()
        .with_limit(bytes.len() as u64).reject_trailing_bytes().deserialize(&bytes)?)
}

fn verify(receipt: &Receipt, image: Digest, backend: &str) -> Result<()> {
    ensure!(matches!((backend, &receipt.inner),
        ("stark", InnerReceipt::Succinct(_)) | ("groth16", InnerReceipt::Groth16(_))),
        "different approved proof backend");
    receipt.verify(image)?;
    Ok(())
}

fn main() -> Result<()> {
    let args: Vec<_> = env::args().skip(1).collect();
    let id = args.get(1).context("missing approved image")?;
    let image = Digest::from(<[u8; 32]>::try_from(hex::decode(id)?).ok().context("invalid image")?);
    match args.as_slice() {
        [action, _, before, output] if action == "wrap" => {
            let stark = decode(before)?;
            verify(&stark, image, "stark")?;
            let started = Instant::now();
            let wrapped = default_prover().compress(&ProverOpts::groth16(), &stark)?;
            let seconds = started.elapsed().as_secs_f64();
            verify(&wrapped, image, "groth16")?;
            ensure!(wrapped.journal.bytes == stark.journal.bytes, "different source journal");
            let wire = bincode::serialize(&wrapped)?;
            println!("wrap_seconds={seconds} seal_bytes={} receipt_bytes={}",
                wrapped.inner.seal_size(), wire.len());
            fs::write(output, wire)?;
        }
        [action, _, backend, input, journal] if action == "verify" => {
            let receipt = decode(input)?;
            verify(&receipt, image, backend)?;
            fs::write(journal, receipt.journal.bytes)?;
        }
        [action, _, before, after, count] if action == "bench" => {
            let receipts = [decode(before)?, decode(after)?];
            ensure!(receipts[0].journal.bytes == receipts[1].journal.bytes, "unmatched statements");
            let count: usize = count.parse()?;
            ensure!(count > 0, "empty benchmark");
            let modes = ["stark", "groth16"];
            for (i, receipt) in receipts.iter().enumerate() { verify(receipt, image, modes[i])?; }
            for round in 0..count {
                let order = if round % 2 == 0 { [0,1] } else { [1,0] };
                for i in order {
                    let start = Instant::now();
                    verify(black_box(&receipts[i]), image, modes[i])?;
                    println!("{} {}", modes[i], start.elapsed().as_nanos());
                }
            }
        }
        _ => bail!("expected wrap IMAGE STARK OUT, verify IMAGE stark|groth16 RECEIPT JOURNAL, or bench IMAGE STARK GROTH16 REPETITIONS"),
    }
    Ok(())
}
