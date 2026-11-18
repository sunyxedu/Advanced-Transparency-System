mod absence;

use std::{env, fs};
use anyhow::{bail, ensure, Context, Result};
use bincode::Options;
use risc0_binfmt::ProgramBinary;
use risc0_zkvm::{compute_image_id, default_executor, default_prover, sha::Digest, ExecutorEnv, ExitCode,
                 InnerReceipt, ProverOpts, Receipt};

fn verify(receipt: &Receipt, image: Digest) -> Result<()> {
    ensure!(matches!(&receipt.inner, InnerReceipt::Composite(_) | InnerReceipt::Succinct(_)),
            "a transparent, resolved execution receipt is required");
    receipt.verify(image)?;
    Ok(())
}

fn expected_image(text: &str) -> Result<Digest> {
    let bytes: [u8;32] = hex::decode(text)?.try_into().ok().context("invalid pinned image ID")?;
    Ok(Digest::from(bytes))
}

fn read_receipt(path: &str) -> Result<Receipt> {
    decode_receipt(&fs::read(path)?)
}

fn decode_receipt(bytes: &[u8]) -> Result<Receipt> {
    let config = bincode::DefaultOptions::new().with_fixint_encoding()
        .with_limit(bytes.len() as u64).reject_trailing_bytes();
    Ok(config.deserialize(bytes)?)
}

fn main() -> Result<()> {
    let args: Vec<String> = env::args().skip(1).collect();
    match args.as_slice() {
        [mode, rest @ ..] if mode == "absence-bench" => absence::measure(rest)?,
        [mode, user, output] if mode == "pack" => {
            let elf = fs::read(user)?;
            let binary = ProgramBinary::new(&elf, risc0_zkos_v1compat::V1COMPAT_ELF).encode();
            println!("{}", compute_image_id(&binary)?);
            fs::write(output,binary)?;
        }
        [mode, program, private, journal, assumptions @ ..] if mode == "execute" => {
            let binary = fs::read(program)?;
            let bytes = fs::read(private)?;
            let mut builder = ExecutorEnv::builder();
            builder.write_slice(&bytes).segment_limit_po2(19);
            for path in assumptions {
                builder.add_assumption(read_receipt(path)?);
            }
            let env = builder.build()?;
            let session = default_executor().execute(env,&binary)?;
            ensure!(session.exit_code == ExitCode::Halted(0), "unsuccessful guest exit");
            println!("user_cycles={} segments={}",session.cycles(),session.segments.len());
            fs::write(journal,session.journal.bytes)?;
        }
        [mode, program, private, output, kind, assumptions @ ..] if mode == "prove" => {
            let opts = match kind.as_str() {
                "composite" => ProverOpts::composite(),
                "succinct" => ProverOpts::succinct(),
                _ => bail!("unknown transparent receipt kind"),
            };
            let binary = fs::read(program)?;
            let bytes = fs::read(private)?;
            let mut builder = ExecutorEnv::builder();
            builder.write_slice(&bytes).segment_limit_po2(19);
            for path in assumptions {
                builder.add_assumption(read_receipt(path)?);
            }
            let env = builder.build()?;
            let info = default_prover().prove_with_opts(env,&binary,&opts)?;
            verify(&info.receipt,compute_image_id(&binary)?)?;
            let encoded = bincode::serialize(&info.receipt)?;
            println!("user_cycles={} total_cycles={} segments={} receipt_bytes={}", info.stats.user_cycles,
                     info.stats.total_cycles,info.stats.segments,encoded.len());
            fs::write(output,encoded)?;
        }
        [mode, id, input, output] if mode == "compress" => {
            let image = expected_image(id)?;
            let original = read_receipt(input)?;
            verify(&original,image)?;
            let receipt = default_prover().compress(&ProverOpts::succinct(),&original)?;
            ensure!(matches!(&receipt.inner, InnerReceipt::Succinct(_)) && receipt.journal.bytes==original.journal.bytes,
                    "compression changed the public statement or receipt kind");
            verify(&receipt,image)?;
            let encoded = bincode::serialize(&receipt)?;
            println!("succinct_receipt_bytes={}",encoded.len());
            fs::write(output,encoded)?;
        }
        [mode, id, proof, journal] if mode == "verify" => {
            let receipt = read_receipt(proof)?;
            verify(&receipt,expected_image(id)?)?;
            fs::write(journal,receipt.journal.bytes)?;
        }
        _ => bail!("expected pack USER_ELF BIN, execute BIN INPUT JOURNAL [ASSUMPTIONS...], prove BIN INPUT RECEIPT KIND [ASSUMPTIONS...], compress PINNED_ID INPUT OUTPUT, or verify PINNED_ID RECEIPT JOURNAL"),
    }
    Ok(())
}
