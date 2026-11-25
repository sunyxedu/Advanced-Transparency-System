mod algebra;
mod codec;
mod native;

use anyhow::{ensure, Context, Result};
use codec::Mode;
use native::{native_parts, receipt_bytes, Proof};
use risc0_zkp::core::digest::Digest;
use std::{env, fs};

const MAGIC:&[u8;8]=b"SrcFri01";

fn control(tail:&[u8]) -> Result<Digest> {
    let bytes=tail.get(..32).context("truncated control ID")?;
    Ok(Digest::new(std::array::from_fn(|i| u32::from_le_bytes(bytes[4*i..4*i+4].try_into().unwrap()))))
}

fn pack(input:&[u8], mode:Mode) -> Result<Vec<u8>> {
    let (seal,tail)=native_parts(input)?;
    let p=Proof::parse(&seal)?;
    let (indices,words)=codec::encode(&p,mode,&control(tail)?)?;
    let mut out=MAGIC.to_vec();
    out.push(mode as u8);
    out.extend(u16::try_from(indices.len())?.to_le_bytes());
    out.extend(u32::try_from(words.len())?.to_le_bytes());
    out.extend(indices);
    for w in words {out.extend(w.to_le_bytes());}
    out.extend(tail);
    Ok(out)
}

fn unpack(input:&[u8]) -> Result<Vec<u8>> {
    ensure!(input.len()>=15 && &input[..8]==MAGIC,"unknown source receipt framing");
    let mode=*Mode::ALL.get(input[8] as usize).context("unknown structural profile")?;
    let index_len=u16::from_le_bytes(input[9..11].try_into()?) as usize;
    let word_len=u32::from_le_bytes(input[11..15].try_into()?) as usize;
    let (indices,rest)=input[15..].split_at_checked(index_len).context("truncated coordinates")?;
    let (data,tail)=rest.split_at_checked(word_len.checked_mul(4).context("oversized field count")?)
        .context("truncated source fields")?;
    let words:Vec<_>=data.chunks_exact(4).map(|c| u32::from_le_bytes(c.try_into().unwrap())).collect();
    let seal=codec::decode(&words,indices,mode,&control(tail)?)?;
    Ok(receipt_bytes(&seal,tail))
}

fn main() -> Result<()> {
    let args: Vec<_> = env::args().collect();
    match &args[1..] {
        [action, mode, input, output] if action == "pack" => {
            fs::write(output,pack(&fs::read(input)?,Mode::parse(mode)?)?)?;
        }
        [action, input, output] if action == "unpack" => {
            fs::write(output,unpack(&fs::read(input)?)?)?;
        }
        [mode, input, output] if mode == "native" => {
            let receipt = fs::read(input)?;
            let (words,tail) = native_parts(&receipt)?;
            let proof = Proof::parse(&words)?;
            let reproduced = receipt_bytes(&proof.emit(),tail);
            ensure!(receipt == reproduced, "changed original receipt");
            fs::write(output,reproduced)?;
            for t in proof.tables {
                let positions = t.rows.keys().copied().collect();
                let (sides,absent) = t.cut(&positions);
                println!("rows={} columns={} queried={} cut={} cap-absent={}",
                         t.n,t.cols,t.rows.len(),sides.len(),absent.len());
            }
        }
        _ => anyhow::bail!("usage: native INPUT RECEIPT | pack MODE INPUT PACKET | unpack PACKET RECEIPT"),
    }
    Ok(())
}
