mod algebra;
mod codec;
mod native;
mod packing;

use anyhow::{ensure, Context, Result};
use codec::Mode;
use native::{native_parts, receipt_bytes, Proof};
use packing::Packing;
use risc0_zkp::core::digest::Digest;
use std::{env, fs};

const MAGIC:&[u8;8]=b"SrcFri01";
const PACKED:&[u8;8]=b"SrcFri02";

fn control(tail:&[u8]) -> Result<Digest> {
    let bytes=tail.get(..32).context("truncated control ID")?;
    Ok(Digest::new(std::array::from_fn(|i| u32::from_le_bytes(bytes[4*i..4*i+4].try_into().unwrap()))))
}

fn pack(input:&[u8], mode:Mode,packing:Option<Packing>) -> Result<Vec<u8>> {
    let (seal,tail)=native_parts(input)?;
    let p=Proof::parse(&seal)?;
    let (indices,words)=codec::encode(&p,mode,&control(tail)?)?;
    let mut out=if packing.is_some(){PACKED}else{MAGIC}.to_vec();
    out.push(mode as u8);
    out.extend(u16::try_from(indices.len())?.to_le_bytes());
    out.extend(u32::try_from(words.len())?.to_le_bytes());
    if let Some(fmt)=packing {
        let fields=fmt.pack(&words)?;
        out.push(fmt as u8);
        out.extend(u32::try_from(fields.len())?.to_le_bytes());
        out.extend(indices);
        out.extend(fields);
    } else {
        out.extend(indices);
        for w in words {out.extend(w.to_le_bytes());}
    }
    out.extend(tail);
    Ok(out)
}

fn unpack(input:&[u8]) -> Result<Vec<u8>> {
    ensure!(input.len()>=15 && (&input[..8]==MAGIC || &input[..8]==PACKED),"unknown source receipt framing");
    let mode=*Mode::ALL.get(input[8] as usize).context("unknown structural profile")?;
    let index_len=u16::from_le_bytes(input[9..11].try_into()?) as usize;
    let word_len=u32::from_le_bytes(input[11..15].try_into()?) as usize;
    let (fmt,size,head)=if &input[..8]==PACKED {
        ensure!(input.len()>=20,"truncated packed field header");
        (*Packing::ALL.get(input[15] as usize).context("unknown field encoding")?,
         u32::from_le_bytes(input[16..20].try_into()?) as usize,20)
    } else {(Packing::Words,word_len.checked_mul(4).context("oversized field count")?,15)};
    let (indices,rest)=input[head..].split_at_checked(index_len).context("truncated coordinates")?;
    let (data,tail)=rest.split_at_checked(size).context("truncated source fields")?;
    let words=fmt.unpack(data,word_len)?;
    let seal=codec::decode(&words,indices,mode,&control(tail)?)?;
    Ok(receipt_bytes(&seal,tail))
}

fn main() -> Result<()> {
    let args: Vec<_> = env::args().collect();
    match &args[1..] {
        [action, input, output] if action == "tables" => {
            let receipt=fs::read(input)?;
            let (seal,_)=native_parts(&receipt)?;
            let p=Proof::parse(&seal)?;
            let mut out=b"SrcTabs1".to_vec();
            out.extend((p.tables.len() as u32).to_le_bytes());
            for t in &p.tables {
                out.extend((t.n as u32).to_le_bytes());
                out.extend((t.cols as u32).to_le_bytes());
                out.extend((t.rows.len() as u32).to_le_bytes());
                out.extend(t.root().as_bytes());
                for (&i,row) in &t.rows {
                    out.extend((i as u32).to_le_bytes());
                    for w in row {out.extend(w.to_le_bytes());}
                }
            }
            fs::write(output,out)?;
        }
        [action, mode, input, output] if action == "pack" => {
            fs::write(output,pack(&fs::read(input)?,Mode::parse(mode)?,None)?)?;
        }
        [action, mode, coding, input, output] if action == "pack" => {
            fs::write(output,pack(&fs::read(input)?,Mode::parse(mode)?,Some(Packing::parse(coding)?))?)?;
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
        _ => anyhow::bail!("usage: native INPUT RECEIPT | pack MODE [words|bits|radix] INPUT PACKET | unpack PACKET RECEIPT"),
    }
    Ok(())
}
