mod algebra;
mod codec;
mod coins;
mod control;
mod native;
mod packing;
mod public_code;
mod verify;

use anyhow::{ensure, Context, Result};
use codec::Mode;
use native::{native_parts, receipt_bytes, suite, Proof, Suite};
use packing::Packing;
use risc0_zkp::core::digest::Digest;
use std::{env, fs, path::Path};

const MAGIC: &[u8; 8] = b"SrcFri01";
const PACKED: &[u8; 8] = b"SrcFri02";
const BANKED: &[u8; 8] = b"SrcFri03";

fn control(tail: &[u8]) -> Result<Digest> {
    let bytes = tail.get(..32).context("truncated control ID")?;
    Ok(Digest::new(std::array::from_fn(|i| {
        u32::from_le_bytes(bytes[4 * i..4 * i + 4].try_into().unwrap())
    })))
}

fn pack(
    input: &[u8],
    mode: Mode,
    packing: Option<Packing>,
    bankfile: Option<&Path>,
) -> Result<Vec<u8>> {
    let (seal, tail) = native_parts(input)?;
    let p = Proof::parse(&seal)?;
    let id = control(tail)?;
    let bank = bankfile
        .map(|path| control::Control::read(path, &id))
        .transpose()?;
    let (indices, words) = codec::encode(&p, mode, &id, bank.as_ref())?;
    let mut out = if bank.is_some() {
        BANKED
    } else if packing.is_some() {
        PACKED
    } else {
        MAGIC
    }
    .to_vec();
    out.push(mode as u8);
    out.extend(u16::try_from(indices.len())?.to_le_bytes());
    out.extend(u32::try_from(words.len())?.to_le_bytes());
    if let Some(fmt) = packing {
        let fields = fmt.pack(&words)?;
        out.push(fmt as u8);
        out.extend(u32::try_from(fields.len())?.to_le_bytes());
        if let Some(b) = bank {
            out.extend((b.width as u32).to_le_bytes());
        }
        out.extend(indices);
        out.extend(fields);
    } else {
        out.extend(indices);
        for w in words {
            out.extend(w.to_le_bytes());
        }
    }
    out.extend(tail);
    Ok(out)
}

fn unpack(input: &[u8], hash: &Suite, bankfile: Option<&Path>) -> Result<Vec<u8>> {
    ensure!(
        input.len() >= 15 && [&MAGIC[..], &PACKED[..], &BANKED[..]].contains(&&input[..8]),
        "unknown source receipt framing"
    );
    let installed = &input[..8] == BANKED;
    ensure!(
        installed == bankfile.is_some(),
        "missing or unsolicited public control bank"
    );
    let mode = *Mode::ALL
        .get(input[8] as usize)
        .context("unknown structural profile")?;
    let index_len = u16::from_le_bytes(input[9..11].try_into()?) as usize;
    let word_len = u32::from_le_bytes(input[11..15].try_into()?) as usize;
    let (fmt, size, head) = if &input[..8] != MAGIC {
        let head = if installed { 24 } else { 20 };
        ensure!(input.len() >= head, "truncated packed field header");
        (
            *Packing::ALL
                .get(input[15] as usize)
                .context("unknown field encoding")?,
            u32::from_le_bytes(input[16..20].try_into()?) as usize,
            head,
        )
    } else {
        (
            Packing::Words,
            word_len.checked_mul(4).context("oversized field count")?,
            15,
        )
    };
    let (indices, rest) = input[head..]
        .split_at_checked(index_len)
        .context("truncated coordinates")?;
    let (data, tail) = rest
        .split_at_checked(size)
        .context("truncated source fields")?;
    let words = fmt.unpack(data, word_len)?;
    let id = control(tail)?;
    let bank = bankfile
        .map(|path| control::Control::read(path, &id))
        .transpose()?;
    if let Some(b) = bank.as_ref() {
        ensure!(
            u32::from_le_bytes(input[20..24].try_into()?) as usize == b.width,
            "wrong installed public layer"
        );
    }
    let seal = codec::decode(&words, indices, mode, &id, hash, bank.as_ref())?;
    Ok(receipt_bytes(&seal, tail))
}

fn main() -> Result<()> {
    let args: Vec<_> = env::args().collect();
    match &args[1..] {
        [action,program,log,width,threads,root,layer,full] if action=="public-code" => {
            public_code::generate(Path::new(program),log.parse()?,width.parse()?,threads.parse()?,
                control(&hex::decode(root)?)?,Path::new(layer),Path::new(full))?;
        }
        [action, root, width, inventory, output] if action=="harvest" => {
            let id=control(&hex::decode(root)?)?;
            let files=fs::read_to_string(inventory)?;
            let count=control::harvest(&id,width.parse()?,files.lines().map(str::to_owned),Path::new(output))?;
            println!("{count} donors");
        }
        [action,mode,coding,bank,input,output] if action=="pack-bank" => {
            fs::write(output,pack(&fs::read(input)?,Mode::parse(mode)?,Some(Packing::parse(coding)?),Some(Path::new(bank)))?)?;
        }
        [action,bank,input,output] if action=="unpack-bank" => {
            fs::write(output,unpack(&fs::read(input)?,&suite(),Some(Path::new(bank)))?)?;
        }
        [action, fmt, cache, image, input, output] if action=="verify" => {
            let mode=match cache.as_str() {"memo"=>true,"count"=>false,"stock"=>false,
                _=>anyhow::bail!("unknown native verification mode")};
            let packet=fs::read(input)?;
            let (mut hash,stats)=verify::LocalHash::install(mode);
            if cache=="stock" {hash=suite();}
            let receipt=match fmt.as_str() {"receipt"=>packet,"packet"=>unpack(&packet,&hash,None)?,
                _=>anyhow::bail!("unknown verification input")};
            let output_log=verify::journal(&receipt,image,hash)?;
            fs::write(output,output_log)?;
            println!("{}",stats.stats());
        }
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
            fs::write(output,pack(&fs::read(input)?,Mode::parse(mode)?,None,None)?)?;
        }
        [action, mode, coding, input, output] if action == "pack" => {
            fs::write(output,pack(&fs::read(input)?,Mode::parse(mode)?,Some(Packing::parse(coding)?),None)?)?;
        }
        [action, input, output] if action == "unpack" => {
            fs::write(output,unpack(&fs::read(input)?,&suite(),None)?)?;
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
