mod algebra;
mod batch_hash;
mod codec;
mod coins;
mod control;
mod control_pool;
mod native;
mod packing;
mod playback;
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
const LEARNED: &[u8; 8] = b"SrcFri04";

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
    let p = Proof::parse_with_batch(&seal, env::var_os("ATS_PACK_NATIVE_BATCH").is_some())?;
    let id = control(tail)?;
    let bank = bankfile
        .map(|path| control::Control::read(path, &id))
        .transpose()?;
    let (indices, words) = codec::encode(&p, mode, &id, bank.as_ref())?;
    let mut out = if bank.as_ref().is_some_and(|b| b.token.is_some()) {
        LEARNED
    } else if bank.is_some() {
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
            if let Some(token) = b.token {
                out.extend(token);
            }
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
    unpack_capture(input, hash, bankfile, false, None)
}

fn unpack_capture(
    input: &[u8],
    hash: &Suite,
    bankfile: Option<&Path>,
    packed: bool,
    capture: Option<&mut Option<playback::Calls>>,
) -> Result<Vec<u8>> {
    ensure!(
        input.len() >= 15
            && [&MAGIC[..], &PACKED[..], &BANKED[..], &LEARNED[..]].contains(&&input[..8]),
        "unknown source receipt framing"
    );
    let learned = &input[..8] == LEARNED;
    let installed = &input[..8] == BANKED || learned;
    ensure!(
        installed == bankfile.is_some(),
        "missing or unsolicited public control bank"
    );
    let mode = *Mode::ALL
        .get(input[8] as usize)
        .context("unknown structural profile")?;
    ensure!(
        !installed || mode != Mode::Native,
        "unexpected bank for an ordinary receipt"
    );
    let index_len = u16::from_le_bytes(input[9..11].try_into()?) as usize;
    let word_len = u32::from_le_bytes(input[11..15].try_into()?) as usize;
    let (fmt, size, head) = if &input[..8] != MAGIC {
        let head = if learned {
            56
        } else if installed {
            24
        } else {
            20
        };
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
            learned == b.token.is_some(),
            "different public code bank profile"
        );
        if let Some(token) = b.token {
            ensure!(input[24..56] == token, "different original control cache");
        }
        ensure!(
            u32::from_le_bytes(input[20..24].try_into()?) as usize == b.width,
            "wrong installed public layer"
        );
    }
    let seal = codec::decode(
        &words,
        indices,
        mode,
        &id,
        hash,
        bank.as_ref(),
        packed,
        capture,
    )?;
    Ok(receipt_bytes(&seal, tail))
}

fn verify_file(
    fmt: &str,
    cache: &str,
    image: &str,
    packet: Vec<u8>,
    output: &str,
    bank: Option<&Path>,
) -> Result<()> {
    use std::time::Instant;
    let start = Instant::now();
    let enabled = match cache {
        "memo" => true,
        "count" | "stock" | "playback" | "batch" => false,
        _ => anyhow::bail!("unknown native verification mode"),
    };
    let (mut hash, stats) = verify::LocalHash::install(enabled);
    if matches!(cache, "stock" | "playback" | "batch") {
        hash = suite();
    }
    let playback = matches!(cache, "playback" | "batch");
    let packed = cache == "batch";
    let mut captured = None;
    let raw = match fmt {
        "receipt" => {
            ensure!(bank.is_none(), "extra bank for plain stock input");
            if playback {
                let (seal, _) = native_parts(&packet)?;
                captured = Some(playback::Calls::from_proof(&Proof::parse_with_batch(
                    &seal, packed,
                )?));
            }
            packet
        }
        "packet" => unpack_capture(
            &packet,
            &hash,
            bank,
            packed,
            playback.then_some(&mut captured),
        )?,
        _ => anyhow::bail!("unknown verification input"),
    };
    let playback = captured.map(|c| {
        let (s, result) = c.install();
        hash = s;
        result
    });
    let decoded = start.elapsed();
    let journal = verify::journal(&raw, image, hash)?;
    let total = start.elapsed();
    fs::write(output, journal)?;
    println!(
        "{} {} {} {}",
        decoded.as_nanos(),
        total.as_nanos(),
        stats.stats(),
        playback.as_ref().map(|h| h.stats()).unwrap_or_default()
    );
    Ok(())
}

fn main() -> Result<()> {
    let args: Vec<_> = env::args().collect();
    match &args[1..] {
        [action,image,input,output] if action=="verify" => {
            let data=fs::read(input)?;
            let packet=data.len()>=8 && [&MAGIC[..],&PACKED[..],&BANKED[..],&LEARNED[..]].contains(&&data[..8]);
            let cache=env::var("ATS_SOURCE_NATIVE_HASH_CACHE").unwrap_or_else(|_|if packet {"playback".into()}else{"stock".into()});
            let bank=env::var_os("ATS_SOURCE_NATIVE_CONTROL").map(std::path::PathBuf::from);
            if let Some(path)=bank.as_ref(){ensure!(path.is_absolute(),"relative registered control path");}
            verify_file(if packet {"packet"}else{"receipt"},&cache,image,data,output,bank.as_deref())?;
        }
        [action,root,inventory,output] if action=="pool" => {
            let id=control(&hex::decode(root)?)?;
            let paths=fs::read_to_string(inventory)?;
            control_pool::build(&id,paths.lines().map(str::to_owned),Path::new(output))?;
        }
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
        [action, fmt, cache, image, input, output] if action=="verify" =>
            verify_file(fmt,cache,image,fs::read(input)?,output,None)?,
        [action, fmt, cache, image, input, output,bank] if action=="verify" =>
            verify_file(fmt,cache,image,fs::read(input)?,output,Some(Path::new(bank)))?,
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
