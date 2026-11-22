use anyhow::{bail,Result};
use bincode::Options;
use risc0_zkvm::Receipt;
use std::{env,fs,path::Path};
#[allow(dead_code)]
#[path="../epoch_forest.rs"]
mod epoch_forest;
#[allow(dead_code)]
#[path="../fork.rs"]
mod fork;

fn receipt(path:&Path)->Result<Receipt>{
    let bytes=fs::read(path)?;
    Ok(bincode::DefaultOptions::new().with_fixint_encoding().with_limit(bytes.len() as u64)
        .reject_trailing_bytes().deserialize(&bytes)?)
}

fn main()->Result<()> {
    let args:Vec<String>=env::args().skip(1).collect();
    match args.as_slice() {
        [action,program,marker,po2,seed,input,manifest,dest] if action=="measure" || action=="capture" =>
          fork::extension::plan(Path::new(program),marker.parse()?,po2.parse()?,Path::new(seed),Path::new(input),
                                Path::new(manifest),Path::new(dest),action=="capture"),
        [action,dest,indices @ ..] if action=="worker" && !indices.is_empty() => {
            let ids=indices.iter().map(|v|v.parse::<usize>()).collect::<std::result::Result<Vec<_>,_>>()?;
            fork::extension::worker(Path::new(dest),&ids)
        }
        [action,dest,i,w] if action=="join-range" =>fork::extension::range_join(Path::new(dest),i.parse()?,w.parse()?),
        [action,program,marker,po2,seed,parts,dest] if action=="finish" =>
          fork::extension::finish(Path::new(program),marker.parse()?,po2.parse()?,Path::new(seed),Path::new(parts),Path::new(dest)),
        _=>bail!("expected measure|capture PROGRAM MARKER PO2 VERIFIED_SEED INPUT MANIFEST OUT, worker OUT INDICES, or finish PROGRAM MARKER PO2 VERIFIED_SEED PARTS NEW_SNAPSHOT"),
    }
}
