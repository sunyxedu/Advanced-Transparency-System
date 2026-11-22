use anyhow::{bail,Context,Result};
use bincode::Options;
use risc0_zkvm::{sha::Digest,Receipt};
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
    match args.as_slice(){
        [mode,program,marker,po2,limit,seed,frames,dest] if mode=="prepare-all" || mode=="prepare-touched" =>
            fork::hybrid::prepare(Path::new(program),marker.parse()?,po2.parse()?,Path::new(seed),Path::new(frames),Path::new(dest),
                                  mode=="prepare-touched",limit.parse()?),
        [action,image,dir] if action=="compact" => {
            let bytes:[u8;32]=hex::decode(image)?.try_into().ok().context("wrong original image identifier")?;
            fork::hybrid::compact_prefix(Digest::from(bytes),Path::new(dir))
        }
        [action,program,marker,po2,seed,dest] if action=="delta" =>
            fork::hybrid::delta(Path::new(program),marker.parse()?,po2.parse()?,Path::new(seed),Path::new(dest)),
        [mode,image,program,po2,limit,dir] if mode=="verify-forest" || mode=="verify-one" => {
            let bytes:[u8;32]=hex::decode(image)?.try_into().ok().context("wrong approved original image ID")?;
            fork::hybrid::check(Path::new(program),Digest::from(bytes),po2.parse()?,limit.parse()?,Path::new(dir),mode=="verify-one")
        }
        _=>bail!("expected prepare-all|prepare-touched PROGRAM MARKER PO2 LIMIT SEED FRAMES DEST, compact IMAGE DEST, or verify-forest|verify-one IMAGE PROGRAM PO2 LIMIT DEST"),
    }
}
