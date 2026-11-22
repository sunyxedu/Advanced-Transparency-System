use anyhow::{bail,Context,Result};
use bincode::Options;
use risc0_zkvm::{sha::Digest,Receipt};
use std::{env,fs,path::Path};
#[allow(dead_code)] #[path="../epoch_forest.rs"] mod epoch_forest;
#[allow(dead_code)] #[path="../fork.rs"] mod fork;
fn receipt(path:&Path)->Result<Receipt>{
    let data=fs::read(path)?;
    Ok(bincode::DefaultOptions::new().with_fixint_encoding().with_limit(data.len() as u64).reject_trailing_bytes().deserialize(&data)?)
}
fn main()->Result<()> {
    let a=env::args().skip(1).collect::<Vec<_>>();
    match a.as_slice() {
        [format,id,program,seed,out] if format=="single"||format=="forest" => {
            let bytes:[u8;32]=hex::decode(id)?.try_into().ok().context("original image identifier")?;
            fork::language::extract(Path::new(program),Digest::from(bytes),Path::new(seed),Path::new(out),format=="forest")
        },
        _=>bail!("expected single|forest IMAGE PROGRAM SOURCE_DIRECTORY OUTPUT_DIRECTORY"),
    }
}
