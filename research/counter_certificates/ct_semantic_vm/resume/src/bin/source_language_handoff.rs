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
        [format,id,program,seed,out] if format=="single"||format=="forest"||format=="sparse" => {
            let bytes:[u8;32]=hex::decode(id)?.try_into().ok().context("original image identifier")?;
            fork::language::extract(Path::new(program),Digest::from(bytes),Path::new(seed),Path::new(out),format=="forest",format=="sparse",None)
        },
        [action,id,endorser,program,seed,out] if action=="endorsed" => {
            let a:[u8;32]=hex::decode(id)?.try_into().ok().context("original source ID")?;
            let e:[u8;32]=hex::decode(endorser)?.try_into().ok().context("approved endorsement ID")?;
            fork::language::extract(Path::new(program),Digest::from(a),Path::new(seed),Path::new(out),false,true,Some(Digest::from(e)))
        }
        [action,id,raw,out] if action=="wrap-split"=>{
            let a:[u8;32]=hex::decode(id)?.try_into().ok().context("original source ID")?;
            fork::language::wrap_split(Digest::from(a),Path::new(raw),Path::new(out))
        }
        [action,id,program,seed,needed] if action=="prepare-sparse" => {
            let bytes:[u8;32]=hex::decode(id)?.try_into().ok().context("original image identifier")?;
            fork::hybrid::subset::prepare(Path::new(program),Digest::from(bytes),Path::new(seed),Path::new(needed))
        }
        _=>bail!("expected single|forest IMAGE PROGRAM SOURCE_DIRECTORY OUTPUT_DIRECTORY"),
    }
}
