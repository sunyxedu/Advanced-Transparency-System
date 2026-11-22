//! Keep native-replay pages and the portable module available, cover irrelevant differences from the installed image by old subtree digests.
use super::*;
use std::collections::BTreeMap;

const PAGES:u32=1<<22;
#[derive(Serialize,Deserialize)]
pub struct Sparse { pub(super) merkle:Digest, changes:Vec<(u32,Patch)>, opaque:Vec<(u32,Digest)> }

fn interval(node:u32)->Result<(u32,u32)>{
    ensure!(node>0 && node<2*PAGES,"invalid original sparse image node");
    let d=node.ilog2();let w=PAGES>>d;let a=(node-(1<<d))*w;Ok((a,a+w))
}

impl Sparse {
    pub(super) fn hidden(&self)->Result<Vec<(u32,u32)>> {
        ensure!(self.opaque.len()<=PAGES as usize,"too many opaque native pieces");
        let ranges=self.opaque.iter().map(|(k,h)|{
        ensure!(pages::canonical(h),"noncanonical original image digest");interval(*k)
    }).collect::<Result<Vec<_>>>()?;
    ensure!(ranges.windows(2).all(|w|w[0].1<=w[1].0),"overlapping original opaque pieces");
        Ok(ranges)
    }
}

pub(super) fn rebuild(mut base:MemoryImage,input:Sparse)->Result<MemoryImage> {
    ensure!(input.changes.windows(2).all(|p|p[0].0<p[1].0),"unordered original page differences");
    let ranges=input.hidden()?;
    let hidden=|i:u32|{let j=ranges.partition_point(|p|p.0<=i);j>0 && i<ranges[j-1].1};
    let mut image=MemoryImage::default();
    for (idx,p) in base.clone().into_pages(){if !hidden(idx){image.set_page(idx,p);}}
    for (idx,op) in input.changes{
        ensure!(idx<PAGES && !hidden(idx),"inconsistent explicit native page");
        let after=page_change(base.get_page(idx)?,op)?;
        image.set_page(idx,after);
    }
    for (node,h) in input.opaque{
        image.set_digest(node,h);
    }
    image.update_digests();
    ensure!(image.image_id()==input.merkle,"invalid sparse original source root");
    Ok(image)
}

struct Choice { price:u64, changes:Vec<u32>, opaque:Vec<u32> }
fn choose(node:u32,edits:&[(u32,u64)],needed:&[u32])->Choice{
    if edits.is_empty(){return Choice{price:0,changes:Vec::new(),opaque:Vec::new()};}
    let mut direct=if node>=PAGES{
        Choice{price:edits[0].1,changes:vec![edits[0].0],opaque:Vec::new()}
    }else{
        let (a,b)=interval(node).unwrap();let mid=(a+b)/2;
        let j=edits.partition_point(|(i,_)|*i<mid);let k=needed.partition_point(|&i|i<mid);
        let mut l=choose(2*node,&edits[..j],&needed[..k]);
        let mut r=choose(2*node+1,&edits[j..],&needed[k..]);
        l.price+=r.price;l.changes.append(&mut r.changes);l.opaque.append(&mut r.opaque);l
    };
    if needed.is_empty() && direct.price>36{
        direct=Choice{price:36,changes:Vec::new(),opaque:vec![node]};
    }
    direct
}

pub fn prepare(program:&Path,pinned:Digest,dir:&Path,need:&Path)->Result<()>{
    let code=fs::read(program)?;
    ensure!(compute_image_id(&code)?==pinned,"unknown installed original program");
    let base=ProgramBinary::decode(&code)?.to_image()?;
    let delta:Delta=loaded(&dir.join("memory.delta"))?;
    let needed:Vec<u32>=serde_json::from_slice(&fs::read(need)?)?;
    ensure!(needed.windows(2).all(|p|p[0]<p[1]) && needed.last().is_some_and(|i|*i<PAGES),"invalid native dependency set");
    let edits=delta.changed.iter().map(|(k,op)|Ok((*k,bincode::serialized_size(&(*k,op))?))).collect::<Result<Vec<_>>>()?;
    let pick=choose(1,&edits,&needed);
    let mut full=completed(base.clone(),Delta{merkle:delta.merkle,changed:delta.changed.clone()})?;
    let map:BTreeMap<u32,Patch>=delta.changed.into_iter().collect();
    let opaque=pick.opaque.iter().map(|&n|Ok((n,*full.get_digest(n)?))).collect::<Result<Vec<_>>>()?;
    let s=Sparse{merkle:delta.merkle,changes:pick.changes.iter().map(|k|(*k,map[k].clone())).collect(),opaque};
    let bytes=bincode::serialize(&s)?;
    ensure!(bytes.len() as u64==48+pick.price,"wrong exact native opening tariff");
    let mut checked=rebuild(base,s)?;
    for i in &needed{ensure!(checked.get_page(*i)?.data()==full.get_page(*i)?.data(),"different kept source page");}
    fs::write(dir.join("memory.sparse"),&bytes)?;
    println!("{}",json!({"needed_pages":needed.len(),"explicit_changes":pick.changes.len(),"opaque_ranges":pick.opaque.len(),
        "old_delta_bytes":fs::metadata(dir.join("memory.delta"))?.len(),"sparse_bytes":bytes.len(),"native_root":hex::encode(delta.merkle.as_bytes())}));
    Ok(())
}
