//! Fixed two-page mask over otherwise ordinary absolute memory. Consecutive
//! host-free receipts then share end/start roots and need one pair of attachments.
use super::*;
use risc0_binfmt::{MemoryImage, ProgramBinary};
use risc0_circuit_rv32im::execute::MEMORY_PAGES;
use std::collections::BTreeSet;
use std::io::{BufRead, BufReader};
use std::path::PathBuf;

#[derive(Serialize,Deserialize)]
struct Attachment {
    registers: Page,
    dispatch: [Digest;2],
    before: Vec<Digest>,
    after: Vec<Digest>,
}

#[derive(Deserialize)]
struct Manifest {
    program: PathBuf,
    po2: usize,
    history: Vec<(PathBuf,usize)>,
    scopes: Vec<PathBuf>,
    original_pre: String,
    original_post: String,
}

fn enter(a:&Attachment) -> Result<(Digest,Digest)> {
    no_host::user(&a.registers)?;
    let z=mask::poison_levels()[0];
    let reg=(no_host::REG,a.registers.digest());
    Ok((no_host::closed(&[reg,(no_host::ECALL,a.dispatch[0]),(no_host::TRAP,a.dispatch[1])],&a.before)?,
        no_host::closed(&[reg,(no_host::ECALL,z),(no_host::TRAP,z)],&a.before)?))
}

fn leave(a:&Attachment) -> Result<(Digest,Digest)> {
    let z=mask::poison_levels()[0];
    Ok((no_host::closed(&[(no_host::ECALL,a.dispatch[0]),(no_host::TRAP,a.dispatch[1])],&a.after)?,
        no_host::closed(&[(no_host::ECALL,z),(no_host::TRAP,z)],&a.after)?))
}

/// Discovery advice may be obtained by replaying prior packets. The actual raw
/// endpoint is compared with a caller-specified original state before proving.
fn advance(image:&mut MemoryImage, history:&[(PathBuf,usize)]) -> Result<()> {
    for (file, count) in history {
        let mut lines=BufReader::new(fs::File::open(file)?).lines();
        for _ in 0..*count {
            let rows:Vec<(u32,String,String)>=serde_json::from_str(&lines.next().context("short original history")??)?;
            let mut previous=None;
            for (addr,old,new) in rows {
                ensure!(addr<MEMORY_PAGES as u32 && previous.is_none_or(|v|v<addr), "invalid original row order");
                let node=MEMORY_PAGES as u32+addr;
                let old=Digest::from_hex(old)?;
                let new=Digest::from_hex(new)?;
                ensure!(*image.get_digest(node)?==old && pages::canonical(&new), "incorrect historical page value");
                if old!=new { image.set_digest(node,new); }
                previous=Some(addr);
            }
            image.update_digests();
        }
    }
    Ok(())
}

pub fn prove(file:&Path, dest:&Path) -> Result<()> {
    let spec:Manifest=serde_json::from_slice(&fs::read(file)?)?;
    ensure!(!spec.scopes.is_empty() && (15..=20).contains(&spec.po2), "empty fixed-mask run or invalid profile");
    let bytes=fs::read(spec.program)?;
    let program=ProgramBinary::decode(&bytes)?;
    let profile=ports::Profile::from_binary(&program)?;
    let profile_bytes=bincode::serialize(&profile)?;
    let mut image=program.to_image()?;
    advance(&mut image,&spec.history)?;
    let original_pre=image.image_id();
    ensure!(original_pre==Digest::from_hex(&spec.original_pre)?, "historical source differs from requested start");
    let first:Wire=decode(&fs::read(&spec.scopes[0])?)?;
    let pos=first.pages.binary_search_by_key(&no_host::REG,|p|p.0).ok().context("missing register page")?;
    let registers=first.pages[pos].1.clone();
    let mut dispatch=[Digest::ZERO;2];
    let holes=[no_host::ECALL,no_host::TRAP];
    let three=BTreeSet::from([no_host::REG,no_host::ECALL,no_host::TRAP]);
    let before=pages::image_frontier(&mut image,&three)?;
    let z=mask::poison_levels()[0];
    for (address,saved) in holes.into_iter().zip(&mut dispatch) {
        let node=MEMORY_PAGES as u32+address;
        *saved=*image.get_digest(node)?;
        image.set_digest(node,z);
    }
    image.update_digests();
    let mut anchor=Attachment { registers, dispatch, before, after:Vec::new() };
    ensure!(enter(&anchor)?==(original_pre,image.image_id()), "incorrect ordinary before attachment");
    fs::create_dir_all(dest)?;
    let mut results=Vec::new();
    for (i,packet) in spec.scopes.iter().enumerate() {
        let w:Wire=decode(&fs::read(packet)?)?;
        ensure!(holes.iter().all(|id|w.pages.binary_search_by_key(id,|p|p.0).is_err()), "diagnostic touches fixed dispatch mask");
        let scope=w.pages.iter().map(|p|p.0).collect();
        let siblings=pages::image_frontier(&mut image,&scope)?;
        let initial=image.image_id();
        let (receipt, rows, result)=prove_at(&profile,&profile_bytes,spec.po2,w,initial,siblings,None,true)?;
        for (address,(a,b)) in rows {
            let node=MEMORY_PAGES as u32+address;
            ensure!(*image.get_digest(node)?==a, "original working tree and conditional computation disagree");
            if a!=b { image.set_digest(node,b); }
        }
        image.update_digests();
        ensure!(Rv32imV2Claim::decode(&receipt.seal)?.post_state==image.image_id(), "disconnected fixed projection");
        fs::write(dest.join(format!("{i}.receipt")),bincode::serialize(&receipt)?)?;
        results.push(result);
    }
    let masked_post=image.image_id();
    anchor.after=pages::image_frontier(&mut image,&BTreeSet::from(holes))?;
    let original_post=Digest::from_hex(&spec.original_post)?;
    ensure!(leave(&anchor)?==(original_post,masked_post), "incorrect ordinary closing state");
    fs::write(dest.join("boundary.bin"),bincode::serialize(&anchor)?)?;
    println!("{}",json!({"original_pre":spec.original_pre,"original_post":spec.original_post,
        "boundary_bytes":bincode::serialized_size(&anchor)?,"receipts":results}));
    Ok(())
}

pub fn verify(pre:&str, post:&str, path:&str, receipts:&[String]) -> Result<()> {
    ensure!(!receipts.is_empty(), "missing fixed-mask receipts");
    let a:Attachment=decode(&fs::read(path)?)?;
    let (old,mut cursor)=enter(&a)?;
    let (new,end)=leave(&a)?;
    ensure!(old==Digest::from_hex(pre)? && new==Digest::from_hex(post)?, "different true application endpoints");
    let mut seal_bytes=0usize;
    let mut thresholds=Vec::new();
    for file in receipts {
        let receipt:SegmentReceipt=decode(&fs::read(file)?)?;
        // Verify the native proof before decoding any unchecked seal operands.
        receipt.verify_integrity_with_context(&VerifierContext::default())?;
        let raw=Rv32imV2Claim::decode(&receipt.seal)?;
        verify_roots(&receipt,cursor,raw.post_state,ExitCode::SystemSplit,&None)?;
        cursor=raw.post_state;
        thresholds.push(raw.shutdown_cycle);
        seal_bytes+=receipt.seal_size();
    }
    ensure!(cursor==end, "different masked ending state");
    println!("{}",json!({"original_pre":pre,"original_post":post,"segments":receipts.len(),
        "boundary_bytes":bincode::serialized_size(&a)?,"native_seal_bytes":seal_bytes,
        "native_shutdown_thresholds":thresholds,"initial_user_pc":no_host::user(&a.registers)?,
        "dispatch_pages":[no_host::ECALL,no_host::TRAP],"entering_frontier":a.before.len(),"ending_frontier":a.after.len()}));
    Ok(())
}
