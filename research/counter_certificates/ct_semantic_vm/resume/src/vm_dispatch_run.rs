//! Fixed two-page mask over otherwise ordinary absolute memory. Consecutive
//! host-free receipts then share end/start roots and need one pair of attachments.
use super::*;
use risc0_binfmt::{MemoryImage, ProgramBinary};
use risc0_circuit_rv32im::execute::{GLOBAL_OUTPUT_ADDR,MEMORY_PAGES};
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
    #[serde(default)]
    normalize_output: bool,
}

const NORMALIZED:[u8;8]=*b"RVdisp02";

fn output_words(page:&Page) -> [u32;8] {
    std::array::from_fn(|i|page.load(GLOBAL_OUTPUT_ADDR.waddr()+i))
}

fn replace_output(page:&Page, value:[u32;8]) -> Page {
    let mut changed=page.clone();
    for (i,v) in value.into_iter().enumerate() {changed.store(GLOBAL_OUTPUT_ADDR.waddr()+i,v);}
    changed
}

fn read_attachment(bytes:&[u8]) -> Result<(Attachment,Option<Page>)> {
    if bytes.starts_with(&NORMALIZED) {
        let (_,base,after):([u8;8],Attachment,Page)=decode(bytes)?;
        ensure!(output_words(&after)==[0;8], "nonzero normalized output page");
        Ok((base,Some(after)))
    } else {Ok((decode(bytes)?,None))}
}

fn enter(a:&Attachment, normalized:bool) -> Result<(Digest,Digest)> {
    no_host::user(&a.registers)?;
    let z=mask::poison_levels()[0];
    let reg=(no_host::REG,a.registers.digest());
    let masked=if normalized {(no_host::REG,replace_output(&a.registers,[0;8]).digest())} else {reg};
    Ok((no_host::closed(&[reg,(no_host::ECALL,a.dispatch[0]),(no_host::TRAP,a.dispatch[1])],&a.before)?,
        no_host::closed(&[masked,(no_host::ECALL,z),(no_host::TRAP,z)],&a.before)?))
}

fn leave(a:&Attachment, last:Option<&Page>) -> Result<(Digest,Digest)> {
    let z=mask::poison_levels()[0];
    let mut real=Vec::new();
    let mut masked=Vec::new();
    if let Some(page)=last {
        no_host::user(page)?;
        ensure!(output_words(page)==[0;8],"normalized output words changed");
        real.push((no_host::REG,replace_output(page,output_words(&a.registers)).digest()));
        masked.push((no_host::REG,page.digest()));
    }
    real.extend([(no_host::ECALL,a.dispatch[0]),(no_host::TRAP,a.dispatch[1])]);
    masked.extend([(no_host::ECALL,z),(no_host::TRAP,z)]);
    Ok((no_host::closed(&real,&a.after)?,no_host::closed(&masked,&a.after)?))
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

pub fn prove(file:&Path, dest:&Path, prepare:bool) -> Result<()> {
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
    ensure!(*image.get_digest(MEMORY_PAGES as u32+no_host::REG)?==registers.digest(), "different entering register page");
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
    if spec.normalize_output {
        image.set_digest(MEMORY_PAGES as u32+no_host::REG,replace_output(&registers,[0;8]).digest());
    }
    image.update_digests();
    let mut anchor=Attachment { registers, dispatch, before, after:Vec::new() };
    ensure!(enter(&anchor,spec.normalize_output)?==(original_pre,image.image_id()), "incorrect ordinary before attachment");
    fs::create_dir_all(dest)?;
    let mut results=Vec::new();
    let mut final_registers=None;
    for (i,packet) in spec.scopes.iter().enumerate() {
        let mut w:Wire=decode(&fs::read(packet)?)?;
        ensure!(holes.iter().all(|id|w.pages.binary_search_by_key(id,|p|p.0).is_err()), "diagnostic touches fixed dispatch mask");
        if spec.normalize_output {
            let pos=w.pages.binary_search_by_key(&no_host::REG,|p|p.0).ok().context("missing user registers")?;
            ensure!(output_words(&w.pages[pos].1)==output_words(&anchor.registers), "incoming global output changed in real user run");
            w.pages[pos].1=replace_output(&w.pages[pos].1,[0;8]);
        }
        let scope=w.pages.iter().map(|p|p.0).collect();
        let siblings=pages::image_frontier(&mut image,&scope)?;
        let initial=image.image_id();
        let run=capture(&profile,&profile_bytes,spec.po2,w,initial,siblings,None,true)?;
        for (address,(a,b)) in run.rows {
            let node=MEMORY_PAGES as u32+address;
            ensure!(*image.get_digest(node)?==a, "original working tree and conditional computation disagree");
            if a!=b { image.set_digest(node,b); }
        }
        image.update_digests();
        ensure!(run.segment.inner.claim.post_state==image.image_id(), "disconnected fixed projection");
        if spec.normalize_output {final_registers=Some(run.final_registers);}
        if prepare {
            fs::write(dest.join(format!("{i}.segment")),bincode::serialize(&run.segment)?)?;
            results.push(json!({"masked_pre":hex::encode(initial),"masked_post":hex::encode(image.image_id()),
                                "prover_observations":run.observations}));
        } else {
            let (receipt, result)=seal(&run.segment)?;
            fs::write(dest.join(format!("{i}.receipt")),bincode::serialize(&receipt)?)?;
            results.push(result);
        }
    }
    let masked_post=image.image_id();
    let final_indices=if spec.normalize_output {three} else {BTreeSet::from(holes)};
    anchor.after=pages::image_frontier(&mut image,&final_indices)?;
    let original_post=Digest::from_hex(&spec.original_post)?;
    ensure!(leave(&anchor,final_registers.as_ref())?==(original_post,masked_post), "incorrect ordinary closing state");
    let encoded=if let Some(reg)=final_registers {
        bincode::serialize(&(NORMALIZED,&anchor,reg))?
    } else { bincode::serialize(&anchor)? };
    fs::write(dest.join("boundary.bin"),&encoded)?;
    println!("{}",json!({"original_pre":spec.original_pre,"original_post":spec.original_post,
        "boundary_bytes":encoded.len(),"normalized_global_output":spec.normalize_output,"receipts":results}));
    Ok(())
}

pub fn verify(pre:&str, post:&str, path:&str, receipts:&[String]) -> Result<()> {
    ensure!(!receipts.is_empty(), "missing fixed-mask receipts");
    let bytes=fs::read(path)?;
    let (a,last)=read_attachment(&bytes)?;
    let (old,mut cursor)=enter(&a,last.is_some())?;
    let (new,end)=leave(&a,last.as_ref())?;
    ensure!(old==Digest::from_hex(pre)? && new==Digest::from_hex(post)?, "different true application endpoints");
    let mut seal_bytes=0usize;
    let mut thresholds=Vec::new();
    let mut domains=Vec::new();
    for file in receipts {
        let receipt:SegmentReceipt=decode(&fs::read(file)?)?;
        // Verify the native proof before decoding any unchecked seal operands.
        receipt.verify_integrity_with_context(&VerifierContext::default())?;
        let raw=Rv32imV2Claim::decode(&receipt.seal)?;
        let info=check_native_fields(&receipt,&raw,cursor,raw.post_state,ExitCode::SystemSplit,&None)?;
        domains.push(info["native_domain_po2"].as_u64().context("missing certified native domain")?);
        cursor=raw.post_state;
        thresholds.push(raw.shutdown_cycle);
        seal_bytes+=receipt.seal_size();
    }
    ensure!(cursor==end, "different masked ending state");
    println!("{}",json!({"original_pre":pre,"original_post":post,"segments":receipts.len(),
        "boundary_bytes":bytes.len(),"native_seal_bytes":seal_bytes,"normalized_global_output":last.is_some(),
        "native_shutdown_thresholds":thresholds,"native_domain_po2s":domains,"initial_user_pc":no_host::user(&a.registers)?,
        "dispatch_pages":[no_host::ECALL,no_host::TRAP],"entering_frontier":a.before.len(),"ending_frontier":a.after.len()}));
    Ok(())
}

pub fn joined(pre:&str, post:&str, path:&str, dest:&str, receipts:&[String], make:bool) -> Result<()> {
    let bytes=fs::read(path)?;
    let (a,last)=read_attachment(&bytes)?;
    let (actual_pre,start)=enter(&a,last.is_some())?;
    let (actual_post,end)=leave(&a,last.as_ref())?;
    ensure!(Digest::from_hex(pre)?==actual_pre && Digest::from_hex(post)?==actual_post,"incorrect original endpoints");
    let ctx=VerifierContext::default();
    let wrapper=if make {
        ensure!(!receipts.is_empty(),"missing native segments to join");
        let server=get_prover_server(&ProverOpts::succinct())?;
        let mut running=None;
        let mut cursor=start;
        for file in receipts {
            let native:SegmentReceipt=decode(&fs::read(file)?)?;
            native.verify_integrity_with_context(&ctx)?;
            let raw=Rv32imV2Claim::decode(&native.seal)?;
            check_native_fields(&native,&raw,cursor,raw.post_state,ExitCode::SystemSplit,&None)?;
            let lifted=server.lift(&native)?;
            ensure!(lifted.claim.digest()==native.claim.digest(),"stock lift changes native typed claim");
            running=Some(if let Some(earlier)=running {server.join(&earlier,&lifted)?} else {lifted});
            cursor=raw.post_state;
        }
        ensure!(cursor==end,"disconnected native job");
        Receipt::new(InnerReceipt::Succinct(running.unwrap()),Vec::new())
    } else {decode(&fs::read(dest)?)?};
    wrapper.verify_integrity_with_context(&ctx)?;
    ensure!(matches!(wrapper.inner,InnerReceipt::Succinct(_)),"expected stock succinct receipt");
    let claim=wrapper.inner.claim()?;
    let c=claim.as_value()?;
    ensure!(c.exit_code==ExitCode::SystemSplit && c.output.is_none() && c.input.is_none()
            && c.pre.digest()==(SystemState{pc:0,merkle_root:start}).digest()
            && c.post.digest()==(SystemState{pc:0,merkle_root:end}).digest(),"joined typed claim differs from native endpoints");
    let encoded=bincode::serialize(&wrapper)?;
    if make {fs::write(dest,&encoded)?;}
    println!("{}",json!({"original_pre":pre,"original_post":post,"masked_pre":hex::encode(start),
        "masked_post":hex::encode(end),"typed_claim":hex::encode(c.digest()),"receipt_bytes":encoded.len(),
        "boundary_bytes":bytes.len(),"normalized_global_output":last.is_some(),"initial_user_pc":no_host::user(&a.registers)?}));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use risc0_circuit_rv32im::execute::SUSPEND_PC_ADDR;
    use risc0_binfmt::WordAddr;

    #[test]
    fn restoring_output_uses_the_true_saved_words_and_the_true_ending_registers() {
        let mut regs=Page::default();
        regs.store(SUSPEND_PC_ADDR.waddr(),0x0001_1000);
        let output=[17,29,0,50,601,8,9,10];
        regs=replace_output(&regs,output);
        let mut image=MemoryImage::default();
        image.set_page(no_host::REG,regs.clone());
        let mut disp=Page::default();
        disp.store(WordAddr(0),0xc0000000);
        image.set_page(no_host::ECALL,disp.clone());
        image.update_digests();
        let initial=image.image_id();
        let targets=BTreeSet::from([no_host::REG,no_host::ECALL,no_host::TRAP]);
        let before=pages::image_frontier(&mut image,&targets).unwrap();
        let mut saved=Attachment{registers:regs.clone(),dispatch:[disp.digest(),Page::default().digest()],before,after:Vec::new()};
        let (real,normalized)=enter(&saved,true).unwrap();
        assert_eq!(real,initial);
        let mut masked=image.clone();
        let z=mask::poison_levels()[0];
        masked.set_digest(MEMORY_PAGES as u32+no_host::ECALL,z);
        masked.set_digest(MEMORY_PAGES as u32+no_host::TRAP,z);
        masked.set_page(no_host::REG,replace_output(&regs,[0;8]));
        masked.update_digests();
        assert_eq!(normalized,masked.image_id());
        regs.store(SUSPEND_PC_ADDR.waddr(),0x0001_2000);
        let final_page=replace_output(&regs,[0;8]);
        image.set_page(no_host::REG,regs);
        image.update_digests();
        masked.set_page(no_host::REG,final_page.clone());
        masked.update_digests();
        saved.after=pages::image_frontier(&mut masked,&targets).unwrap();
        let correct=(image.image_id(),masked.image_id());
        assert_eq!(leave(&saved,Some(&final_page)).unwrap(),correct);
        assert!(leave(&saved,Some(&saved.registers)).is_err());
        let mut changed=final_page.clone();
        changed.store(SUSPEND_PC_ADDR.waddr(),0x0001_2004);
        assert_ne!(leave(&saved,Some(&changed)).unwrap(),correct);
        saved.registers=replace_output(&saved.registers,[0;8]);
        let wrong=leave(&saved,Some(&final_page)).unwrap();
        assert_ne!(wrong.0,correct.0);
        assert_eq!(wrong.1,correct.1);
    }
}
