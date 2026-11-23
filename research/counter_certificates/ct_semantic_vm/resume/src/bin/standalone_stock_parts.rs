//! Persist an ordinary zero-assumption execution and prove disjoint native segments with the stock SDK.
use anyhow::{bail,ensure,Context,Result};
use bincode::Options;
use risc0_binfmt::SystemState;
use risc0_circuit_rv32im::execute::Segment as RawSegment;
use risc0_zkvm::{compute_image_id,get_prover_server,sha::{Digest,Digestible,Impl,Sha256},ExecutorEnv,ExecutorImpl,
    ExitCode,InnerReceipt,MaybePruned,Output,ProverOpts,Receipt,ReceiptClaim,Segment,SuccinctReceipt,VerifierContext};
use serde::{de::DeserializeOwned,Deserialize,Serialize};
use serde_json::json;
use std::{env,fs,path::{Path,PathBuf},time::Instant};

type Proof=SuccinctReceipt<ReceiptClaim>;

#[derive(Serialize,Deserialize)]
struct Plan { image:Digest, private:Digest, journal:Vec<u8>, segments:Vec<(Digest,ReceiptClaim)>, cycles:u64, padded:u64 }
#[derive(Deserialize)]
struct Wire {index:u32,inner:RawSegment,output:Option<Output>}

fn hash(v:&[u8])->Digest { *Impl::hash_bytes(v) }
fn decode<T:DeserializeOwned>(b:&[u8])->Result<T> {
    Ok(bincode::DefaultOptions::new().with_fixint_encoding().with_limit(b.len() as u64).reject_trailing_bytes().deserialize(b)?)
}
fn load<T:DeserializeOwned>(p:&Path)->Result<T> { decode(&fs::read(p)?) }
fn save<T:Serialize>(p:&Path,v:&T)->Result<()> {
    let tmp=p.with_extension(format!("writing-{}",std::process::id()));fs::write(&tmp,bincode::serialize(v)?)?;fs::rename(tmp,p)?;Ok(())
}
fn claim(b:&[u8],i:usize)->Result<ReceiptClaim> {
    let s:Wire=decode(b)?;ensure!(s.index as usize==i,"wrong captured segment index");let c=s.inner.claim;
    let exit=match c.terminate_state {None=>ExitCode::SystemSplit,Some(t)=>ExitCode::from_pair(t.a0.into(),t.a1.into())?};
    Ok(ReceiptClaim{pre:MaybePruned::Value(SystemState{pc:0,merkle_root:c.pre_state}),
        post:MaybePruned::Value(SystemState{pc:0,merkle_root:if matches!(exit,ExitCode::Halted(_)){Digest::ZERO}else{c.post_state}}),
        input:MaybePruned::Pruned(c.input),output:s.output.into(),exit_code:exit})
}
fn capture(d:&Path,image:&Path,job:&Path,journal:&Path,expected_count:usize)->Result<()> {
    fs::create_dir_all(d)?;let elf=fs::read(image)?;let id=compute_image_id(&elf)?;let raw=fs::read(job)?;
    let data=fs::read(journal)?;let private=hash(&raw);let path=d.join("plan.bin");
    if path.exists(){let p:Plan=load(&path)?;ensure!(p.image==id && p.private==private && p.journal==data && p.segments.len()==expected_count,"different retained execution");return Ok(());}
    let mut b=ExecutorEnv::builder();b.write_slice(&raw).segment_limit_po2(19);
    let s=ExecutorImpl::from_elf(b.build()?,&elf)?.run()?;
    ensure!(s.exit_code==ExitCode::Halted(0) && s.assumptions.is_empty() && s.segments.len()==expected_count &&
            s.journal.as_ref().context("no original journal")?.bytes==data && s.claim()?.digest()==ReceiptClaim::ok(id,data.clone()).digest(),
            "different original program, assumption set, segment count or output");
    let mut total=0u64;let mut segments=Vec::new();
    for (i,part) in s.segments.iter().enumerate(){let e=part.resolve()?;total+=1u64<<e.po2();let bytes=bincode::serialize(&e)?;
        let c=claim(&bytes,i)?;fs::write(d.join(format!("{i:04}.segment")),&bytes)?;segments.push((hash(&bytes),c));}
    let p=Plan{image:id,private,journal:data,segments,cycles:s.user_cycles,padded:total};save(&path,&p)?;
    fs::write(d.join("plan.json"),serde_json::to_vec_pretty(&json!({"image":id.to_string(),"private":private.to_string(),
        "journal":hex::encode(&p.journal),"segments":p.segments.len(),"user_cycles":p.cycles,"padded_cycles":p.padded,"assumptions":0}))?)?;Ok(())
}
fn filename(d:&Path,a:usize,w:usize)->PathBuf{d.join(format!("{a:04}-{w:04}.proof"))}
fn target(p:&Plan,a:usize,w:usize)->Result<Digest>{
    ensure!(w>0 && a.checked_add(w).is_some_and(|z|z<=p.segments.len()),"range outside native execution");
    Ok(if w==1 {p.segments[a].1.digest()}else{p.segments[a].1.join(&p.segments[a+w-1].1).digest()})
}
fn checked(d:&Path,p:&Plan,a:usize,w:usize,ctx:&VerifierContext)->Result<Proof>{
    let proof:Proof=load(&filename(d,a,w))?;proof.verify_integrity_with_context(ctx)?;
    ensure!(proof.claim.digest()==target(p,a,w)?,"different native range claim");Ok(proof)
}
fn work(d:&Path,a:usize,w:usize)->Result<()> {
    let p:Plan=load(&d.join("plan.bin"))?;let ctx=VerifierContext::default();let file=filename(d,a,w);
    let want=target(&p,a,w)?;let start=Instant::now();
    if file.exists(){checked(d,&p,a,w,&ctx)?;println!("{}",json!({"start":a,"width":w,"reused":true}));return Ok(());}
    let server=get_prover_server(&ProverOpts::succinct())?;
    let out=if w==1 {
        let bytes=fs::read(d.join(format!("{a:04}.segment")))?;ensure!(hash(&bytes)==p.segments[a].0,"changed captured source segment");
        let seg:Segment=decode(&bytes)?;let part=server.prove_segment(&ctx,&seg)?;part.verify_integrity_with_context(&ctx)?;
        ensure!(part.claim.digest()==want,"different native STARK segment");server.lift(&part)?
    }else{
        let split=1usize<<(w-1).ilog2();server.join(&checked(d,&p,a,split,&ctx)?,&checked(d,&p,a+split,w-split,&ctx)?)?
    };
    out.verify_integrity_with_context(&ctx)?;ensure!(out.claim.digest()==want,"different stock recursive output");save(&file,&out)?;
    println!("{}",json!({"start":a,"width":w,"verified":true,"seconds":start.elapsed().as_secs_f64()}));Ok(())
}
fn finish(d:&Path,image:&Path,public:&Path,output:&Path)->Result<()> {
    let p:Plan=load(&d.join("plan.bin"))?;let id=compute_image_id(&fs::read(image)?)?;
    ensure!(p.image==id && p.journal==fs::read(public)?,"wrong application-approved source or public journal");
    let proof=checked(d,&p,0,p.segments.len(),&VerifierContext::default())?;
    let complete=Receipt::new(InnerReceipt::Succinct(proof),p.journal);complete.verify(id)?;save(output,&complete)?;
    println!("{}",json!({"total_cycles":p.padded,"user_cycles":p.cycles,"segments":p.segments.len(),"receipt_bytes":fs::metadata(output)?.len()}));Ok(())
}
fn main()->Result<()> {
    let args:Vec<String>=env::args().skip(1).collect();match args.as_slice(){
        [m,d,e,j,p,n] if m=="capture"=>capture(d.as_ref(),e.as_ref(),j.as_ref(),p.as_ref(),n.parse()?),
        [m,d,a,w] if m=="work"=>work(d.as_ref(),a.parse()?,w.parse()?),
        [m,d,e,p,out] if m=="finish"=>finish(d.as_ref(),e.as_ref(),p.as_ref(),out.as_ref()),
        _=>bail!("capture DIR IMAGE JOB JOURNAL SEGMENTS | work DIR FIRST LENGTH | finish DIR IMAGE JOURNAL RECEIPT")}
}
