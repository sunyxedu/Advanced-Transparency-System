//! A conditional directory is intentionally unusable as an unconditional receipt until stock resolve succeeds.
use anyhow::{bail,ensure,Context,Result};
use bincode::Options;
use risc0_binfmt::{ProgramBinary,SystemState};
use risc0_zkvm::{compute_image_id,get_prover_server,sha::{Digest,Digestible},Assumption,AssumptionReceipt,ExecutorEnv,
    ExecutorImpl,ExitCode,InnerReceipt,ProverOpts,Receipt,ReceiptClaim,SuccinctReceipt,VerifierContext};
use serde::{Deserialize,Serialize};
use serde_json::json;
use std::{env,fs,path::{Path,PathBuf},time::Instant};

#[derive(Serialize,Deserialize)]
struct Pending {
    tag:[u8;8],
    proof:SuccinctReceipt<ReceiptClaim>,
}

fn image(v:&str)->Result<Digest> {
    Ok(Digest::from(<[u8;32]>::try_from(hex::decode(v)?).map_err(|_|anyhow::anyhow!("invalid public image ID"))?))
}

fn decode<T:serde::de::DeserializeOwned>(p:&Path)->Result<T> {
    let bytes=fs::read(p)?;
    Ok(bincode::DefaultOptions::new().with_fixint_encoding().with_limit(bytes.len() as u64)
       .reject_trailing_bytes().deserialize(&bytes)?)
}

fn with_suffix(path:&Path,suffix:&str)->PathBuf {
    let mut name=path.as_os_str().to_owned();
    name.push(suffix);
    PathBuf::from(name)
}

fn publication_lock(path:&Path)->Result<fs::File> {
    let lock=fs::File::options().read(true).write(true).create(true).truncate(false).open(with_suffix(path,".lock"))?;
    lock.lock()?;
    Ok(lock)
}

fn expected(child:Digest,journal:&[u8],parent:&ReceiptClaim)->Result<ReceiptClaim> {
    let mut desired=ReceiptClaim::ok(child,journal.to_vec());
    desired.output.as_value_mut()?.as_mut().context("missing original output")?.assumptions=
        vec![Assumption{claim:parent.digest(),control_root:Digest::ZERO}].into();
    Ok(desired)
}

fn open_initial_state(program:&[u8],child:Digest,claim:&mut ReceiptClaim)->Result<()> {
    let merkle_root=ProgramBinary::decode(program)?.to_image()?.image_id();
    let start=SystemState{pc:0,merkle_root};
    ensure!(start.digest()==child && claim.pre.digest()==child,"different original directory initial state");
    claim.pre=start.into();
    Ok(())
}

fn conditional(program:&Path,input:&Path,journal:&Path,parent:Digest,source:&Path,file:&Path,prove:bool)->Result<()> {
    let program=fs::read(program)?;
    let child=compute_image_id(&program)?;
    let data=fs::read(input)?;
    let public=fs::read(journal)?;
    let parent_claim=ReceiptClaim::ok(parent,fs::read(source)?);
    let mut desired=expected(child,&public,&parent_claim)?;
    open_initial_state(&program,child,&mut desired)?;
    let ctx=VerifierContext::default();
    let _publication=if prove {Some(publication_lock(file)?)} else {None};
    if prove && file.is_file() {
        let saved:Pending=decode(file)?;
        ensure!(&saved.tag==b"OSEpend1" && saved.proof.claim.digest()==desired.digest(),"different cached conditional statement");
        saved.proof.verify_integrity_with_context(&ctx)?;
        println!("{}",json!({"conditional":true,"reused":true,"claim":hex::encode(desired.digest().as_bytes())}));
        return Ok(());
    }
    let mut builder=ExecutorEnv::builder();
    builder.write_slice(&data).segment_limit_po2(19).add_assumption(parent_claim.clone());
    let then=Instant::now();
    let session=ExecutorImpl::from_elf(builder.build()?,&program)?.run()?;
    ensure!(session.exit_code==ExitCode::Halted(0) && session.input==Digest::ZERO
            && session.journal.as_ref().map(|j|j.bytes.as_slice())==Some(public.as_slice()),"incorrect conditional directory output");
    ensure!(session.assumptions.len()==1 && matches!(&session.assumptions[0].1,AssumptionReceipt::Unresolved(a)
        if a.claim==parent_claim.digest() && a.control_root==Digest::ZERO)
        && session.claim()?.digest()==desired.digest(),"incorrect or missing declared source dependency");
    let executed=then.elapsed().as_secs_f64();
    let mut proof_secs=None;
    if prove {
        let start=Instant::now();
        let server=get_prover_server(&ProverOpts::succinct())?;
        let mut peaks:Vec<(u32,SuccinctReceipt<ReceiptClaim>)>=Vec::new();
        for part in &session.segments {
            let sr=server.prove_segment(&ctx,&part.resolve()?)?;
            sr.verify_integrity_with_context(&ctx)?;
            let mut current=server.lift(&sr)?;
            let mut h=0;
            while peaks.last().is_some_and(|p|p.0==h) {
                current=server.join(&peaks.pop().unwrap().1,&current)?;
                h+=1;
            }
            peaks.push((h,current));
        }
        let mut blocks=peaks.into_iter().rev();
        let mut proof=blocks.next().context("empty original directory execution")?.1;
        for (_,left) in blocks {proof=server.join(&left,&proof)?;}
        ensure!(proof.claim.digest()==desired.digest(),"native proof does not bind its exact conditional claim");
        // Reveal, rather than edit, the already-bound assumption list needed by the recursive resolve circuit.
        proof.claim=desired.clone().into();
        proof.verify_integrity_with_context(&ctx)?;
        ensure!(Receipt::new(InnerReceipt::Succinct(proof.clone()),public.clone()).verify(child).is_err(),
                "undischarged proof unexpectedly accepted as a completed directory");
        let temporary=with_suffix(file,".next");
        fs::write(&temporary,bincode::serialize(&Pending{tag:*b"OSEpend1",proof})?)?;
        fs::rename(temporary,file)?;
        proof_secs=Some(start.elapsed().as_secs_f64());
    }
    println!("{}",json!({"conditional":true,"user_cycles":session.user_cycles,"segments":session.segments.len(),
        "execution_seconds":executed,"conditional_prove_seconds":proof_secs,"conditional_claim":hex::encode(desired.digest().as_bytes()),
        "required_source_claim":hex::encode(parent_claim.digest().as_bytes())}));
    Ok(())
}

fn resolve(child:Digest,program:&Path,journal:&Path,parent:Digest,source:&Path,parent_receipt:&Path,pending:&Path,out:&Path)->Result<()> {
    let public=fs::read(journal)?;
    let raw=fs::read(source)?;
    let true_parent:Receipt=decode(parent_receipt)?;
    true_parent.verify(parent)?;
    ensure!(true_parent.journal.bytes==raw,"a different genuine source cannot discharge this conditional child");
    let InnerReceipt::Succinct(assumption)=true_parent.inner else {bail!("expected a real succinct source receipt");};
    let parent_claim=ReceiptClaim::ok(parent,raw);
    let want=expected(child,&public,&parent_claim)?;
    let Pending{tag,mut proof}=decode(pending)?;
    ensure!(&tag==b"OSEpend1" && proof.claim.digest()==want.digest(),"wrong conditional directory or source claim");
    let ctx=VerifierContext::default();
    proof.verify_integrity_with_context(&ctx)?;
    // The recursion circuit consumes the native pre-state opening. A program ID alone is a digest.
    open_initial_state(&fs::read(program)?,child,proof.claim.as_value_mut()?)?;
    ensure!(proof.claim.digest()==want.digest(),"opening the native initial state changed the bound claim");
    let _publication=publication_lock(out)?;
    if out.exists() {
        let saved:Receipt=decode(out)?;
        saved.verify(child)?;
        ensure!(saved.journal.bytes==public,"a different final directory is already published");
        println!("{}",json!({"resolved":true,"reused":true,"stock_receipt_bytes":fs::metadata(out)?.len()}));
        return Ok(());
    }
    let before=Instant::now();
    let server=get_prover_server(&ProverOpts::succinct())?;
    let result=server.resolve(&proof,&assumption.into_unknown())?;
    ensure!(result.claim.digest()==ReceiptClaim::ok(child,public.clone()).digest(),"unresolved output or different directory claim");
    let receipt=Receipt::new(InnerReceipt::Succinct(result),public);
    receipt.verify(child)?;
    let bytes=bincode::serialize(&receipt)?;
    let temporary=with_suffix(out,".next");
    fs::write(&temporary,&bytes)?;
    fs::rename(temporary,out)?;
    println!("{}",json!({"resolved":true,"stock_receipt_bytes":bytes.len(),"resolution_seconds":before.elapsed().as_secs_f64()}));
    Ok(())
}

fn main()->Result<()> {
    let a:Vec<String>=env::args().skip(1).collect();
    match a.as_slice(){
        [mode,program,input,journal,parent,source,out] if mode=="cost" || mode=="conditional"=>
            conditional(Path::new(program),Path::new(input),Path::new(journal),image(parent)?,Path::new(source),Path::new(out),mode=="conditional"),
        [mode,child,program,journal,parent,source,bound,pending,out] if mode=="resolve"=>
            resolve(image(child)?,Path::new(program),Path::new(journal),image(parent)?,Path::new(source),Path::new(bound),Path::new(pending),Path::new(out)),
        _=>bail!("expected cost|conditional BIN INPUT JOURNAL SOURCE_ID SOURCE_JOURNAL CONDITIONAL, or resolve CHILD_ID BIN JOURNAL SOURCE_ID SOURCE_JOURNAL TRUE_SOURCE CONDITIONAL OUT")
    }
}
