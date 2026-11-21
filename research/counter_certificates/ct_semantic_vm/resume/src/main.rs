use anyhow::{bail, ensure, Context, Result};
use bincode::Options;
use risc0_zkvm::{
    compute_image_id, get_prover_server, sha::{Digest,Digestible}, ExecutorEnv, ExecutorImpl,
    ExitCode, InnerReceipt, ProverOpts, Receipt, VerifierContext,
};
use serde_json::json;
use std::{cell::RefCell, env, fs, io::{self,BufRead,Cursor,Read,Write}, path::{Path,PathBuf}, rc::Rc, time::Instant};
mod claim { include!("../../checkpoint_pause.rs"); }
mod fork;
mod epoch_forest;

#[derive(Clone,Default)]
struct BatchInput(Rc<RefCell<Cursor<Vec<u8>>>>);

impl Read for BatchInput {
    fn read(&mut self,dst:&mut [u8])->io::Result<usize> {self.0.borrow_mut().read(dst)}
}

fn verify(receipt:&Receipt,pre:Digest,post:Digest,journal:&[u8])->Result<()> {
    ensure!(matches!(&receipt.inner,InnerReceipt::Succinct(_)|InnerReceipt::Composite(_)),"a resolved transparent receipt is required");
    receipt.inner.verify_integrity_with_context(&VerifierContext::default())?;
    ensure!(receipt.journal.bytes==journal && receipt.claim()?.digest()==claim::paused(pre,post,journal).digest(),
            "incorrect paused execution, journal or outstanding assumptions");
    Ok(())
}

fn read_hash(path:&Path)->Result<Digest>{
    Ok(Digest::from(<[u8;32]>::try_from(fs::read(path)?).map_err(|_|anyhow::anyhow!("bad encoded system state"))?))
}

fn receipt(path:&Path)->Result<Receipt>{
    let bytes=fs::read(path)?;
    Ok(bincode::DefaultOptions::new().with_fixint_encoding().with_limit(bytes.len() as u64)
        .reject_trailing_bytes().deserialize(&bytes)?)
}

fn run(program:&Path,out:&Path,action:&str)->Result<()> {
    let binary=fs::read(program)?;
    fs::create_dir_all(out)?;
    let pipe=BatchInput::default();
    let environment=ExecutorEnv::builder().stdin(pipe.clone()).build()?;
    let mut executor=ExecutorImpl::from_elf(environment,&binary)?;
    let opts=if action=="prove-composite" {ProverOpts::composite()} else {ProverOpts::succinct()};
    let prover=if action!="execute" {Some(get_prover_server(&opts)?)} else {None};
    let ctx=VerifierContext::default();
    let mut anchor=compute_image_id(&binary)?;
    let mut raw_size=0u64;
    for (index,line) in io::stdin().lock().lines().enumerate() {
        let [tape,wanted]:[PathBuf;2]=serde_json::from_str(&line?)?;
        let journal=fs::read(wanted)?;
        ensure!(journal.len()==124 && &journal[..8]==b"CPSRC001","unexpected source statement");
        let base=u64::from_be_bytes(journal[40..48].try_into()?);
        let count=u64::from_be_bytes(journal[48..56].try_into()?);
        ensure!(base==raw_size && count>0,"noncontiguous original span");
        raw_size=base.checked_add(count).context("original size overflow")?;
        let input=fs::read(tape)?;
        let length=input.len() as u64;
        *pipe.0.borrow_mut()=Cursor::new(input);
        let started=Instant::now();
        let session=executor.run()?;
        let exe_secs=started.elapsed().as_secs_f64();
        ensure!(pipe.0.borrow().position()==length && session.exit_code==ExitCode::Paused(0) &&
                session.input==Digest::ZERO && session.journal.as_ref().map(|j|j.bytes.as_slice())==Some(journal.as_slice()),
                "incorrect pause output or incomplete input");
        let pre=session.pre_state.digest();
        let post=session.post_state.digest();
        ensure!(pre==anchor && session.post_state.merkle_root!=Digest::ZERO &&
                session.claim()?.digest()==claim::paused(pre,post,&journal).digest(),"disconnected machine states");
        let dir=out.join(index.to_string());
        fs::create_dir_all(&dir)?;
        fs::write(dir.join("pre"),pre.as_bytes())?;
        fs::write(dir.join("post"),post.as_bytes())?;
        fs::write(dir.join("journal"),&journal)?;
        let mut proof_secs=None;
        let mut proof_bytes=None;
        if let Some(prover)=&prover {
            let start=Instant::now();
            let info=prover.prove_session(&ctx,&session)?;
            proof_secs=Some(start.elapsed().as_secs_f64());
            verify(&info.receipt,pre,post,&journal)?;
            let encoded=bincode::serialize(&info.receipt)?;
            proof_bytes=Some(encoded.len());
            let partial=dir.join("source.partial");
            fs::write(&partial,encoded)?;
            fs::rename(partial,dir.join("source.receipt"))?;
        }
        let report=json!({"base":base,"count":count,"pre":hex::encode(pre.as_bytes()),"post":hex::encode(post.as_bytes()),
                          "execute_seconds":exe_secs,"prove_seconds":proof_secs,"receipt_bytes":proof_bytes,
                          "cycles":session.user_cycles,"paging_cycles":session.paging_cycles,"segments":session.segments.len()});
        fs::write(dir.join("step.json"),report.to_string())?;
        println!("{report}");
        io::stdout().flush()?;
        anchor=post;
    }
    Ok(())
}

fn main()->Result<()> {
    let args:Vec<String>=env::args().skip(1).collect();
    match args.as_slice() {
        [action,program,marker,po2,out] if action.starts_with("fork-") || action.starts_with("live-") || action.starts_with("view-") || action.starts_with("catalogue-") => {
            let (mode,task)=action.split_once('-').unwrap();
            let kind=match mode {"fork"=>1,"live"=>2,"view"=>3,"catalogue"=>4,_=>unreachable!()};
            let (skew,task)=task.strip_prefix("skew-").map_or((false,task),|s|(true,s));
            ensure!(matches!(task,"prove"|"execute"),"unknown prefix action");
            fork::run(program.as_ref(),marker.parse()?,po2.parse()?,out.as_ref(),task=="prove",kind,skew)
        },
        [action,program,out] if action=="execute" || action=="prove" || action=="prove-composite" => run(program.as_ref(),out.as_ref(),action),
        [action,initial,dirs @ ..] if action=="verify" && !dirs.is_empty() => {
            let hex_bytes:[u8;32]=hex::decode(initial)?.try_into().map_err(|_|anyhow::anyhow!("bad pinned image"))?;
            let mut anchor=Digest::from(hex_bytes);
            let mut size=0u64;
            for d in dirs {
                let dir=Path::new(d);
                let journal=fs::read(dir.join("journal"))?;
                ensure!(journal.len()==124 && &journal[..8]==b"CPSRC001" && u64::from_be_bytes(journal[40..48].try_into()?)==size,
                        "wrong or noncontiguous source statement");
                let n=u64::from_be_bytes(journal[48..56].try_into()?);
                ensure!(n>0 && read_hash(&dir.join("pre"))?==anchor,"wrong previous state");
                size=size.checked_add(n).context("size overflow")?;
                let post=read_hash(&dir.join("post"))?;
                verify(&receipt(&dir.join("source.receipt"))?,anchor,post,&journal)?;
                anchor=post;
            }
            println!("{}",json!({"covered":size,"post":hex::encode(anchor.as_bytes())}));
            Ok(())
        }
        _=>bail!("expected execute/prove PROGRAM OUT with one JSON pair of input and expected paths per line, or verify IMAGE STEP_DIR..."),
    }
}
