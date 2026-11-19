//! Reuse honest SystemSplit receipts. Every published result passes the standard Halted(0) verifier.
use anyhow::{ensure,Context,Result};
use risc0_binfmt::{ByteAddr,MemoryImage,ProgramBinary};
use risc0_circuit_rv32im::{execute::{CycleLimit,Executor,Segment as RawSegment,Syscall,SyscallContext},MAX_INSN_CYCLES,MAX_INSN_CYCLES_LOWER_PO2};
use risc0_zkvm::{compute_image_id,get_prover_server,sha::{Digest,Digestible,Impl,Sha256},ExecutorEnv,ExecutorImpl,
                 ExitCode,InnerReceipt,Output,ProverOpts,ProverServer,Receipt,ReceiptClaim,Segment,Session,SuccinctReceipt,SystemState,VerifierContext};
use serde::{Deserialize,Serialize};
use serde_json::json;
use std::{cell::Cell,fs,io::{self,BufRead,Write},path::{Path,PathBuf},rc::Rc,sync::Arc,time::Instant};

type Hash=[u8;32];
type Proof=Arc<SuccinctReceipt<ReceiptClaim>>;
type Forest=Vec<(u32,Proof)>;

fn sha(data:&[u8])->Hash {Impl::hash_bytes(data).as_bytes().try_into().unwrap()}

// The locked SDK's public serializable Segment wraps the executable segment and the final output.
// Only its recorded I/O is used to reconstruct a full image; both boundary digests are checked.
#[derive(Deserialize)]
struct Trace { _index:u32, inner:RawSegment, _output:Option<Output> }

struct Replay<'a> {
    trace:&'a RawSegment, reads:Cell<usize>, writes:Cell<usize>, pending:Cell<bool>
}

impl Syscall for Replay<'_> {
    fn host_read(&self,_:&mut impl SyscallContext,fd:u32,dst:&mut [u8])->Result<u32> {
        let i=self.reads.get();
        let data=self.trace.read_record.get(i).context("unrecorded host read")?;
        ensure!(data.len()==dst.len(),"recorded host read length");
        dst.copy_from_slice(data);
        self.reads.set(i+1);
        self.pending.set(fd!=0);
        Ok(data.len().try_into()?)
    }
    fn host_write(&self,_:&mut impl SyscallContext,_:u32,src:&[u8])->Result<u32> {
        let i=self.writes.get();
        let n=*self.trace.write_record.get(i).context("unrecorded host write")?;
        ensure!(n as usize<=src.len(),"recorded host write length");
        self.writes.set(i+1);
        Ok(n)
    }
}

fn replay(mut image:MemoryImage,segment:&Segment,pending:bool,po2:u32)->Result<(MemoryImage,bool)> {
    let record:Trace=bincode::deserialize(&bincode::serialize(segment)?)?;
    let raw=record.inner;
    ensure!(raw.claim.terminate_state.is_none() && raw.claim.pre_state==image.image_id(),"not the next ordinary split");
    let io=Replay{trace:&raw,reads:Cell::new(0),writes:Cell::new(0),pending:Cell::new(pending)};
    let reserve=if po2>=15 {MAX_INSN_CYCLES} else {MAX_INSN_CYCLES_LOWER_PO2};
    ensure!(raw.segment_threshold as usize+reserve==(1usize<<po2),"segment threshold mismatch");
    let result=Executor::new(image,&io,None,vec![],None)
        .run(po2 as usize,reserve,CycleLimit::Soft(u64::from(raw.suspend_cycle)),|_|Ok(()))?;
    ensure!(result.segments==1 && result.claim.post_state==raw.claim.post_state &&
            io.reads.get()==raw.read_record.len() && io.writes.get()==raw.write_record.len(),"failed to reconstruct system split");
    Ok((result.post_image,io.pending.get()))
}

#[derive(Clone,Serialize,Deserialize)]
struct Frame { body:Vec<u8>, padding:u32 }

#[derive(Serialize,Deserialize)]
struct Cache {
    version:u32, image_id:Digest, marker:u32, po2:u32, proved:bool, active:u32, published:u32,
    size:u64, policy:Hash, chain:Hash, image:MemoryImage, peaks:Forest, pending:Vec<Frame>,
}

fn running_journal(policy:&Hash,size:u64,epoch:u32,chain:&Hash)->Vec<u8> {
    let mut out=b"CPCARRY1".to_vec();
    out.extend_from_slice(policy);
    out.extend_from_slice(&size.to_be_bytes());
    out.extend_from_slice(&epoch.to_be_bytes());
    out.extend_from_slice(chain);
    out
}

fn tape(active:u32,frames:&[Frame])->Result<Vec<u8>> {
    ensure!(!frames.is_empty(),"missing new source frame");
    let mut data=Vec::new();
    if active>0 {data.push(1);}
    for (i,f) in frames.iter().enumerate() {
        data.extend_from_slice(&u32::try_from(f.body.len())?.to_be_bytes());
        data.extend_from_slice(&f.padding.to_be_bytes());
        data.extend_from_slice(&f.body);
        data.push(u8::from(i+1<frames.len()));
    }
    Ok(data)
}

struct Trial { session:Session, split:usize, active:u32, image:Option<MemoryImage> }

fn trial(cache:&Cache,epoch:u32,journal:&[u8])->Result<Trial> {
    let data=tape(cache.active,&cache.pending)?;
    let env=ExecutorEnv::builder().write_slice(&data).segment_limit_po2(cache.po2).build()?;
    let session=ExecutorImpl::new(env,cache.image.clone())?.run()?;
    ensure!(session.exit_code==ExitCode::Halted(0) && session.input==Digest::ZERO &&
            session.journal.as_ref().map(|j|j.bytes.as_slice())==Some(journal),"wrong standard halted source result");
    let mut best=Trial{session,split:0,active:cache.active,image:None};
    let mut state=cache.image.clone();
    let mut pending=false;
    for i in 0..best.session.segments.len()-1 {
        (state,pending)=replay(state,&best.session.segments[i].resolve()?,pending,cache.po2)?;
        let addr=ByteAddr(cache.marker);
        let active=state.get_page(addr.page_idx())?.load(addr.waddr());
        if !pending && active!=0 && cache.active<=active && active<=epoch {
            best.active=active;
            best.split=i+1;
            best.image=Some(state.clone());
        }
    }
    Ok(best)
}

fn append(forest:&mut Forest,mut next:Proof,server:&dyn ProverServer,joins:&mut usize)->Result<()> {
    let mut h=0;
    while forest.last().is_some_and(|p|p.0==h) {
        let (_,left)=forest.pop().unwrap();
        next=Arc::new(server.join(&left,&next)?);
        h+=1;
        *joins+=1;
    }
    forest.push((h,next));
    Ok(())
}

fn receipt_for(forest:&Forest,journal:Vec<u8>,server:&dyn ProverServer,joins:&mut usize)->Result<Receipt> {
    let mut entries=forest.iter().rev();
    let mut last=entries.next().context("empty published forest")?.1.clone();
    for (_,left) in entries {
        last=Arc::new(server.join(left,&last)?);
        *joins+=1;
    }
    Ok(Receipt::new(InnerReceipt::Succinct(last.as_ref().clone()),journal))
}

fn validate(cache:&mut Cache,ctx:&VerifierContext,dir:&Path)->Result<()> {
    ensure!((cache.version==1 || cache.version==2) && cache.active<=cache.published && cache.pending.len()==(cache.published-cache.active) as usize,
            "inconsistent saved source state");
    if cache.proved {
        let mut pre=cache.image_id;
        let mut height=None;
        for (h,p) in &cache.peaks {
            ensure!(*h<64 && height.is_none_or(|old|old>*h),"noncanonical saved peaks");
            p.verify_integrity_with_context(ctx)?;
            let claim=p.claim.as_value()?;
            ensure!(claim.pre.digest()==pre && claim.input.is_none() && claim.exit_code==ExitCode::SystemSplit &&
                    claim.output.is_none(),"disconnected saved prefix");
            pre=claim.post.digest();
            height=Some(*h);
        }
        ensure!(pre==SystemState{pc:0,merkle_root:cache.image.image_id()}.digest(),"unbound restored image");
        if cache.published>0 {
            let r=super::receipt(&dir.join(cache.published.to_string()).join("source.receipt"))?;
            ensure!(matches!(&r.inner,InnerReceipt::Succinct(_)),"unexpected cached publication receipt");
            r.verify(cache.image_id)?;
            if cache.version==1 {
                ensure!(r.journal.bytes==running_journal(&cache.policy,cache.size,cache.published,&cache.chain),"wrong prior source publication");
            } else {
                ensure!(sha(&r.journal.bytes)==cache.chain,"wrong prior integrated publication");
            }
        }
    }
    Ok(())
}

pub fn run(program:&Path,marker:u32,po2:u32,dir:&Path,prove:bool,integrated:bool)->Result<()> {
    ensure!((15..=20).contains(&po2) && marker%4==0,"invalid segment profile");
    fs::create_dir_all(dir)?;
    let writer_lock=fs::OpenOptions::new().read(true).write(true).create(true).truncate(false).open(dir.join("writer.lock"))?;
    writer_lock.lock()?;
    let binary=fs::read(program)?;
    let image_id=compute_image_id(&binary)?;
    let state_file=dir.join("snapshot.bin");
    let ctx=VerifierContext::default();
    let mut cache:Cache=if state_file.exists() {
        bincode::deserialize_from(std::io::BufReader::new(fs::File::open(&state_file)?))?
    } else {
        Cache{version:if integrated {2} else {1},image_id,po2,marker,proved:prove,active:0,published:0,size:0,chain:sha(b"CPCHAIN0"),
              policy:[0;32],image:ProgramBinary::decode(&binary)?.to_image()?,peaks:Vec::new(),pending:Vec::new()}
    };
    ensure!(cache.image_id==image_id && cache.proved==prove && cache.po2==po2 && cache.marker==marker &&
            (cache.version==2)==integrated,"different snapshot profile");
    validate(&mut cache,&ctx,dir)?;
    let server:Option<Rc<dyn ProverServer>>=if prove {Some(get_prover_server(&ProverOpts::succinct())?)} else {None};
    for line in io::stdin().lock().lines() {
        let paths:Vec<PathBuf>=serde_json::from_str(&line?)?;
        ensure!(paths.len()==if integrated{3}else{2},"unexpected publication input count");
        let public=fs::read(&paths[1])?;
        ensure!(public.len()==124 && &public[..8]==b"CPSRC001","invalid manifest journal");
        let policy:Hash=public[8..40].try_into()?;
        let base=u64::from_be_bytes(public[40..48].try_into()?);
        let count=u64::from_be_bytes(public[48..56].try_into()?);
        ensure!(count>0 && base==cache.size && (cache.published==0 || cache.policy==policy),"wrong previous public endpoint");
        let epoch=cache.published.checked_add(1).context("epoch overflow")?;
        let size=base.checked_add(count).context("raw size overflow")?;
        let mut message=b"CPCHAIN1".to_vec();
        message.extend_from_slice(&cache.chain);
        message.extend_from_slice(&public);
        let (journal,chain)=if integrated {
            let wanted=fs::read(&paths[2])?;
            ensure!(wanted.len()>=117 && wanted[8..40]==policy && wanted[41..49]==size.to_be_bytes(),"wrong requested integrated endpoint");
            if &wanted[..8]==b"CPLIVE01" {
                ensure!(wanted.len()==117 && wanted[113..117]==epoch.to_be_bytes(),"invalid directory result width or epoch");
            } else {
                ensure!(&wanted[..8]==b"MSQLIVE1" && wanted[40]==2 && wanted[81..85]==epoch.to_be_bytes(),"invalid reference result");
            }
            let fingerprint=sha(&wanted);
            (wanted,fingerprint)
        } else {
            let chain=sha(&message);
            (running_journal(&policy,size,epoch,&chain),chain)
        };
        cache.pending.push(Frame{body:fs::read(&paths[0])?,padding:0});
        let start=Instant::now();
        let mut t=trial(&cache,epoch,&journal)?;
        let mut discarded_cycles=0;
        if t.session.segments.len()-t.split>2 {
            discarded_cycles=t.session.user_cycles;
            cache.pending.last_mut().unwrap().padding=1<<po2;
            t=trial(&cache,epoch,&journal)?;
            ensure!(t.active==epoch && t.session.segments.len()-t.split<=2,"unable to create a reusable checkpoint fence");
        }
        let execution_seconds=start.elapsed().as_secs_f64();
        let reused:u64=cache.peaks.iter().map(|p|1u64<<p.0).sum();
        let mut next_peaks=None;
        let mut joins=0;
        let out=dir.join(epoch.to_string());
        fs::create_dir_all(&out)?;
        let mut proof_seconds=None;
        let mut proof_bytes=None;
        if let Some(server)=&server {
            let start=Instant::now();
            let mut forest=cache.peaks.clone();
            for (i,s) in t.session.segments.iter().enumerate() {
                let sr=server.prove_segment(&ctx,&s.resolve()?)?;
                let lifted=Arc::new(server.lift(&sr)?);
                append(&mut forest,lifted,server.as_ref(),&mut joins)?;
                if i+1==t.split {next_peaks=Some(forest.clone());}
            }
            let published=receipt_for(&forest,journal.clone(),server.as_ref(),&mut joins)?;
            published.verify(image_id)?;
            proof_seconds=Some(start.elapsed().as_secs_f64());
            let bytes=bincode::serialize(&published)?;
            proof_bytes=Some(bytes.len());
            fs::write(out.join("source.partial"),bytes)?;
            fs::rename(out.join("source.partial"),out.join("source.receipt"))?;
        }
        fs::write(out.join("journal"),&journal)?;
        let stored_padding=cache.pending.last().unwrap().padding;
        let old_active=cache.active;
        if let Some(state)=t.image {
            cache.pending.drain(..usize::try_from(t.active-cache.active)?);
            cache.active=t.active;
            cache.image=state;
            if prove {cache.peaks=next_peaks.context("missing proved continuation")?;}
        }
        cache.published=epoch; cache.size=size; cache.policy=policy; cache.chain=chain;
        let save=Instant::now();
        let partial=dir.join("snapshot.next");
        {
            let mut writer=std::io::BufWriter::new(fs::File::create(&partial)?);
            bincode::serialize_into(&mut writer,&cache)?;
            writer.flush()?;
        }
        let report=json!({"epoch":epoch,"base":base,"count":count,"old_active":old_active,"active":cache.active,
             "cycles":t.session.user_cycles,"paging_cycles":t.session.paging_cycles,"new_segments":t.session.segments.len(),
             "retained_new_segments":t.split,"previous_proved_segments":reused,"padding":stored_padding,"joins":joins,
             "segment_po2":t.session.segments.iter().map(|s|s.resolve().map(|v|v.po2())).collect::<Result<Vec<_>>>()?,
             "discarded_trial_cycles":discarded_cycles,"execute_and_replay_seconds":execution_seconds,"prove_seconds":proof_seconds,
             "receipt_bytes":proof_bytes,"snapshot_bytes":fs::metadata(&partial)?.len(),"snapshot_save_seconds":save.elapsed().as_secs_f64()});
        fs::write(out.join("step.json"),report.to_string())?;
        fs::rename(partial,&state_file)?;
        println!("{report}");io::stdout().flush()?;
    }
    Ok(())
}
