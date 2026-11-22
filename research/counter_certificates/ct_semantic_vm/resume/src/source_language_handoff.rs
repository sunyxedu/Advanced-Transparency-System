//! Observe an authenticated original wasm2c module exactly when its guest requests the last halt/continue byte.
use super::*;
use std::sync::Mutex;
use risc0_zkvm::NullSegmentRef;
use risc0_zkvm_platform::syscall::{nr::SYS_READ,reg_abi::{REG_A3,REG_A4}};

#[derive(Copy,Clone)]
struct Layout { module:u32, memory:u32, table:u32, entries:u32, fds:u32, input:u32, initialized:u32, marker:u32 }

fn layout(image:Digest) -> Result<Layout> {
    let spec = match hex::encode(image.as_bytes()).as_str() {
        "82be2018aaf1d2bd60d64828f40db316c468faa4387a16873c0fd46d03ba4656" =>
            Layout{module:0x45ac008,memory:0x5ac000,table:0x45ac080,entries:5793,fds:0x5aa3a8,input:0x5aa3b0,initialized:0x5aa3ac,marker:0x45ac000},
        "27d4e061bbe4920495b049ddb10d88eeb57de6d5d6da8248d9473e536af22749" =>
            Layout{module:0x464e008,memory:0x64e000,table:0x464e080,entries:5932,fds:0x64c578,input:0x64c580,initialized:0x64c57c,marker:0x464e000},
        _ => anyhow::bail!("unregistered original language-state layout"),
    };
    Ok(spec)
}

struct Boundary { bytes:Vec<u8>, globals:Vec<u64>, ptr:u32, fds:u32, pc:u32 }

fn capture(ctx:&mut impl SyscallContext,map:Layout)->Result<Boundary> {
    let get=|ctx:&mut _,a:u32| -> Result<u32> {
        let raw=SyscallContext::peek_page(ctx,a/1024)?;
        Ok(u32::from_le_bytes(raw[(a%1024) as usize..(a%1024) as usize+4].try_into()?))
    };
    let word=|ctx:&mut _,i:u32|get(ctx,map.module+i);
    let long=|ctx:&mut _,i:u32|->Result<u64>{Ok(u64::from(word(ctx,i)?)|(u64::from(word(ctx,i+4)?)<<32))};
    let pages=long(ctx,72)?;let size=long(ctx,88)?;
    ensure!(get(ctx,map.marker)?==0 && get(ctx,map.initialized)?==1 && word(ctx,64)?==map.memory
            && pages>0 && pages<=1024 && size==pages*65536 && long(ctx,80)?==1024 && word(ctx,96)?&255==0,
            "original module is not at a supported quiescent source frame boundary");
    ensure!(word(ctx,104)?==map.table && word(ctx,112)?==map.entries,"incorrect fixed wasm2c function table");
    let ptr=get(ctx,map.input)?;let fds=get(ctx,map.fds)?;
    ensure!(ptr!=0 && u64::from(ptr)+(4<<20)<=size && fds==7,"unsupported original WASI or input state");
    let mut globals=vec![u64::from(word(ctx,4)?)];
    for offset in (8..=48).step_by(8){globals.push(long(ctx,offset)?);}
    globals.push(u64::from(word(ctx,56)?));
    let mut bytes=Vec::with_capacity(size as usize);
    for page in 0..u32::try_from(size/1024)? {
        bytes.extend_from_slice(&ctx.peek_page(map.memory/1024+page)?);
    }
    Ok(Boundary{bytes,globals,ptr,fds,pc:ctx.get_pc()})
}

struct Hook<'a> { io:Replay<'a>, layout:Layout, boundary:&'a Mutex<Option<Boundary>>, input:&'a Mutex<Vec<u8>> }

impl Syscall for Hook<'_> {
    fn host_read(&self,ctx:&mut impl SyscallContext,fd:u32,out:&mut[u8])->Result<u32>{
        let n=self.io.host_read(ctx,fd,out)?;
        if fd!=0 {
            let want=SYS_READ.as_str().as_bytes();
            let mut word=Vec::new();
            for b in 0..=want.len(){
                let at=fd.checked_add(u32::try_from(b)?).context("original syscall address overflow")?;
                let page=ctx.peek_page(at/1024)?;word.push(page[(at%1024) as usize]);if word.last()==Some(&0){break;}
            }
            if word.len()==want.len()+1 && &word[..want.len()]==want && word[want.len()]==0 && ctx.peek_register(REG_A3)?==0 {
                ensure!(ctx.peek_register(REG_A4)?==1 && self.boundary.lock().unwrap().is_none(),
                        "unexpected original stdin operation at the loaded frame boundary");
                self.input.lock().unwrap().push(0);
                *self.boundary.lock().unwrap()=Some(capture(ctx,self.layout)?);
            }
        }
        Ok(n)
    }
    fn host_write(&self,ctx:&mut impl SyscallContext,fd:u32,b:&[u8])->Result<u32>{self.io.host_write(ctx,fd,b)}
}

pub fn extract(program:&Path,pinned:Digest,dir:&Path,out:&Path,forest:bool,sparse:bool,endorser:Option<Digest>)->Result<()> {
    let spec=layout(pinned)?;let start=Instant::now();
    let (memory,root)=hybrid::checked_seed(program,pinned,dir,!forest,sparse,endorser)?;
    let seed_seconds=start.elapsed().as_secs_f64();
    let env=ExecutorEnv::builder().write_slice(&[0u8]).segment_limit_po2(19).session_limit(Some(32<<19)).build()?;
    let mut used=std::collections::BTreeSet::new();
    let mut image=Some(memory.clone());let boundary=Mutex::new(None);let private=Mutex::new(Vec::new());
    let session=ExecutorImpl::new(env,memory)?.run_with_callback(|segment|{
        let trace:Trace=bincode::deserialize(&bincode::serialize(&segment)?)?;let raw=trace.inner;
        used.extend(raw.partial_image.get_page_indexes());
        let mut pre=image.take().context("missing original machine")?;
        ensure!(pre.image_id()==raw.claim.pre_state,"changed entering original RISC-V memory");
        let io=Hook{io:Replay{trace:&raw,reads:Cell::new(0),writes:Cell::new(0),pending:Cell::new(false)},
                    layout:spec,boundary:&boundary,input:&private};
        let result=Executor::new(pre,&io,None,vec![],None).run(19,MAX_INSN_CYCLES,
                               CycleLimit::Soft(u64::from(raw.suspend_cycle)),|_|Ok(()))?;
        ensure!(result.segments==1 && result.claim==raw.claim
                && io.io.reads.get()==raw.read_record.len() && io.io.writes.get()==raw.write_record.len(),
                "instrumented original segment differs from unmodified native execution");
        image=Some(result.post_image);
        Ok(Box::new(NullSegmentRef))
    })?;
    ensure!(session.input==Digest::ZERO && session.exit_code==ExitCode::Halted(0) && private.into_inner().unwrap()==[0u8],
            "source did not finish its original release");
    let journal=session.journal.context("missing original halt journal")?.bytes;
    ensure!(journal.len()==84 && &journal[..8]==b"CPCARRY1","wrong actual original source");
    let b=boundary.into_inner().unwrap().context("no original semantic decision read")?;
    for addr in [spec.module,spec.marker,spec.fds,spec.input,spec.initialized]{used.insert(addr/1024);}
    used.extend(spec.memory/1024..spec.memory/1024+u32::try_from(b.bytes.len()/1024)?);
    fs::create_dir_all(out)?;fs::write(out.join("needed-pages.json"),serde_json::to_vec(&used)?)?;
    fs::write(out.join("linear.memory"),&b.bytes)?;
    fs::write(out.join("original.journal"),&journal)?;
    let report=json!({"program":hex::encode(pinned.as_bytes()),"native_split_merkle":hex::encode(root.as_bytes()),
       "original_journal":hex::encode(&journal),"linear_bytes":b.bytes.len(),"linear_sha256":hex::encode(sha(&b.bytes)),
       "globals":b.globals,"ptr":b.ptr,"fds":b.fds,"decision_pc":b.pc,"remaining_segments":session.segments.len(),
       "witness_check_seconds":seed_seconds,"total_seconds":start.elapsed().as_secs_f64()});
    fs::write(out.join("state.json"),serde_json::to_vec(&report)?)?;println!("{report}");
    Ok(())
}


pub fn wrap_split(program:Digest,raw:&Path,out:&Path)->Result<()> {
    let proof:Proof=extension::loaded(raw)?;
    let post=certify_split(&proof,&VerifierContext::default(),program)?;
    let envelope=Receipt::new(InnerReceipt::Succinct(proof.as_ref().clone()),Vec::new());
    fs::write(out,bincode::serialize(&envelope)?)?;println!("{}",hex::encode(post.as_bytes()));
    Ok(())
}
