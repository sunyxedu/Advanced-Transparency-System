//! Observe an authenticated original wasm2c module exactly when its guest requests the last halt/continue byte.
use super::*;
use std::sync::Mutex;
use risc0_zkvm::NullSegmentRef;
use risc0_zkvm_platform::syscall::{nr::{SYS_GETENV,SYS_READ,SYS_WRITE},reg_abi::{REG_A3,REG_A4,REG_A5}};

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

struct Accessible {
    hidden:Vec<(u32,u32)>,
    used:Mutex<std::collections::BTreeSet<u32>>,
}

impl Accessible {
    fn pages(&self,start:u32,stop:u32)->Result<()> {
        if start==stop{return Ok(());}
        ensure!(start<stop && stop<=1<<22,"invalid native page span");
        let i=self.hidden.partition_point(|v|v.1<=start);
        ensure!(self.hidden.get(i).is_none_or(|v|v.0>=stop),"required native page range {start}..{stop} is opaque");
        self.used.lock().unwrap().extend(start..stop);
        Ok(())
    }
    fn bytes(&self,addr:u32,len:u64)->Result<()> {
        if len==0{return Ok(());}
        let stop=u64::from(addr).checked_add(len).context("native address overflow")?;
        ensure!(stop<=1u64<<32,"native host read exceeds the address space");
        self.pages(addr/1024,stop.div_ceil(1024) as u32)
    }
}

fn capture(ctx:&mut impl SyscallContext,map:Layout,accessible:&Accessible)->Result<Boundary> {
    let get=|ctx:&mut _,a:u32| -> Result<u32> {
        accessible.bytes(a,4)?;let raw=SyscallContext::peek_page(ctx,a/1024)?;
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
    accessible.bytes(map.memory,size)?;
    let mut bytes=Vec::with_capacity(size as usize);
    for page in 0..u32::try_from(size/1024)? {
        bytes.extend_from_slice(&ctx.peek_page(map.memory/1024+page)?);
    }
    Ok(Boundary{bytes,globals,ptr,fds,pc:ctx.get_pc()})
}

struct Hook<'a> { io:Replay<'a>, layout:Layout, boundary:&'a Mutex<Option<Boundary>>, input:&'a Mutex<Vec<u8>>, accessible:&'a Accessible,returning:&'a Mutex<Option<(u32,u32)>> }

impl Syscall for Hook<'_> {
    fn host_read(&self,ctx:&mut impl SyscallContext,fd:u32,out:&mut[u8])->Result<u32>{
        let n=self.io.host_read(ctx,fd,out)?;
        if fd==0 {
            let (a0,a1)=(*self.returning.lock().unwrap()).context("native split enters with a pending or unbound host result")?;
            ensure!(n==8 && out==[a0.to_le_bytes(),a1.to_le_bytes()].concat(),"incorrect native host result");
            if a0==1 && a1==0 && self.input.lock().unwrap().as_slice()==[0]{self.input.lock().unwrap().push(1);}
        } else {
            let read=SYS_READ.as_str().as_bytes();let write=SYS_WRITE.as_str().as_bytes();let getenv=SYS_GETENV.as_str().as_bytes();
            let mut name=Vec::new();
            for offset in 0..=read.len().max(write.len()).max(getenv.len()) {
                let at=fd.checked_add(u32::try_from(offset)?).context("original syscall name overflow")?;
                self.accessible.bytes(at,1)?;let page=ctx.peek_page(at/1024)?;let ch=page[(at%1024) as usize];
                if ch==0{break;}name.push(ch);
            }
            let result=if name==read {
                ensure!(ctx.peek_register(REG_A3)?==0 && ctx.peek_register(REG_A4)?==1 && out.is_empty() && self.boundary.lock().unwrap().is_none(),
                        "unexpected original stdin operation at the loaded frame boundary");
                self.input.lock().unwrap().push(0);
                *self.boundary.lock().unwrap()=Some(capture(ctx,self.layout,self.accessible)?);
                (1,0)
            } else if name==write {
                ensure!((1..=3).contains(&ctx.peek_register(REG_A3)?) && out.is_empty(),"unsupported original fd write");
                self.accessible.bytes(ctx.peek_register(REG_A4)?,u64::from(ctx.peek_register(REG_A5)?))?;
                (0,0)
            } else if name==getenv {
                self.accessible.bytes(ctx.peek_register(REG_A3)?,u64::from(ctx.peek_register(REG_A4)?))?;
                ensure!(out.iter().all(|x|*x==0),"unexpected original environment contents");
                (u32::MAX,0)
            } else {anyhow::bail!("unsupported original host effect during the final decision: {}",String::from_utf8_lossy(&name));};
            *self.returning.lock().unwrap()=Some(result);
        }
        Ok(n)
    }
    fn host_write(&self,ctx:&mut impl SyscallContext,fd:u32,b:&[u8])->Result<u32>{
        let n=self.io.host_write(ctx,fd,b)?;ensure!(n as usize==b.len(),"incomplete public native debug write");Ok(n)
    }
}

pub fn extract(program:&Path,pinned:Digest,dir:&Path,out:&Path,forest:bool,sparse:bool,endorser:Option<Digest>)->Result<()> {
    let spec=layout(pinned)?;let start=Instant::now();
    let (memory,root,hidden)=hybrid::checked_seed(program,pinned,dir,!forest,sparse,endorser)?;
    let seed_seconds=start.elapsed().as_secs_f64();
    let env=ExecutorEnv::builder().write_slice(&[0u8]).segment_limit_po2(19).session_limit(Some(32<<19)).build()?;
    let accessible=Accessible{hidden,used:Mutex::new(std::collections::BTreeSet::new())};
    // The stock SDK peeks register, suspend, and other system words outside ordinary instruction loads.
    accessible.pages(0xffff_0000/1024,1<<22)?;
    let mut image=Some(memory.clone());let boundary=Mutex::new(None);let private=Mutex::new(Vec::new());let returning=Mutex::new(None);
    let session=ExecutorImpl::new(env,memory)?.run_with_callback(|segment|{
        let trace:Trace=bincode::deserialize(&bincode::serialize(&segment)?)?;let raw=trace.inner;
        for i in raw.partial_image.get_page_indexes(){accessible.pages(i,i+1)?;}
        let mut pre=image.take().context("missing original machine")?;
        ensure!(pre.image_id()==raw.claim.pre_state,"changed entering original RISC-V memory");
        let io=Hook{io:Replay{trace:&raw,reads:Cell::new(0),writes:Cell::new(0),pending:Cell::new(false)},
                    layout:spec,boundary:&boundary,input:&private,accessible:&accessible,returning:&returning};
        let result=Executor::new(pre,&io,None,vec![],None).run(19,MAX_INSN_CYCLES,
                               CycleLimit::Soft(u64::from(raw.suspend_cycle)),|_|Ok(()))?;
        ensure!(result.segments==1 && result.claim==raw.claim
                && io.io.reads.get()==raw.read_record.len() && io.io.writes.get()==raw.write_record.len(),
                "instrumented original segment differs from unmodified native execution");
        image=Some(result.post_image);
        Ok(Box::new(NullSegmentRef))
    })?;
    ensure!(session.input==Digest::ZERO && session.exit_code==ExitCode::Halted(0) && private.into_inner().unwrap()==[0u8,1],
            "source did not finish its original release");
    let journal=session.journal.context("missing original halt journal")?.bytes;
    ensure!(journal.len()==84 && &journal[..8]==b"CPCARRY1","wrong actual original source");
    let b=boundary.into_inner().unwrap().context("no original semantic decision read")?;
    let used=accessible.used.into_inner().unwrap();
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
