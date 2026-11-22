//! Separate the exact original executor from independent transparent segment proving.
use super::*;
use bincode::Options;
use risc0_zkvm::{MaybePruned,SegmentReceipt};

pub(super) fn loaded<T:serde::de::DeserializeOwned>(p:&Path)->Result<T> {
    let f=fs::File::open(p)?;
    let n=f.metadata()?.len();
    let mut reader=std::io::BufReader::new(f);
    let value=bincode::DefaultOptions::new().with_fixint_encoding().with_limit(n)
        .reject_trailing_bytes().deserialize_from(&mut reader)?;
    ensure!(reader.fill_buf()?.is_empty(),"trailing native artifact bytes");
    Ok(value)
}

pub(super) fn write<T:Serialize>(p:&Path,value:&T)->Result<()> {
    let temp=p.with_extension("incomplete");
    let mut out=std::io::BufWriter::new(fs::File::create(&temp)?);
    bincode::serialize_into(&mut out,value)?;
    out.flush()?;
    drop(out);
    fs::rename(temp,p)?;
    Ok(())
}

pub(super) fn seed(program:&Path,marker:u32,po2:u32,dir:&Path)->Result<Cache> {
    let binary=fs::read(program)?;
    let mut state:Cache=loaded(&dir.join("snapshot.bin"))?;
    ensure!(state.proved && state.version==1 && !state.peaks.is_empty() && state.image_id==compute_image_id(&binary)?
            && state.po2==po2 && state.marker==marker,
            "different or uncertified original physical continuation");
    validate(&mut state,None,&VerifierContext::default(),dir)?;
    Ok(state)
}

#[derive(Serialize,Deserialize)]
struct Plan {
    old_size:u64, size:u64, epoch:u32, parts:usize, retain:usize, old_image:Digest, new_image:Option<Digest>,
    source:Hash, segments:Vec<Hash>, journal:Vec<u8>,
}

pub fn plan(program:&Path,marker:u32,po2:u32,dir:&Path,body:&Path,manifest:&Path,dest:&Path,export:bool)->Result<()> {
    fs::create_dir_all(dest)?;
    ensure!(!export || !dest.join("plan.bin").exists(),"captured plan already exists");
    let start=Instant::now();
    let mut cache=seed(program,marker,po2,dir)?;
    let restore=start.elapsed().as_secs_f64();
    let old_image=cache.image.image_id();
    let reused=cache.peaks.iter().map(|(h,_)|1u64<<h).sum::<u64>();
    let public=fs::read(manifest)?;
    ensure!(public.len()==124 && &public[..8]==b"CPSRC001" && public[8..40]==cache.policy
            && u64::from_be_bytes(public[40..48].try_into()?)==cache.size,"disconnected source extension");
    let count=u64::from_be_bytes(public[48..56].try_into()?);
    ensure!(count>0,"empty original extension");
    let old=cache.size;
    let size=old.checked_add(count).context("size overflow")?;
    let epoch=cache.published.checked_add(1).context("epoch overflow")?;
    let chain=sha(&[b"CPCHAIN1".as_slice(),&cache.chain,&public].concat());
    let journal=running_journal(&cache.policy,size,epoch,&chain);
    let private=fs::read(body)?;
    cache.pending.push(Frame{body:private,padding:0});
    let start=Instant::now();
    let mut t=trial(&cache,epoch,&journal)?;
    let mut discarded=0;
    if t.session.segments.len()-t.split>2 {
        discarded=t.session.user_cycles;
        cache.pending.last_mut().unwrap().padding=1<<po2;
        t=trial(&cache,epoch,&journal)?;
        ensure!(t.active==epoch && t.session.segments.len()-t.split<=2,"missing reusable stock split");
    }
    let execution_seconds=start.elapsed().as_secs_f64();
    let parts=t.session.segments.len();
    let mut hashes=Vec::new();
    let mut powers=Vec::new();
    let mut part_bytes=0u64;
    for (i,s) in t.session.segments.iter().enumerate() {
        let segment=s.resolve()?;
        powers.push(segment.po2());
        if export {
            let bytes=bincode::serialize(&segment)?;
            hashes.push(sha(&bytes));
            part_bytes+=bytes.len() as u64;
            fs::write(dest.join(format!("{i:05}.segment")),bytes)?;
        }
    }
    let padding=cache.pending.last().unwrap().padding;
    let old_active=cache.active;
    let next=if let Some(mut image)=t.image {
        let digest=image.image_id();
        cache.pending.drain(..(t.active-cache.active) as usize);
        cache.active=t.active;
        cache.image=image;
        Some(digest)
    } else {None};
    if export {
        cache.published=epoch;cache.size=size;cache.chain=chain;
        write(&dest.join("staged-state.bin"),&cache)?;
        write(&dest.join("plan.bin"),&Plan{old_size:old,size,epoch,parts,retain:t.split,old_image,new_image:next,
              source:sha(&public),segments:hashes,journal:journal.clone()})?;
    }
    println!("{}",json!({"old":old,"new":size,"epoch":epoch,"old_active":old_active,"next_active":cache.active,
        "old_forest_roots":cache.peaks.len(),"certified_prior_segments":reused,"source_image":hex::encode(cache.image_id.as_bytes()),
        "entering_physical_root":hex::encode(old_image.as_bytes()),"reusable_post_root":next.map(|d|hex::encode(d.as_bytes())),
        "restore_verify_seconds":restore,"execute_and_replay_seconds":execution_seconds,"cycles":t.session.user_cycles,
        "paging_cycles":t.session.paging_cycles,"discarded_trial_cycles":discarded,"padding":padding,"segments":parts,
        "retained":t.split,"segment_po2":powers,"exported_segment_bytes":part_bytes,"journal":hex::encode(journal)}));
    Ok(())
}

pub fn worker(dest:&Path,indices:&[usize])->Result<()> {
    let plan:Plan=loaded(&dest.join("plan.bin"))?;
    let ctx=VerifierContext::default();
    let server=get_prover_server(&ProverOpts::succinct())?;
    for &i in indices {
        ensure!(i<plan.parts,"unknown segment");
        let file=dest.join(format!("{i:05}.lifted"));
        let lockfile=fs::OpenOptions::new().read(true).write(true).create(true).truncate(false)
            .open(dest.join(format!("{i:05}.lock")))?;
        lockfile.lock()?;
        let bytes=fs::read(dest.join(format!("{i:05}.segment")))?;
        ensure!(sha(&bytes)==plan.segments[i],"changed executable segment");
        let geom:Segment=bincode::DefaultOptions::new().with_fixint_encoding().with_limit(bytes.len() as u64)
            .reject_trailing_bytes().deserialize(&bytes)?;
        let trace:Trace=bincode::deserialize(&bytes)?;
        let raw=trace.inner.claim;
        let exit=match raw.terminate_state {
            None=>ExitCode::SystemSplit,Some(t)=>ExitCode::from_pair(t.a0.into(),t.a1.into())?,
        };
        let desired=ReceiptClaim {
            pre:MaybePruned::Value(SystemState{pc:0,merkle_root:raw.pre_state}),
            post:MaybePruned::Value(SystemState{pc:0,merkle_root:if matches!(exit,ExitCode::Halted(_)){Digest::ZERO}else{raw.post_state}}),
            input:MaybePruned::Pruned(raw.input),output:trace._output.into(),exit_code:exit,
        }.digest();
        if file.exists() {
            let part:SuccinctReceipt<ReceiptClaim>=loaded(&file)?;
            part.verify_integrity_with_context(&ctx)?;
            ensure!(part.claim.digest()==desired,"cached lifted result is for another original segment");
            println!("{}",json!({"index":i,"reuse":true}));io::stdout().flush()?;
            continue;
        }
        let start=Instant::now();
        let sr:SegmentReceipt=server.prove_segment(&ctx,&geom)?;
        sr.verify_integrity_with_context(&ctx)?;
        let sealed=start.elapsed().as_secs_f64();
        let lifted=server.lift(&sr)?;
        lifted.verify_integrity_with_context(&ctx)?;
        ensure!(lifted.claim.digest()==desired && sr.claim.digest()==desired,"stock lift differs from the recorded native claim");
        let seconds=start.elapsed().as_secs_f64();
        write(&file,&lifted)?;
        println!("{}",json!({"index":i,"po2":geom.po2(),"prove_segment_seconds":sealed,"prove_and_lift_seconds":seconds,
            "claim":hex::encode(sr.claim.digest().as_bytes()),"lifted_bytes":fs::metadata(file)?.len()}));
        io::stdout().flush()?;
    }
    Ok(())
}

fn node_file(dest:&Path,i:usize,width:usize)->PathBuf {
    if width==1 {dest.join(format!("{i:05}.lifted"))} else {dest.join(format!("range-{i}-{width}.lifted"))}
}

pub fn range_join(dest:&Path,i:usize,width:usize)->Result<()> {
    let p:Plan=loaded(&dest.join("plan.bin"))?;
    let state:Cache=loaded(&dest.join("staged-state.bin"))?;
    let from=state.peaks.iter().map(|(h,_)|1usize<<h).sum::<usize>();
    let end=i.checked_add(width).context("range overflow")?;
    ensure!(width>=2 && width.is_power_of_two() && (from+i)%width==0 && end<=p.parts
            && (end<=p.retain || i>=p.retain),"range crosses a protected snapshot fence");
    let target=node_file(dest,i,width);
    let lock=fs::OpenOptions::new().read(true).write(true).create(true).truncate(false)
        .open(dest.join(format!("range-{i}-{width}.lock")))?;
    lock.lock()?;
    let ctx=VerifierContext::default();
    if target.exists() {
        let v:Proof=loaded(&target)?;
        v.verify_integrity_with_context(&ctx)?;
        println!("{}",json!({"start":i,"width":width,"reused":true}));
        return Ok(());
    }
    let left:Proof=loaded(&node_file(dest,i,width/2))?;
    let right:Proof=loaded(&node_file(dest,i+width/2,width/2))?;
    left.verify_integrity_with_context(&ctx)?;
    right.verify_integrity_with_context(&ctx)?;
    let then=Instant::now();
    let combined=get_prover_server(&ProverOpts::succinct())?.join(&left,&right)?;
    combined.verify_integrity_with_context(&ctx)?;
    write(&target,&combined)?;
    println!("{}",json!({"start":i,"width":width,"join_seconds":then.elapsed().as_secs_f64(),
                         "claim":hex::encode(combined.claim.digest().as_bytes())}));
    Ok(())
}

pub fn finish(program:&Path,marker:u32,po2:u32,old_dir:&Path,parts:&Path,dest:&Path)->Result<()> {
    ensure!(old_dir!=dest && !dest.exists(),"refusing to replace an existing publication directory");
    let stage=dest.with_extension(format!("pending-{}",std::process::id()));
    fs::create_dir(&stage)?;
    let first=Instant::now();
    let mut old=seed(program,marker,po2,old_dir)?;
    let plan:Plan=loaded(&parts.join("plan.bin"))?;
    let mut state:Cache=loaded(&parts.join("staged-state.bin"))?;
    ensure!(old.size==plan.old_size && old.image.image_id()==plan.old_image && state.size==plan.size
            && old.image_id==state.image_id && state.po2==po2 && state.marker==marker && state.proved
            && state.published==plan.epoch && plan.retain<=plan.parts
            && state.image.image_id()==plan.new_image.unwrap_or(plan.old_image)
            && running_journal(&state.policy,state.size,state.published,&state.chain)==plan.journal,"unrelated original plan");
    let ctx=VerifierContext::default();
    let server=get_prover_server(&ProverOpts::succinct())?;
    let mut tree=old.peaks.clone();
    let mut held=tree.clone();
    let mut joins=0;
    let mut assembled=0;
    let from=old.peaks.iter().map(|(h,_)|1usize<<h).sum::<usize>();
    let mut i=0usize;
    while i<plan.parts {
        let end=if i<plan.retain {plan.retain}else{plan.parts};
        let mut width=1usize<<(end-i).ilog2().min((from+i).trailing_zeros());
        while width>1 && !node_file(parts,i,width).exists(){width/=2;}
        let mut value:Proof=loaded(&node_file(parts,i,width))?;
        value.verify_integrity_with_context(&ctx)?;
        assembled+=width-1;
        let mut h=width.ilog2();
        while tree.last().is_some_and(|v|v.0==h) {
            value=Arc::new(server.join(&tree.pop().unwrap().1,&value)?);
            joins+=1;
            h+=1;
        }
        ensure!(tree.last().is_none_or(|v|v.0>h),"inconsistent sealed range count");
        tree.push((h,value));
        i+=width;
        if i==plan.retain {held=tree.clone();}
    }
    let complete=fold_proofs(&tree,server.as_ref(),&mut joins)?;
    let full=Receipt::new(InnerReceipt::Succinct(complete.as_ref().clone()),plan.journal.clone());
    full.verify(old.image_id)?;
    ensure!(assembled+joins==old.peaks.len()+plan.parts-1,"duplicate or unpriced native join");
    let published=stage.join(plan.epoch.to_string());
    fs::create_dir_all(&published)?;
    write(&published.join("source.receipt"),&full)?;
    fs::write(published.join("journal"),&plan.journal)?;
    state.peaks=held;
    validate(&mut state,None,&ctx,&stage)?;
    write(&stage.join("snapshot.bin"),&state)?;
    let encoded=fs::metadata(published.join("source.receipt"))?.len();
    fs::rename(&stage,dest)?;
    println!("{}",json!({"old":old.size,"size":state.size,"epoch":plan.epoch,"parts":plan.parts,"joins":joins,
        "prejoined_hash_proofs":assembled,"total_new_joins":joins+assembled,
        "old_proof_roots":old.peaks.len(),"retained":plan.retain,"reusable_post_root":hex::encode(state.image.image_id().as_bytes()),
        "join_and_verify_seconds":first.elapsed().as_secs_f64(),"stock_receipt_bytes":encoded}));
    Ok(())
}
