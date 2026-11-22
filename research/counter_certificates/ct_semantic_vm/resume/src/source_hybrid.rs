//! A cold public verifier resumes the actual proved original RV32 machine and runs its remaining instructions.
use super::*;
use super::extension::{loaded,seed,write};
use risc0_binfmt::{Page,WordAddr};
use risc0_zkvm::NullSegmentRef;
use std::collections::BTreeSet;
#[allow(dead_code)]
#[path="vm_pages.rs"]
mod pages;
#[path="source_image_subset.rs"]
pub mod subset;

#[derive(Serialize,Deserialize)]
enum PageBody { Zero, Installed, Literal(Page) }

#[derive(Serialize,Deserialize)]
struct Opening { merkle:Digest, pages:Vec<(u32,PageBody)>,siblings:Vec<Digest> }

#[derive(Clone,Serialize,Deserialize)]
enum Patch { Clear, Words(Vec<(u8,u32)>), Full(Page) }

#[derive(Serialize,Deserialize)]
struct Delta { merkle:Digest, changed:Vec<(u32,Patch)> }

fn page_change(initial:Page,op:Patch)->Result<Page> {
    let next=match op {
            Patch::Clear=>Page::default(),
            Patch::Full(p)=>{
            ensure!(p.data().len()==risc0_circuit_rv32im::execute::PAGE_BYTES,"bad literal page");
                p
            }
            Patch::Words(words)=>{
            ensure!(!words.is_empty() && words.len()<=256 && words.windows(2).all(|p|p[0].0<p[1].0),"invalid word patch");
                let mut p=initial.clone();
                for (word,value) in words {
                    let addr=WordAddr(u32::from(word));
                ensure!(p.load(addr)!=value,"redundant source word");
                    p.store(addr,value);
                }
                p
            }
        };
    ensure!(initial.data()!=next.data(),"redundant checkpoint page");
    Ok(next)
}

fn completed(mut base:MemoryImage,patch:Delta)->Result<MemoryImage> {
    ensure!(patch.changed.len()<=risc0_circuit_rv32im::execute::MEMORY_PAGES
            && patch.changed.windows(2).all(|p|p[0].0<p[1].0),"unordered source checkpoint deltas");
    for (idx,op) in patch.changed {
        ensure!(idx<risc0_circuit_rv32im::execute::MEMORY_PAGES as u32,"bad native page index");
        let initial=base.get_page(idx)?;
        let next=page_change(initial,op)?;
        base.set_page(idx,next);
    }
    base.update_digests();
    ensure!(base.image_id()==patch.merkle,"complete native checkpoint does not match its claimed memory digest");
    Ok(base)
}

fn delta_for(old_image:&mut MemoryImage,mut original:MemoryImage,dest:&Path)->Result<serde_json::Value> {
    let mut indices=old_image.get_page_indexes();
    indices.extend(original.get_page_indexes());
    let mut changes=Vec::new();
    let mut words=0;
    let mut clears=0;
    let mut literal=0;
    for idx in indices {
        let old=original.get_page(idx)?;
        let now=old_image.get_page(idx)?;
        if old.data()==now.data(){continue;}
        let op=if now.data().iter().all(|x|*x==0) {
            clears+=1;
            Patch::Clear
        } else {
            let mut differences=Vec::new();
            for (i,(a,b)) in old.data().chunks_exact(4).zip(now.data().chunks_exact(4)).enumerate() {
                if a!=b {differences.push((u8::try_from(i)?,u32::from_le_bytes(b.try_into()?)));}
            }
            if differences.len()*5 < now.data().len() {
                words+=differences.len();
                Patch::Words(differences)
            } else {literal+=1;Patch::Full(now)}
        };
        changes.push((idx,op));
    }
    let count=changes.len();
    let raw=Delta{merkle:old_image.image_id(),changed:changes};
    let proof=dest.join("memory.delta");
    write(&proof,&raw)?;
    completed(original,raw)?;
    Ok(json!({"changed_pages":count,"cleared":clears,"patched_words":words,"literal":literal,
        "bytes":fs::metadata(proof)?.len(),"source_root":hex::encode(old_image.image_id().as_bytes())}))
}

pub fn delta(program:&Path,marker:u32,po2:u32,src:&Path,dest:&Path)->Result<()> {
    let mut cache=seed(program,marker,po2,src)?;
    let original=ProgramBinary::decode(&fs::read(program)?)?.to_image()?;
    println!("{}",delta_for(&mut cache.image,original,dest)?);
    Ok(())
}

fn execute(image:MemoryImage,tape:&[u8],expected:&[u8],po2:u32,limit:u64,collect:bool)->Result<(BTreeSet<u32>,serde_json::Value)> {
    ensure!((15..=20).contains(&po2) && limit>0,"invalid approved replay budget");
    let start=Instant::now();
    let env=ExecutorEnv::builder().write_slice(tape).segment_limit_po2(po2).session_limit(Some(limit)).build()?;
    let mut pages=BTreeSet::new();
    let mut padded=0u64;
    let session=ExecutorImpl::new(env,image)?.run_with_callback(|segment| {
        padded+=1u64<<segment.po2();
        if collect {
            let trace:Trace=bincode::deserialize(&bincode::serialize(&segment)?)?;
            pages.extend(trace.inner.partial_image.get_page_indexes());
        }
        Ok(Box::new(NullSegmentRef))
    })?;
    ensure!(session.exit_code==ExitCode::Halted(0) && session.input==Digest::ZERO
        && session.journal.as_ref().map(|j|j.bytes.as_slice())==Some(expected),"original VM replay does not establish the requested halted statement");
    let stats=json!({"user_cycles":session.user_cycles,"paging_cycles":session.paging_cycles,"segments":session.segments.len(),
        "padded_cycles":padded,"seconds":start.elapsed().as_secs_f64(),"journal":hex::encode(expected)});
    Ok((pages,stats))
}

pub fn prepare(program:&Path,marker:u32,po2:u32,dir:&Path,list:&Path,dest:&Path,scope:bool,limit:u64)->Result<()> {
    fs::create_dir_all(dest)?;
    let mut cache=seed(program,marker,po2,dir)?;
    let old=cache.image.image_id();
    let mut original=ProgramBinary::decode(&fs::read(program)?)?.to_image()?;
    let steps:Vec<(PathBuf,PathBuf)>=serde_json::from_slice(&fs::read(list)?)?;
    ensure!(!steps.is_empty(),"missing original source suffix");
    let mut size=cache.size;
    let mut epoch=cache.published;
    let mut chain=cache.chain;
    for (body,manifest) in steps {
        let m=fs::read(manifest)?;
        ensure!(m.len()==124 && &m[..8]==b"CPSRC001" && m[8..40]==cache.policy
                && u64::from_be_bytes(m[40..48].try_into()?)==size,"unlinked original source calendar");
        let n=u64::from_be_bytes(m[48..56].try_into()?);
        ensure!((1..=1<<20).contains(&n),"invalid original frame length");
        size=size.checked_add(n).context("source size overflow")?;
        epoch=epoch.checked_add(1).context("source epoch overflow")?;
        chain=sha(&[b"CPCHAIN1".as_slice(),&chain,&m].concat());
        cache.pending.push(Frame{body:fs::read(body)?,padding:0});
    }
    let bytes=tape(cache.active,&cache.pending)?;
    let expected=running_journal(&cache.policy,size,epoch,&chain);
    let (indices,execution)=if scope {
        execute(cache.image.clone(),&bytes,&expected,po2,limit,true)?
    } else {(cache.image.get_page_indexes(),serde_json::Value::Null)};
    let siblings=pages::image_frontier(&mut cache.image,&indices)?;
    let mut data=Vec::with_capacity(indices.len());
    let mut literal=0usize;
    let mut installed=0usize;
    let mut zero=0usize;
    for index in indices {
        let page=cache.image.get_page(index)?;
        let kind=if page.data().iter().all(|v|*v==0) {zero+=1;PageBody::Zero}
            else if original.get_page(index)?.data()==page.data() {installed+=1;PageBody::Installed}
            else {literal+=1;PageBody::Literal(page)};
        data.push((index,kind));
    }
    let n_sibs=siblings.len();
    write(&dest.join("memory.cut"),&Opening{merkle:old,pages:data,siblings})?;
    write(&dest.join("native-prefix.bin"),&cache.peaks)?;
    fs::write(dest.join("private.tape"),&bytes)?;
    fs::write(dest.join("expected.journal"),&expected)?;
    let delta=delta_for(&mut cache.image,original,dest)?;
    println!("{}",json!({"image":hex::encode(cache.image_id.as_bytes()),"old_count":cache.size,"old_epoch":cache.published,
        "new_size":size,"new_epoch":epoch,"scoped_to_touches":scope,"old_merkle":hex::encode(old.as_bytes()),
        "old_split_roots":cache.peaks.len(),"allocated_zero_pages":zero,"installed_pages":installed,"literal_pages":literal,
        "outside_digests":n_sibs,"tape_bytes":bytes.len(),"cut_bytes":fs::metadata(dest.join("memory.cut"))?.len(),
        "prefix_proof_bytes":fs::metadata(dest.join("native-prefix.bin"))?.len(),"verified_complete_delta":delta,"capture_execution":execution}));
    Ok(())
}

pub fn compact_prefix(image:Digest,dir:&Path)->Result<()> {
    let ctx=VerifierContext::default();
    let parts:Forest=loaded(&dir.join("native-prefix.bin"))?;
    ensure!(!parts.is_empty(),"missing source SystemSplit prefix");
    let mut previous=image;
    for (_,p) in &parts {previous=certify_split(p,&ctx,previous)?;}
    let start=Instant::now();
    let server=get_prover_server(&ProverOpts::succinct())?;
    let mut joins=0;
    let proof=fold_proofs(&parts,server.as_ref(),&mut joins)?;
    ensure!(certify_split(&proof,&ctx,image)?==previous,"different compacted source prefix");
    write(&dir.join("single-prefix.bin"),&proof)?;
    println!("{}",json!({"joins":joins,"seconds":start.elapsed().as_secs_f64(),"bytes":fs::metadata(dir.join("single-prefix.bin"))?.len()}));
    Ok(())
}

pub(super) fn checked_seed(program:&Path,pinned:Digest,dir:&Path,single:bool,sparse:bool,endorsement:Option<Digest>)->Result<(MemoryImage,Digest,Vec<(u32,u32)>)> {
    let program=fs::read(program)?;
    let image=compute_image_id(&program)?;
    ensure!(image==pinned,"different locally approved original source image");
    let original=ProgramBinary::decode(&program)?.to_image()?;
    let (memory,root,hidden)=if sparse {
        let v:subset::Sparse=loaded(&dir.join("memory.sparse"))?;let root=v.merkle;let hidden=v.hidden()?;
        (subset::rebuild(original,v)?,root,hidden)
    } else {
        let v:Delta=loaded(&dir.join("memory.delta"))?;let root=v.merkle;
        (completed(original,v)?,root,Vec::new())
    };
    let ctx=VerifierContext::default();
    let mut bound=image;
    if let Some(approved)=endorsement {
        let cert=crate::receipt(&dir.join("endorsement.receipt"))?;
        ensure!(matches!(cert.inner,InnerReceipt::Succinct(_)),"genuine transparent endorsement required");
        cert.verify(approved)?;
        let j=&cert.journal.bytes;
        ensure!(j.len()==136 && &j[..8]==b"LSauth01" && &j[8..40]==image.as_bytes() && &j[40..72]==root.as_bytes(),
                "the verified native endorser licensed a different source machine or memory");
        bound=SystemState{pc:0,merkle_root:root}.digest();
        fs::write(dir.join("endorsement.journal"),j)?;
    } else if single {
        let proof:Proof=loaded(&dir.join("single-prefix.bin"))?;
        bound=certify_split(&proof,&ctx,image)?;
    } else {
        let parts:Forest=loaded(&dir.join("native-prefix.bin"))?;
        ensure!(!parts.is_empty(),"empty source prefix");
        for (_,proof) in parts {bound=certify_split(&proof,&ctx,bound)?;}
    }
    ensure!(bound==SystemState{pc:0,merkle_root:root}.digest(),"incorrect actual original SystemSplit state");
    // Stock host syscalls may peek at names/registers outside the circuit's paged-in address set.
    // Reconstruct a complete image, including these host-visible bytes and implicit zero subtrees.
    Ok((memory,root,hidden))
}

pub fn check(program:&Path,pinned:Digest,po2:u32,limit:u64,dir:&Path,single:bool)->Result<()> {
    let start=Instant::now();
    let (memory,root,_)=checked_seed(program,pinned,dir,single,false,None)?;
    let image=pinned;
    let verified=start.elapsed().as_secs_f64();
    let raw=fs::read(dir.join("private.tape"))?;
    let expected=fs::read(dir.join("expected.journal"))?;
    ensure!(expected.len()==84 && &expected[..8]==b"CPCARRY1","unexpected original output grammar");
    let (_,execution)=execute(memory,&raw,&expected,po2,limit,false)?;
    println!("{}",json!({"image":hex::encode(image.as_bytes()),"memory_root":hex::encode(root.as_bytes()),
        "seed_verify_seconds":verified,"total_seconds":start.elapsed().as_secs_f64(),"from_one_proof":single,
        "execution":execution}));
    Ok(())
}
