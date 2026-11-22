//! Produce and verify an ordinary SDK segment receipt at masked conditional memory roots.
//! The checked native claim has existential host I/O; the host transcript is not a public input.
use anyhow::{bail, ensure, Context, Result};
use bincode::Options;
use hex::FromHex;
use risc0_binfmt::{ExitCode, Page};
use risc0_circuit_rv32im::{execute::{CycleLimit, Executor, Segment as RawSegment, PAGE_BYTES, USER_REGS_ADDR},
                           Rv32imV2Claim, TerminateState, MAX_INSN_CYCLES};
use risc0_zkvm::{get_prover_server, sha::{Digest, Digestible, Impl, Sha256}, InnerReceipt, MaybePruned, Output,
                 ProverOpts, Receipt, Segment, SegmentReceipt, SystemState, VerifierContext};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use serde_json::json;
use risc0_zkp::adapter::CircuitInfo;
use std::io::{self,BufRead,Write};
use std::{env, fs, path::Path};

#[path = "../vm_pages.rs"] mod pages;
#[path = "../vm_io.rs"] mod ports;
#[path = "../vm_mask.rs"] mod mask;
#[path = "../vm_no_host.rs"] mod no_host;
#[path = "../vm_dispatch_run.rs"] mod dispatch_run;

#[derive(Deserialize)]
struct Wire {
    tag: [u8;8],
    port: ports::PortState,
    total: u64,
    cycles: u32,
    pages: Vec<(u32,Page)>,
    data: Vec<u8>,
}

// Pinned SDK serializable Segment layout; the actual public prover performs
// normal native preflight, proof generation, and verification on the result.
#[derive(Serialize,Deserialize)]
struct Wrapped {
    index: u32,
    inner: RawSegment,
    output: Option<Output>,
}

fn decode<T: DeserializeOwned>(bytes:&[u8]) -> Result<T> {
    Ok(bincode::DefaultOptions::new().with_fixint_encoding().with_limit(bytes.len() as u64)
        .reject_trailing_bytes().deserialize(bytes)?)
}

fn exit(state:Option<TerminateState>) -> Result<ExitCode> {
    match state {
        None => Ok(ExitCode::SystemSplit),
        Some(t) => Ok(ExitCode::from_pair(t.a0.into(), t.a1.into())?),
    }
}

fn output(journal:&str) -> Result<Option<Output>> {
    Ok(if journal == "-" { None } else {
        Some(Output { journal: MaybePruned::Value(fs::read(journal)?), assumptions: MaybePruned::Pruned(Digest::ZERO) })
    })
}

fn output_hash(output:&Option<Output>) -> Option<Digest> {
    output.as_ref().map(|o| o.digest())
}

type Rows = Vec<(u32,(Digest,Digest))>;

fn write_rows(path:&Path, rows:&Rows) -> Result<()> {
    let fields: Vec<_> = rows.iter().map(|(i,(old,new))| (*i,hex::encode(old),hex::encode(new))).collect();
    fs::write(path, serde_json::to_vec(&fields)?)?;
    Ok(())
}

fn row_bytes(bytes:&[u8]) -> Result<Rows> {
    let rows: Vec<(u32,String,String)> = serde_json::from_slice(bytes)?;
    rows.into_iter().map(|(i,a,b)| Ok((i,(Digest::from_hex(a)?,Digest::from_hex(b)?)))).collect()
}

fn read_rows(path:&Path) -> Result<Rows> { row_bytes(&fs::read(path)?) }

fn root_summary(bytes:&[u8]) -> Result<serde_json::Value> {
    let rows=row_bytes(bytes)?;
    let (pre,post)=mask::roots(&rows)?;
    Ok(json!({"pages":rows.len(),"masked_pre":hex::encode(pre),"masked_post":hex::encode(post)}))
}

fn verify_roots(receipt:&SegmentReceipt, pre:Digest, post:Digest, stopped:ExitCode, output:&Option<Output>)
    -> Result<serde_json::Value> {
    // This executes the unmodified RV32IM STARK verifier and authenticates its public I/O.
    receipt.verify_integrity_with_context(&VerifierContext::default())?;
    let raw = Rv32imV2Claim::decode(&receipt.seal)?;
    check_native_fields(receipt,&raw,pre,post,stopped,output)
}

fn check_native_fields(receipt:&SegmentReceipt, raw:&Rv32imV2Claim, pre:Digest, post:Digest,
                       stopped:ExitCode, output:&Option<Output>) -> Result<serde_json::Value> {
    ensure!((stopped == ExitCode::SystemSplit) == output.is_none(), "unexpected journal for exit mode");
    // As in the stock lift selector: one version word, the public BabyBear
    // output, then the native trace domain exponent verified in the seal.
    let trace_po2=receipt.seal.get(1+risc0_circuit_rv32im::CircuitImpl::OUTPUT_SIZE).context("missing trace degree")?;
    let claim = &receipt.claim;
    let typed_post = if matches!(stopped, ExitCode::Halted(_)) { Digest::ZERO } else { post };
    ensure!(raw.pre_state == pre && raw.post_state == post && raw.input == Digest::ZERO
            && exit(raw.terminate_state)? == stopped && raw.output == output_hash(output)
            && claim.pre.digest() == (SystemState {pc:0, merkle_root:pre}).digest()
            && claim.post.digest() == (SystemState {pc:0, merkle_root:typed_post}).digest()
            && claim.exit_code == stopped && claim.output.digest() == output_hash(output).unwrap_or_default()
            && claim.input.is_none(), "different masked memory, exit, input, or journal claim");
    Ok(json!({"masked_pre":hex::encode(pre), "masked_post":hex::encode(post),
              "typed_post_memory":hex::encode(typed_post), "poison_leaf":hex::encode(mask::poison_levels()[0]),
              "public_input":hex::encode(raw.input),"output":raw.output.map(hex::encode),"exit":format!("{stopped:?}"),
              "shutdown_cycle":raw.shutdown_cycle,"native_domain_po2":trace_po2,"native_seal_bytes":receipt.seal_size()}))
}

fn verify(receipt:&SegmentReceipt, rows:&Rows, stopped:ExitCode, output:&Option<Output>) -> Result<serde_json::Value> {
    let (pre,post) = mask::roots(rows)?;
    let mut result = verify_roots(receipt,pre,post,stopped,output)?;
    result["pages"] = json!(rows.len());
    Ok(result)
}

fn mode(name:&str) -> Result<ExitCode> {
    Ok(match name { "split"=>ExitCode::SystemSplit, "pause"=>ExitCode::Paused(0), "halt"=>ExitCode::Halted(0),
                    _=>bail!("unknown exit mode") })
}

fn prove(profile:&Path, po2:usize, packet:&Path, journal:&str, rows_file:&Path, receipt_file:&Path) -> Result<()> {
    let profile_bytes = fs::read(profile)?;
    let p: ports::Profile = decode(&profile_bytes)?;
    let w: Wire = decode(&fs::read(packet)?)?;
    let siblings=mask::frontier(&w.pages)?;
    let before:Rows=w.pages.iter().map(|(i,page)|{let h=page.digest(); (*i,(h,h))}).collect();
    let initial=mask::roots(&before)?.0;
    let (receipt,rows,result)=prove_at(&p,&profile_bytes,po2,w,initial,siblings,output(journal)?,false)?;
    let (pre,post)=mask::roots(&rows)?;
    ensure!(pre==initial && hex::encode(post)==result["masked_post"], "incorrect declared conditional footprint");
    write_rows(rows_file,&rows)?;
    fs::write(receipt_file,bincode::serialize(&receipt)?)?;
    println!("{result}");
    Ok(())
}

fn prove_at(p:&ports::Profile, profile_bytes:&[u8], po2:usize, w:Wire, initial:Digest, siblings:Vec<Digest>,
            reported:Option<Output>, no_io:bool) -> Result<(SegmentReceipt,Rows,serde_json::Value)> {
    let captured=capture(p,profile_bytes,po2,w,initial,siblings,reported,no_io)?;
    let (receipt,mut result)=seal(&captured.segment)?;
    result["pages"]=json!(captured.rows.len());
    result["prover_observations"]=captured.observations;
    result["prover_observations"]["receipt_bytes"]=json!(bincode::serialized_size(&receipt)?);
    Ok((receipt,captured.rows,result))
}

struct Captured {
    segment: Wrapped,
    rows: Rows,
    final_registers: Page,
    observations: serde_json::Value,
}

fn seal(witness:&Wrapped) -> Result<(SegmentReceipt,serde_json::Value)> {
    let sdk_segment:Segment=decode(&bincode::serialize(witness)?)?;
    let receipt=get_prover_server(&ProverOpts::composite())?.prove_segment(&VerifierContext::default(), &sdk_segment)?;
    let claim=&witness.inner.claim;
    let result=verify_roots(&receipt,claim.pre_state,claim.post_state,exit(claim.terminate_state)?,&witness.output)?;
    Ok((receipt,result))
}

fn capture(p:&ports::Profile, profile_bytes:&[u8], po2:usize, w:Wire, initial:Digest, siblings:Vec<Digest>,
           reported:Option<Output>, no_io:bool) -> Result<Captured> {
    ensure!((15..=20).contains(&po2), "invalid native segment profile");
    ensure!(w.tag==*b"RVscop01" && w.cycles>0 && u64::from(w.cycles)<=1<<po2 && w.pages.len()<=1<<po2
            && w.port.offset<=w.total && w.data.len() as u64<=w.total-w.port.offset
            && w.pages.binary_search_by_key(&(USER_REGS_ADDR.0 / PAGE_BYTES as u32), |(i,_)| *i).is_ok(),
            "invalid native scoped witness");
    let cut = pages::Cut { pages:w.pages, siblings };
    let mut rows: Rows = cut.pages.iter().map(|(i,page)| {let h=page.digest();(*i,(h,h))}).collect();
    let (image, opening) = cut.initial(initial)?;
    let host = ports::Ports::new(&p, &w.data, w.total, w.port)?;
    let mut segment = None;
    let mut outcome = Executor::new(image, &host, None, vec![], None).run(
        po2, MAX_INSN_CYCLES, CycleLimit::Soft(u64::from(w.cycles)), |s| {
            ensure!(segment.is_none() && s.partial_image.get_page_indexes().iter().copied().eq(cut.pages.iter().map(|p|p.0)),
                    "different native segment or accessed scope");
            segment=Some(s);
            Ok(())
        })?;
    let mut raw = segment.context("missing masked segment")?;
    let stopped = exit(raw.claim.terminate_state)?;
    if stopped == ExitCode::SystemSplit {
        let threshold = (1usize << po2) - MAX_INSN_CYCLES;
        ensure!(u64::from(w.cycles)+outcome.paging_cycles+risc0_circuit_rv32im::execute::RESERVED_CYCLES as u64
                > threshold as u64, "premature original split");
        // Soft replay constructs its last witness with threshold zero. Bind
        // the actual configured native threshold when proving an interior cut.
        raw.segment_threshold = threshold as u32;
        raw.po2 = po2 as u32;
    }
    let (end, changed, _) = opening.finish(&cut, &mut outcome.post_image)?;
    for ((i,(old,new)),(_,original)) in rows.iter_mut().zip(&cut.pages) {
        let final_page = outcome.post_image.get_page(*i)?;
        *new = if final_page.data() == original.data() { *old } else { final_page.digest() };
    }
    ensure!(outcome.segments == 1 && outcome.user_cycles == u64::from(w.cycles)
            && host.state().offset-w.port.offset == w.data.len() as u64
            && raw.claim.pre_state==initial && raw.claim.post_state==end
            && raw.claim.input==Digest::ZERO && raw.claim.output==output_hash(&reported),
            "inconsistent original executor output");
    let private_reads=raw.read_record.len();
    let private_writes=raw.write_record.len();
    ensure!(!no_io || (private_reads==0 && private_writes==0 && stopped==ExitCode::SystemSplit),
            "expected a host-free system split");
    let circuit_po2=raw.po2;
    let recorded_read_bytes:usize=raw.read_record.iter().map(Vec::len).sum();
    let final_registers=outcome.post_image.get_page(no_host::REG)?;
    let observations=json!({"trusted_host_profile_sha256":hex::encode(Impl::hash_bytes(profile_bytes).as_bytes()),
        "native_circuit_po2":circuit_po2,"guest_cycles":outcome.user_cycles,"paging_cycles":outcome.paging_cycles,
        "changed_pages":changed,"syscall_reads":private_reads,"syscall_writes":private_writes,
        "syscall_read_record_bytes":recorded_read_bytes});
    Ok(Captured {segment:Wrapped{index:0,inner:raw,output:reported},rows,final_registers,observations})
}

fn main() -> Result<()> {
    let a: Vec<_> = env::args().skip(1).collect();
    match a.as_slice() {
        [action, rows] if action=="roots" => {
            println!("{}",root_summary(&fs::read(rows)?)?);
            Ok(())
        }
        [action] if action=="roots" => {
            let mut out=io::stdout().lock();
            for line in io::stdin().lock().lines() {
                serde_json::to_writer(&mut out,&root_summary(line?.as_bytes())?)?;
                writeln!(out)?;
                out.flush()?;
            }
            Ok(())
        }
        [action, source] if action=="inspect-lift" => {
            let native:SegmentReceipt=decode(&fs::read(source)?)?;
            native.verify_integrity_with_context(&VerifierContext::default())?;
            let mut p=risc0_zkvm::recursion::Prover::new_lift(&native,ProverOpts::succinct())?;
            let out=p.run()?;
            let other=risc0_zkvm::ReceiptClaim::decode(&mut out.out_stream())?;
            let fields=|claim:&risc0_zkvm::ReceiptClaim| -> serde_json::Value {
                json!({"pre":hex::encode(claim.pre.digest()),"post":hex::encode(claim.post.digest()),
                    "input":hex::encode(claim.input.digest()),"output":hex::encode(claim.output.digest()),
                    "exit":format!("{:?}",claim.exit_code),"typed_digest":hex::encode(claim.digest())})
            };
            // Diagnostic only. The stock relation checks digest equality at
            // merge; emit no assumption receipt for distinct claims.
            println!("{}",json!({"native":fields(&native.claim),"decoded_lift_output":fields(&other),
                                 "same_typed_claim":native.claim.digest()==other.digest()}));
            Ok(())
        }
        [action, source, journal, dest] if action=="wrap" => {
            let ctx=VerifierContext::default();
            let mut native:SegmentReceipt=decode(&fs::read(source)?)?;
            native.verify_integrity_with_context(&ctx)?;
            let claim=native.claim.digest();
            let bytes=if journal=="-" { Vec::new() } else { fs::read(journal)? };
            let opened=if journal=="-" { None } else { Some(Output {
                journal:MaybePruned::Value(bytes.clone()),assumptions:risc0_zkvm::Assumptions(vec![]).into() }) };
            let opened:MaybePruned<Option<Output>>=opened.into();
            ensure!(opened.digest()==native.claim.output.digest(), "journal and empty assumptions do not open the native claim");
            native.claim.output=opened;
            ensure!(native.claim.digest()==claim, "opened segment has a different typed claim");
            let params=ctx.composite_verifier_parameters().context("missing composite verifier parameters")?.digest();
            // The SDK type has public fields but a non-exhaustive constructor.
            let composite:risc0_zkvm::CompositeReceipt=decode(&bincode::serialize(
                &(vec![native],Vec::<risc0_zkvm::InnerAssumptionReceipt>::new(),params))?)?;
            let receipt=Receipt::new(InnerReceipt::Composite(composite),bytes);
            receipt.verify_integrity_with_context(&ctx)?;
            ensure!(receipt.inner.claim()?.digest()==claim,"composite result changed the native typed claim");
            let encoded=bincode::serialize(&receipt)?;
            fs::write(dest,&encoded)?;
            println!("{}",json!({"typed_claim":hex::encode(claim),"composite_bytes":encoded.len()}));
            Ok(())
        }
        [action, manifest, dest] if action=="fixed-prove" || action=="fixed-prepare" =>
            dispatch_run::prove(Path::new(manifest),Path::new(dest),action=="fixed-prepare"),
        [action, prepared, dest] if action=="seal-prepared" => {
            let (receipt,result)=seal(&decode(&fs::read(prepared)?)?)?;
            fs::write(dest,bincode::serialize(&receipt)?)?;
            println!("{result}");
            Ok(())
        }
        [action, pre, post, path, receipts @ ..] if action=="fixed-verify" => dispatch_run::verify(pre,post,path,receipts),
        [action, pre, post, boundary, dest, receipts @ ..] if action=="fixed-join" =>
            dispatch_run::joined(pre,post,boundary,dest,receipts,true),
        [action, pre, post, boundary, receipt] if action=="fixed-verify-joined" =>
            dispatch_run::joined(pre,post,boundary,receipt,&[],false),
        [action, source, journal, dest] if action=="lift" => {
            let native:SegmentReceipt=decode(&fs::read(source)?)?;
            let ctx=VerifierContext::default();
            native.verify_integrity_with_context(&ctx)?;
            let claim=native.claim.digest();
            let lifted=get_prover_server(&ProverOpts::succinct())?.lift(&native)?;
            let bytes=if journal=="-" { Vec::new() } else { fs::read(journal)? };
            let receipt=Receipt::new(InnerReceipt::Succinct(lifted),bytes);
            receipt.verify_integrity_with_context(&ctx)?;
            ensure!(receipt.inner.claim()?.digest()==claim, "different lifted native typed claim");
            let encoded=bincode::serialize(&receipt)?;
            fs::write(dest,&encoded)?;
            println!("{}",json!({"typed_claim":hex::encode(claim),"lifted_receipt_bytes":encoded.len()}));
            Ok(())
        }
        [action, scope, out] if action=="make-guard" => {
            let (pre,guard)=no_host::make(&decode(&fs::read(scope)?)?)?;
            fs::write(out,bincode::serialize(&guard)?)?;
            println!("{}",json!({"masked_pre":hex::encode(pre),"guard":no_host::verify(pre,&guard)?}));
            Ok(())
        }
        [action, pre, post, guard, receipt] if action=="verify-user" => {
            let pre=Digest::from_hex(pre)?;
            let mut result=verify_roots(&decode(&fs::read(receipt)?)?,pre,Digest::from_hex(post)?,ExitCode::SystemSplit,&None)?;
            result["dispatch_guard"]=no_host::verify(pre,&decode(&fs::read(guard)?)?)?;
            println!("{result}");
            Ok(())
        }
        [action, p, po2, w, journal, rows, receipt] if action=="prove" =>
            prove(Path::new(p),po2.parse()?,Path::new(w),journal,Path::new(rows),Path::new(receipt)),
        [action, rows, mode, journal, receipt] if action=="verify" => {
            let result=verify(&decode(&fs::read(receipt)?)?, &read_rows(Path::new(rows))?, self::mode(mode)?,&output(journal)?)?;
            println!("{result}");
            Ok(())
        }
        [action, pre, post, end, journal, receipt] if action=="verify-roots" => {
            let result=verify_roots(&decode(&fs::read(receipt)?)?, Digest::from_hex(pre)?,Digest::from_hex(post)?,
                                    mode(end)?,&output(journal)?)?;
            println!("{result}");
            Ok(())
        }
        _ => bail!("expected prove PROFILE PO2 SCOPE JOURNAL|- ROWS_OUT RECEIPT_OUT, verify ROWS MODE JOURNAL|- RECEIPT, \
                    or verify-roots MASK_PRE MASK_POST MODE JOURNAL|- RECEIPT"),
    }
}
