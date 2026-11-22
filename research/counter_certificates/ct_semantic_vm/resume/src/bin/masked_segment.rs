//! Produce and verify an ordinary SDK segment receipt at masked conditional memory roots.
//! The checked native claim has existential host I/O; the host transcript is not a public input.
use anyhow::{bail, ensure, Context, Result};
use bincode::Options;
use hex::FromHex;
use risc0_binfmt::{ExitCode, Page};
use risc0_circuit_rv32im::{execute::{CycleLimit, Executor, Segment as RawSegment, PAGE_BYTES, USER_REGS_ADDR},
                           Rv32imV2Claim, TerminateState, MAX_INSN_CYCLES};
use risc0_zkvm::{get_prover_server, sha::{Digest, Digestible, Impl, Sha256}, MaybePruned, Output, ProverOpts,
                 Segment, SegmentReceipt, SystemState, VerifierContext};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use serde_json::json;
use std::{env, fs, path::Path};

#[path = "../vm_pages.rs"] mod pages;
#[path = "../vm_io.rs"] mod ports;
#[path = "../vm_mask.rs"] mod mask;
#[path = "../vm_no_host.rs"] mod no_host;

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
#[derive(Serialize)]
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

fn read_rows(path:&Path) -> Result<Rows> {
    let rows: Vec<(u32,String,String)> = serde_json::from_slice(&fs::read(path)?)?;
    rows.into_iter().map(|(i,a,b)| Ok((i,(Digest::from_hex(a)?,Digest::from_hex(b)?)))).collect()
}

fn verify_roots(receipt:&SegmentReceipt, pre:Digest, post:Digest, stopped:ExitCode, output:&Option<Output>)
    -> Result<serde_json::Value> {
    ensure!((stopped == ExitCode::SystemSplit) == output.is_none(), "unexpected journal for exit mode");
    // This executes the unmodified RV32IM STARK verifier and authenticates its public I/O.
    receipt.verify_integrity_with_context(&VerifierContext::default())?;
    let raw = Rv32imV2Claim::decode(&receipt.seal)?;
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
              "shutdown_cycle":raw.shutdown_cycle,"native_seal_bytes":receipt.seal_size()}))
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
    ensure!((15..=20).contains(&po2), "invalid native segment profile");
    let profile_bytes = fs::read(profile)?;
    let p: ports::Profile = decode(&profile_bytes)?;
    let w: Wire = decode(&fs::read(packet)?)?;
    ensure!(w.tag==*b"RVscop01" && w.cycles>0 && u64::from(w.cycles)<=1<<po2 && w.pages.len()<=1<<po2
            && w.port.offset<=w.total && w.data.len() as u64<=w.total-w.port.offset
            && w.pages.binary_search_by_key(&(USER_REGS_ADDR.0 / PAGE_BYTES as u32), |(i,_)| *i).is_ok(),
            "invalid native scoped witness");
    let siblings = mask::frontier(&w.pages)?;
    let cut = pages::Cut { pages:w.pages, siblings };
    let mut rows: Rows = cut.pages.iter().map(|(i,page)| {let h=page.digest();(*i,(h,h))}).collect();
    let initial = mask::roots(&rows)?.0;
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
    let reported = output(journal)?;
    let (end, changed, _) = opening.finish(&cut, &mut outcome.post_image)?;
    for ((i,(old,new)),(_,original)) in rows.iter_mut().zip(&cut.pages) {
        let final_page = outcome.post_image.get_page(*i)?;
        *new = if final_page.data() == original.data() { *old } else { final_page.digest() };
    }
    let expected = mask::roots(&rows)?;
    ensure!(outcome.segments == 1 && outcome.user_cycles == u64::from(w.cycles)
            && host.state().offset-w.port.offset == w.data.len() as u64
            && expected==(initial,end) && raw.claim.pre_state==initial && raw.claim.post_state==end
            && raw.claim.input==Digest::ZERO && raw.claim.output==output_hash(&reported),
            "inconsistent original executor output");
    let private_reads=raw.read_record.len();
    let private_writes=raw.write_record.len();
    let circuit_po2=raw.po2;
    let recorded_read_bytes:usize=raw.read_record.iter().map(Vec::len).sum();
    let sdk_segment:Segment = decode(&bincode::serialize(&Wrapped { index:0, inner:raw, output:reported.clone() })?)?;
    let server=get_prover_server(&ProverOpts::composite())?;
    let receipt=server.prove_segment(&VerifierContext::default(), &sdk_segment)?;
    let mut result=verify(&receipt,&rows,stopped,&reported)?;
    write_rows(rows_file,&rows)?;
    let encoded=bincode::serialize(&receipt)?;
    fs::write(receipt_file,&encoded)?;
    result["prover_observations"]=json!({"trusted_host_profile_sha256":hex::encode(Impl::hash_bytes(&profile_bytes).as_bytes()),
        "native_circuit_po2":circuit_po2,"guest_cycles":outcome.user_cycles,"paging_cycles":outcome.paging_cycles,
        "changed_pages":changed,"syscall_reads":private_reads,"syscall_writes":private_writes,
        "syscall_read_record_bytes":recorded_read_bytes,"receipt_bytes":encoded.len()});
    println!("{result}");
    Ok(())
}

fn main() -> Result<()> {
    let a: Vec<_> = env::args().skip(1).collect();
    match a.as_slice() {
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
