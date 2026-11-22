//! Prove the unchanged flat source with two explicit dependencies, then discharge both with genuine SDK receipts.
use anyhow::{bail, ensure, Context, Result};
use bincode::Options;
use risc0_binfmt::SystemState;
use risc0_circuit_rv32im::execute::Segment as RawSegment;
use risc0_zkvm::{
    compute_image_id, get_prover_server,
    sha::{Digest, Digestible, Impl, Sha256},
    Assumption, AssumptionReceipt, ExecutorEnv, ExecutorImpl, ExitCode, InnerReceipt, MaybePruned,
    Output, ProverOpts, Receipt, ReceiptClaim, Segment, SuccinctReceipt, VerifierContext,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::{
    env, fs,
    io::{self, Write},
    path::Path,
    time::Instant,
};

#[derive(Serialize, Deserialize)]
struct Plan {
    magic: [u8; 8],
    child: Digest,
    data: Vec<u8>,
    parents: [Digest; 2],
    segments: Vec<[u8; 32]>,
}
#[derive(Deserialize)]
struct SegmentWire {
    index: u32,
    inner: RawSegment,
    output: Option<Output>,
}

fn hash(data: &[u8]) -> [u8; 32] {
    Impl::hash_bytes(data).as_bytes().try_into().unwrap()
}
fn image(s: &str) -> Result<Digest> {
    let bytes: [u8; 32] = hex::decode(s)?
        .try_into()
        .map_err(|_| anyhow::anyhow!("invalid registered image ID"))?;
    Ok(Digest::from(bytes))
}
fn decode<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> Result<T> {
    Ok(bincode::DefaultOptions::new()
        .with_fixint_encoding()
        .with_limit(bytes.len() as u64)
        .reject_trailing_bytes()
        .deserialize(bytes)?)
}
fn load<T: serde::de::DeserializeOwned>(p: &Path) -> Result<T> {
    decode(&fs::read(p)?)
}
fn save<T: Serialize>(p: &Path, v: &T) -> Result<()> {
    let tmp = p.with_extension(format!("writing-{}", std::process::id()));
    fs::write(&tmp, bincode::serialize(v)?)?;
    fs::rename(tmp, p)?;
    Ok(())
}
fn expected(child: Digest, body: &[u8], parents: &[Digest]) -> Result<ReceiptClaim> {
    let mut claim = ReceiptClaim::ok(child, body.to_vec());
    claim
        .output
        .as_value_mut()?
        .as_mut()
        .context("missing native output")?
        .assumptions = parents
        .iter()
        .map(|d| Assumption {
            claim: *d,
            control_root: Digest::ZERO,
        })
        .collect::<Vec<_>>()
        .into();
    Ok(claim)
}
fn plan(dir: &Path) -> Result<Plan> {
    let p: Plan = load(&dir.join("layout.plan"))?;
    ensure!(
        &p.magic == b"BHplan01" && p.parents[0] != p.parents[1] && !p.segments.is_empty(),
        "invalid native plan"
    );
    Ok(p)
}
fn capture(
    program: &Path,
    input: &Path,
    public: &Path,
    pa: Digest,
    ja: &Path,
    pb: Digest,
    jb: &Path,
    dir: &Path,
) -> Result<()> {
    let elf = fs::read(program)?;
    let id = compute_image_id(&elf)?;
    let data = fs::read(public)?;
    let parents = [
        ReceiptClaim::ok(pa, fs::read(ja)?),
        ReceiptClaim::ok(pb, fs::read(jb)?),
    ];
    ensure!(pa != pb, "two different approved original issuers required");
    let mut build = ExecutorEnv::builder();
    let private = fs::read(input)?;
    build.write_slice(&private).segment_limit_po2(19);
    for p in &parents {
        build.add_assumption(p.clone());
    }
    let session = ExecutorImpl::from_elf(build.build()?, &elf)?.run()?;
    ensure!(
        session.exit_code == ExitCode::Halted(0)
            && session.input == Digest::ZERO
            && session.journal.as_ref().map(|j| j.bytes.as_slice()) == Some(data.as_slice()),
        "different flat execution"
    );
    let mut actual = Vec::new();
    for (_, a) in &session.assumptions {
        match a {
            AssumptionReceipt::Unresolved(v) if v.control_root == Digest::ZERO => {
                actual.push(v.claim)
            }
            _ => bail!("unexpected assumption type in conditional execution"),
        }
    }
    let actual: [Digest; 2] = actual
        .try_into()
        .map_err(|_| anyhow::anyhow!("wrong native dependency count"))?;
    let ids = [parents[0].digest(), parents[1].digest()];
    ensure!(
        actual == ids || actual == [ids[1], ids[0]],
        "different pending original issuers"
    );
    let want = expected(id, &data, &actual)?;
    ensure!(
        want.digest() == session.claim()?.digest(),
        "different native assumption stack"
    );
    fs::create_dir_all(dir)?;
    let private_hash_file = dir.join("input.fingerprint");
    if dir.join("layout.plan").is_file() {
        let kept = plan(dir)?;
        ensure!(
            kept.child == id && kept.data == data && kept.parents == actual,
            "different registered source statement"
        );
        if private_hash_file.is_file() {
            ensure!(
                fs::read(&private_hash_file)? == hash(&private),
                "different originally captured private input"
            );
        }
        let mut matching = 0;
        for (i, _) in kept.segments.iter().enumerate() {
            let old = recorded_segment(dir, &kept, i)?;
            if let Some(s) = session.segments.get(i) {
                let bytes = bincode::serialize(&s.resolve()?)?;
                matching += usize::from(old.digest() == segment_claim(&bytes, i)?.digest());
            }
        }
        for first in 0..=kept.parents.len() {
            reveal_conditional(dir, &kept, &kept.parents[first..])?;
        }
        println!(
            "{}",
            json!({"conditional_execution_only":true,"kept_original_capture":true,
            "checked_stored_segment_fingerprints":kept.segments.len(),"new_matching_segment_claims":matching,
            "checked_encodable_resolution_stages":3,"cycles":session.user_cycles})
        );
        return Ok(());
    }
    let mut segments = Vec::new();
    for (i, s) in session.segments.iter().enumerate() {
        let bytes = bincode::serialize(&s.resolve()?)?;
        let h = hash(&bytes);
        let p = dir.join(format!("{i:05}.segment"));
        if p.exists() {
            ensure!(
                hash(&fs::read(&p)?) == h,
                "different existing native segment"
            )
        } else {
            fs::write(p, bytes)?;
        }
        segments.push(h);
    }
    let result = Plan {
        magic: *b"BHplan01",
        child: id,
        data,
        parents: actual,
        segments,
    };
    let p = dir.join("layout.plan");
    if p.exists() {
        ensure!(
            bincode::serialize(&plan(dir)?)? == bincode::serialize(&result)?,
            "different existing plan"
        );
    } else {
        save(&p, &result)?;
        fs::write(private_hash_file, hash(&private))?;
    }
    for first in 0..=result.parents.len() {
        reveal_conditional(dir, &result, &result.parents[first..])?;
    }
    println!(
        "{}",
        json!({"conditional_execution_only":true,"segments":result.segments.len(),"cycles":session.user_cycles,
                         "child":id.to_string(),"assumptions":actual.map(|d|d.to_string())})
    );
    Ok(())
}
fn segment_claim(bytes: &[u8], index: usize) -> Result<ReceiptClaim> {
    let wire: SegmentWire = decode(bytes)?;
    ensure!(wire.index as usize == index, "incorrect segment index");
    let raw = wire.inner.claim;
    let exit = match raw.terminate_state {
        None => ExitCode::SystemSplit,
        Some(t) => ExitCode::from_pair(t.a0.into(), t.a1.into())?,
    };
    Ok(ReceiptClaim {
        pre: MaybePruned::Value(SystemState {
            pc: 0,
            merkle_root: raw.pre_state,
        }),
        post: MaybePruned::Value(SystemState {
            pc: 0,
            merkle_root: if matches!(exit, ExitCode::Halted(_)) {
                Digest::ZERO
            } else {
                raw.post_state
            },
        }),
        input: MaybePruned::Pruned(raw.input),
        output: wire.output.into(),
        exit_code: exit,
    })
}
fn worker(dir: &Path, indices: &[String]) -> Result<()> {
    let p = plan(dir)?;
    let server = get_prover_server(&ProverOpts::succinct())?;
    let ctx = VerifierContext::default();
    ensure!(!indices.is_empty(), "missing assigned native segments");
    for name in indices {
        let i: usize = name.parse()?;
        let bytes = fs::read(dir.join(format!("{i:05}.segment")))?;
        ensure!(
            p.segments.get(i) == Some(&hash(&bytes)),
            "different native segment tape"
        );
        let want = segment_claim(&bytes, i)?.digest();
        let out = dir.join(format!("{i:05}.lifted"));
        let start = Instant::now();
        if out.is_file() {
            let old: SuccinctReceipt<ReceiptClaim> = load(&out)?;
            old.verify_integrity_with_context(&ctx)?;
            ensure!(old.claim.digest() == want, "wrong stored native segment");
            println!("{}", json!({"segment":i,"reused":true}));
        } else {
            let seg: Segment = decode(&bytes)?;
            let proof = server.prove_segment(&ctx, &seg)?;
            proof.verify_integrity_with_context(&ctx)?;
            let lift = server.lift(&proof)?;
            lift.verify_integrity_with_context(&ctx)?;
            ensure!(
                lift.claim.digest() == want && proof.claim.digest() == want,
                "different segment proof"
            );
            save(&out, &lift)?;
            println!(
                "{}",
                json!({"segment":i,"seconds":start.elapsed().as_secs_f64()})
            );
        }
        io::stdout().flush()?;
    }
    Ok(())
}
fn recorded_segment(dir: &Path, p: &Plan, i: usize) -> Result<ReceiptClaim> {
    let raw = fs::read(dir.join(format!("{i:05}.segment")))?;
    ensure!(
        p.segments.get(i) == Some(&hash(&raw)),
        "different captured native segment"
    );
    segment_claim(&raw, i)
}

fn range_file(dir: &Path, start: usize, count: usize) -> std::path::PathBuf {
    if count == 1 {
        dir.join(format!("{start:05}.lifted"))
    } else {
        dir.join(format!("range-{start:05}-{count:05}.proof"))
    }
}

fn checked_range(
    dir: &Path,
    p: &Plan,
    ctx: &VerifierContext,
    start: usize,
    count: usize,
) -> Result<SuccinctReceipt<ReceiptClaim>> {
    let end = start.checked_add(count).context("oversized native range")?;
    ensure!(
        count > 0 && end <= p.segments.len(),
        "source range outside original execution"
    );
    let first = recorded_segment(dir, p, start)?;
    let wanted = if count == 1 {
        first
    } else {
        first.join(&recorded_segment(dir, p, end - 1)?)
    };
    let proof: SuccinctReceipt<ReceiptClaim> = load(&range_file(dir, start, count))?;
    proof.verify_integrity_with_context(ctx)?;
    ensure!(
        proof.claim.digest() == wanted.digest(),
        "wrong proof for the recorded native range"
    );
    Ok(proof)
}

fn split(n: usize) -> usize {
    1usize << (n - 1).ilog2()
}

fn one_range(
    dir: &Path,
    p: &Plan,
    ctx: &VerifierContext,
    server: &dyn risc0_zkvm::ProverServer,
    start: usize,
    count: usize,
) -> Result<SuccinctReceipt<ReceiptClaim>> {
    if count == 1 || range_file(dir, start, count).exists() {
        return checked_range(dir, p, ctx, start, count);
    }
    ensure!(
        count > 1
            && start
                .checked_add(count)
                .is_some_and(|x| x <= p.segments.len()),
        "unavailable range"
    );
    let mid = split(count);
    let left = checked_range(dir, p, ctx, start, mid)?;
    let right = checked_range(dir, p, ctx, start + mid, count - mid)?;
    let combined = server.join(&left, &right)?;
    combined.verify_integrity_with_context(ctx)?;
    let wanted =
        recorded_segment(dir, p, start)?.join(&recorded_segment(dir, p, start + count - 1)?);
    ensure!(
        combined.claim.digest() == wanted.digest(),
        "joined source state differs from recorded endpoints"
    );
    save(&range_file(dir, start, count), &combined)?;
    Ok(combined)
}

fn complete_range(
    dir: &Path,
    p: &Plan,
    ctx: &VerifierContext,
    server: &dyn risc0_zkvm::ProverServer,
    start: usize,
    count: usize,
) -> Result<SuccinctReceipt<ReceiptClaim>> {
    if count == 1 || range_file(dir, start, count).exists() {
        return checked_range(dir, p, ctx, start, count);
    }
    let mid = split(count);
    complete_range(dir, p, ctx, server, start, mid)?;
    complete_range(dir, p, ctx, server, start + mid, count - mid)?;
    one_range(dir, p, ctx, server, start, count)
}

fn range_job(dir: &Path, start: usize, count: usize) -> Result<()> {
    let p = plan(dir)?;
    let now = Instant::now();
    let server = get_prover_server(&ProverOpts::succinct())?;
    one_range(
        dir,
        &p,
        &VerifierContext::default(),
        server.as_ref(),
        start,
        count,
    )?;
    println!(
        "{}",
        json!({"start":start,"count":count,"seconds":now.elapsed().as_secs_f64()})
    );
    Ok(())
}

fn reveal_conditional(dir: &Path, p: &Plan, parents: &[Digest]) -> Result<ReceiptClaim> {
    let declared = expected(p.child, &p.data, parents)?;
    // The stock resolve circuit serializes full machine pre/post states. Reconstruct
    // those values from the registered original first and final native segments.
    let mut complete =
        recorded_segment(dir, p, 0)?.join(&recorded_segment(dir, p, p.segments.len() - 1)?);
    complete.output = declared.output.clone();
    ensure!(
        complete.digest() == declared.digest(),
        "native pre/post states do not open the approved child claim"
    );
    complete.encode(&mut Vec::new())?;
    Ok(complete)
}

fn join(dir: &Path, out: &Path) -> Result<()> {
    let p = plan(dir)?;
    let ctx = VerifierContext::default();
    let server = get_prover_server(&ProverOpts::succinct())?;
    let mut proof = complete_range(dir, &p, &ctx, server.as_ref(), 0, p.segments.len())?;
    let want = reveal_conditional(dir, &p, &p.parents)?;
    ensure!(
        proof.claim.digest() == want.digest(),
        "incorrect native conditional root"
    );
    proof.claim = want.into();
    proof.verify_integrity_with_context(&ctx)?;
    ensure!(
        Receipt::new(InnerReceipt::Succinct(proof.clone()), p.data)
            .verify(p.child)
            .is_err(),
        "pending native assumptions reported as a finished receipt"
    );
    save(out, &proof)?;
    println!(
        "{}",
        json!({"conditional":true,"pending_assumptions":2,"segments":p.segments.len()})
    );
    Ok(())
}
#[allow(clippy::too_many_arguments)]
fn resolve(
    dir: &Path,
    child: Digest,
    public: &Path,
    pending: &Path,
    a: Digest,
    ja: &Path,
    ra: &Path,
    b: Digest,
    jb: &Path,
    rb: &Path,
    out: &Path,
) -> Result<()> {
    let p = plan(dir)?;
    let ctx = VerifierContext::default();
    let data = fs::read(public)?;
    ensure!(
        p.child == child && p.data == data && a != b,
        "different flat statement"
    );
    let mut approved = Vec::new();
    for (id, j, file) in [(a, ja, ra), (b, jb, rb)] {
        let receipt: Receipt = load(file)?;
        let raw = fs::read(j)?;
        receipt.verify(id)?;
        ensure!(receipt.journal.bytes == raw, "incorrect original journal");
        let InnerReceipt::Succinct(proof) = receipt.inner else {
            bail!("a genuine succinct original receipt is required")
        };
        let digest = ReceiptClaim::ok(id, raw).digest();
        ensure!(
            proof.claim.digest() == digest,
            "wrong resolved original claim"
        );
        approved.push((digest, proof.into_unknown()));
    }
    let mut proof: SuccinctReceipt<ReceiptClaim> = load(pending)?;
    let server = get_prover_server(&ProverOpts::succinct())?;
    let start = Instant::now();
    for (i, d) in p.parents.iter().enumerate() {
        let want = reveal_conditional(dir, &p, &p.parents[i..])?;
        ensure!(
            proof.claim.digest() == want.digest(),
            "incorrect intermediate conditional statement"
        );
        proof.claim = want.into();
        proof.verify_integrity_with_context(&ctx)?;
        let k = approved
            .iter()
            .position(|(id, _)| id == d)
            .context("different original dependencies")?;
        proof = server.resolve(&proof, &approved.swap_remove(k).1)?;
    }
    ensure!(
        approved.is_empty()
            && proof.claim.digest() == ReceiptClaim::ok(child, data.clone()).digest(),
        "flat source still conditional or journal changed"
    );
    let receipt = Receipt::new(InnerReceipt::Succinct(proof), data);
    receipt.verify(child)?;
    save(out, &receipt)?;
    println!(
        "{}",
        json!({"resolved":true,"receipt_bytes":fs::metadata(out)?.len(),"seconds":start.elapsed().as_secs_f64()})
    );
    Ok(())
}
fn audit(dir: &Path) -> Result<()> {
    let p = plan(dir)?;
    let ctx = VerifierContext::default();
    let mut po2 = Vec::new();
    let mut cycles = 0u64;
    let mut tape = 0u64;
    for (i, expected) in p.segments.iter().enumerate() {
        let bytes = fs::read(dir.join(format!("{i:05}.segment")))?;
        ensure!(hash(&bytes) == *expected, "changed historical source tape");
        let segment: Segment = decode(&bytes)?;
        let used = segment.po2();
        cycles = cycles
            .checked_add(
                1u64.checked_shl(used.try_into()?)
                    .context("invalid segment width")?,
            )
            .context("total native cycles overflow")?;
        tape += bytes.len() as u64;
        po2.push(used);
        checked_range(dir, &p, &ctx, i, 1)?;
    }
    let mut todo = vec![(0, p.segments.len())];
    let mut joins = 0;
    while let Some((i, n)) = todo.pop() {
        if n > 1 {
            checked_range(dir, &p, &ctx, i, n)?;
            joins += 1;
            let middle = split(n);
            todo.push((i, middle));
            todo.push((i + middle, n - middle));
        }
    }
    println!(
        "{}",
        json!({"audited_lifts":p.segments.len(),"audited_joins":joins,"native_segment_po2":po2,
                         "padded_cycles":cycles,"captured_private_tape_bytes":tape})
    );
    Ok(())
}

fn main() -> Result<()> {
    let a: Vec<String> = env::args().skip(1).collect();
    match a.as_slice() {
        [action,dir] if action=="audit" => audit(Path::new(dir)),
        [action, bin, private, j, pa, ja, pb, jb, dir] if action == "capture" => capture(
            Path::new(bin), Path::new(private), Path::new(j), image(pa)?, Path::new(ja),
            image(pb)?, Path::new(jb), Path::new(dir),
        ),
        [action, dir, ids @ ..] if action == "worker" => worker(Path::new(dir), ids),
        [action, dir, start, count] if action == "range" => range_job(Path::new(dir), start.parse()?, count.parse()?),
        [action, dir, out] if action == "join" => join(Path::new(dir), Path::new(out)),
        [action, dir, child, j, pending, a, ja, ra, b, jb, rb, out] if action == "resolve" => resolve(
            Path::new(dir), image(child)?, Path::new(j), Path::new(pending), image(a)?, Path::new(ja),
            Path::new(ra), image(b)?, Path::new(jb), Path::new(rb), Path::new(out),
        ),
        _ => bail!("expected audit DIR, capture BIN INPUT JOURNAL A JA B JB DIR, worker DIR INDICES..., range DIR START COUNT, join DIR PENDING, or resolve DIR CHILD JOURNAL PENDING A JA RECEIPT_A B JB RECEIPT_B OUTPUT")
    }
}
