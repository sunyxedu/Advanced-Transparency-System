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
    build.write_slice(&fs::read(input)?).segment_limit_po2(19);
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
fn join(dir: &Path, out: &Path) -> Result<()> {
    let p = plan(dir)?;
    let ctx = VerifierContext::default();
    let server = get_prover_server(&ProverOpts::succinct())?;
    let mut peaks: Vec<(u32, SuccinctReceipt<ReceiptClaim>)> = Vec::new();
    for i in 0..p.segments.len() {
        let segment = fs::read(dir.join(format!("{i:05}.segment")))?;
        ensure!(hash(&segment) == p.segments[i], "different native capture");
        let mut proof: SuccinctReceipt<ReceiptClaim> = load(&dir.join(format!("{i:05}.lifted")))?;
        proof.verify_integrity_with_context(&ctx)?;
        ensure!(
            proof.claim.digest() == segment_claim(&segment, i)?.digest(),
            "wrong segment in native join"
        );
        let mut h = 0;
        while peaks.last().is_some_and(|x| x.0 == h) {
            proof = server.join(&peaks.pop().unwrap().1, &proof)?;
            h += 1;
        }
        peaks.push((h, proof));
    }
    let mut all = peaks.into_iter().rev();
    let mut proof = all.next().context("empty conditional execution")?.1;
    for (_, left) in all {
        proof = server.join(&left, &proof)?;
    }
    let want = expected(p.child, &p.data, &p.parents)?;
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
        let want = expected(child, &data, &p.parents[i..])?;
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
fn main() -> Result<()> {
    let a: Vec<String> = env::args().skip(1).collect();
    match a.as_slice(){
        [action,bin,private,j,pa,ja,pb,jb,dir] if action=="capture"=>capture(Path::new(bin),Path::new(private),Path::new(j),image(pa)?,Path::new(ja),image(pb)?,Path::new(jb),Path::new(dir)),
        [action,dir,ids @ ..] if action=="worker"=>worker(Path::new(dir),ids),
        [action,dir,out] if action=="join"=>join(Path::new(dir),Path::new(out)),
        [action,dir,child,j,pending,a,ja,ra,b,jb,rb,out] if action=="resolve"=>resolve(Path::new(dir),image(child)?,Path::new(j),Path::new(pending),image(a)?,Path::new(ja),Path::new(ra),image(b)?,Path::new(jb),Path::new(rb),Path::new(out)),
        _=>bail!("expected capture BIN INPUT JOURNAL A JA B JB DIR, worker DIR INDICES..., join DIR PENDING, or resolve DIR CHILD JOURNAL PENDING A JA RECEIPT_A B JB RECEIPT_B OUTPUT")
    }
}
