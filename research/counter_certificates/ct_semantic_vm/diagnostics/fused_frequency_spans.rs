//! SDK harness placed under the existing fork module in the isolated host build.
use super::*;
use bincode::Options;
use std::os::unix::fs::MetadataExt;

fn save<T: Serialize>(file: &Path, value: &T) -> Result<()> {
    let partial = file.with_extension("pending");
    let mut writer = std::io::BufWriter::new(fs::File::create(&partial)?);
    bincode::serialize_into(&mut writer, value)?;
    writer.flush()?;
    drop(writer);
    fs::rename(partial, file)?;
    Ok(())
}

fn read_value<T: serde::de::DeserializeOwned>(file: &Path) -> Result<T> {
    let reader = std::io::BufReader::new(fs::File::open(file)?);
    Ok(bincode::DefaultOptions::new()
        .with_fixint_encoding()
        .with_limit(fs::metadata(file)?.len())
        .reject_trailing_bytes()
        .deserialize_from(reader)?)
}

pub fn seal(
    program: &Path,
    marker: u32,
    tape: &Path,
    expected: &Path,
    dir: &Path,
    prove: bool,
) -> Result<()> {
    fs::create_dir_all(dir)?;
    let lock = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(dir.join("writer.lock"))?;
    lock.lock()?;
    let image = fs::read(program)?;
    let id = compute_image_id(&image)?;
    let wanted = fs::read(expected)?;
    ensure!(
        wanted.len() == 252 && &wanted[..16] == b"DFQraw01CPCARRY1",
        "wrong fused statement"
    );
    let epoch = u32::from_be_bytes(wanted[56..60].try_into()?);
    let po2 = 19;
    let ctx = VerifierContext::default();
    let env = ExecutorEnv::builder()
        .write_slice(&fs::read(tape)?)
        .segment_limit_po2(po2)
        .build()?;
    let mut state = ProgramBinary::decode(&image)?.to_image()?;
    let session = ExecutorImpl::new(env, state.clone())?.run()?;
    ensure!(
        session.exit_code == ExitCode::Halted(0)
            && session.input == Digest::ZERO
            && session.journal.as_ref().is_some_and(|j| j.bytes == wanted),
        "incorrect standard source execution"
    );
    let mut best = None;
    let mut pending = false;
    let addr = ByteAddr(marker);
    for (i, s) in session.segments[..session.segments.len() - 1]
        .iter()
        .enumerate()
    {
        (state, pending) = replay(state, &s.resolve()?, pending, po2)?;
        let active = state.get_page(addr.page_idx())?.load(addr.waddr());
        if active == epoch && !pending {
            best = Some((i + 1, state.clone()));
        }
    }
    let (split, mut boundary) =
        best.context("no genuine interior system split inside the final buffered frame")?;
    let physical = boundary.image_id();
    let mut joins = 0;
    let receipt_path = dir.join("receipt");
    if prove {
        let prefix_path = dir.join("prefix.succinct");
        if !receipt_path.exists() {
            let prover = get_prover_server(&ProverOpts::succinct())?;
            let mut left = Forest::default();
            let mut right = Forest::default();
            for (i, s) in session.segments.iter().enumerate() {
                let segment = s.resolve()?;
                let transcript = sha(&bincode::serialize(&segment)?);
                let p = dir.join(format!("part-{i}.lifted"));
                let digest_file = dir.join(format!("part-{i}.transcript"));
                let lifted = if p.exists() {
                    ensure!(
                        fs::read(&digest_file)? == transcript,
                        "changed actual segment transcript"
                    );
                    let proof: SuccinctReceipt<ReceiptClaim> = read_value(&p)?;
                    proof.verify_integrity_with_context(&ctx)?;
                    proof
                } else {
                    let proof = prover.lift(&prover.prove_segment(&ctx, &segment)?)?;
                    proof.verify_integrity_with_context(&ctx)?;
                    fs::write(digest_file, transcript)?;
                    save(&p, &proof)?;
                    proof
                };
                append(
                    if i < split { &mut left } else { &mut right },
                    Arc::new(lifted),
                    prover.as_ref(),
                    &mut joins,
                )?;
            }
            let prefix = fold_proofs(&left, prover.as_ref(), &mut joins)?;
            let tail = fold_proofs(&right, prover.as_ref(), &mut joins)?;
            ensure!(
                certify_split(&prefix, &ctx, id)?
                    == SystemState {
                        pc: 0,
                        merkle_root: physical
                    }
                    .digest(),
                "incorrect physical prefix"
            );
            let joined = prover.join(&prefix, &tail)?;
            joins += 1;
            let receipt = Receipt::new(InnerReceipt::Succinct(joined), wanted.clone());
            receipt.verify(id)?;
            save(&prefix_path, prefix.as_ref())?;
            save(&dir.join("image.bin"), &boundary)?;
            save(&receipt_path, &receipt)?;
        }
        let final_cert = super::super::receipt(&receipt_path)?;
        final_cert.verify(id)?;
        ensure!(final_cert.journal.bytes == wanted, "wrong released journal");
        let existing: SuccinctReceipt<ReceiptClaim> = read_value(&prefix_path)?;
        ensure!(
            certify_split(&Arc::new(existing), &ctx, id)?
                == SystemState {
                    pc: 0,
                    merkle_root: physical
                }
                .digest(),
            "different cached seam"
        );
    }
    let stats = json!({"user_cycles":session.user_cycles,"paging_cycles":session.paging_cycles,"segments":session.segments.len(),
        "retained_split_segments":split,"tail_segments":session.segments.len()-split,"epoch":epoch,
        "image":hex::encode(id.as_bytes()),"physical_register_and_memory_root":hex::encode(physical.as_bytes()),"joins":joins,
        "segment_po2":session.segments.iter().map(|s|s.resolve().map(|p|p.po2())).collect::<Result<Vec<_>>>()?,
        "receipt_bytes":fs::metadata(&receipt_path).map(|m|m.size()).ok()});
    fs::write(
        dir.join(if prove {
            "proof-stats.json"
        } else {
            "execution.json"
        }),
        stats.to_string(),
    )?;
    println!("{stats}");
    Ok(())
}

pub fn delta(program: &Path, dir: &Path) -> Result<()> {
    let elf = fs::read(program)?;
    let program_id = compute_image_id(&elf)?;
    let receipt: SuccinctReceipt<ReceiptClaim> = read_value(&dir.join("prefix.succinct"))?;
    let expected = certify_split(&Arc::new(receipt), &VerifierContext::default(), program_id)?;
    let mut stored: MemoryImage = read_value(&dir.join("image.bin"))?;
    let params =
        hybrid::frequency_delta(&mut stored, ProgramBinary::decode(&elf)?.to_image()?, dir)?;
    let mut checked = hybrid::frequency_image(ProgramBinary::decode(&elf)?.to_image()?, dir)?;
    ensure!(
        SystemState {
            pc: 0,
            merkle_root: checked.image_id()
        }
        .digest()
            == expected,
        "unlicensed native delta"
    );
    println!("{params}");
    Ok(())
}

pub fn restore(program: &Path, dir: &Path, tape: &Path, expected: &Path) -> Result<()> {
    let elf = fs::read(program)?;
    let id = compute_image_id(&elf)?;
    let receipt: SuccinctReceipt<ReceiptClaim> = read_value(&dir.join("prefix.succinct"))?;
    let prior = certify_split(&Arc::new(receipt), &VerifierContext::default(), id)?;
    // Rebuild every supplied page from the installed program and rehash it.
    // A serialized SDK MemoryImage can contain cached internal digests.
    let mut image = hybrid::frequency_image(ProgramBinary::decode(&elf)?.to_image()?, dir)?;
    let physical = image.image_id();
    ensure!(
        prior
            == SystemState {
                pc: 0,
                merkle_root: physical
            }
            .digest(),
        "unlicensed physical input image"
    );
    let bytes = fs::read(tape)?;
    let env = ExecutorEnv::builder()
        .write_slice(&bytes)
        .segment_limit_po2(19)
        .build()?;
    let session = ExecutorImpl::new(env, image)?.run()?;
    ensure!(
        session.exit_code == ExitCode::Halted(0)
            && session.input == Digest::ZERO
            && session
                .journal
                .as_ref()
                .is_some_and(|j| j.bytes == fs::read(expected).unwrap()),
        "wrong resumed source result"
    );
    println!(
        "{}",
        json!({"original_program":hex::encode(id.as_bytes()),"restored_root":hex::encode(physical.as_bytes()),
              "input_bytes":bytes.len(),"user_cycles":session.user_cycles,"paging_cycles":session.paging_cycles,
              "segments":session.segments.len(),"output_sha256":hex::encode(sha(&fs::read(expected)?))})
    );
    Ok(())
}
