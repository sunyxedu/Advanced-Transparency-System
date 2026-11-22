//! Independently replay bounded RV32 segments from canonical page openings and the permitted private input.
use anyhow::{bail, ensure, Context, Result};
use bincode::Options;
use risc0_binfmt::{ExitCode, MemoryImage, Page, ProgramBinary};
use risc0_circuit_rv32im::{execute::{CycleLimit, Executor, PAGE_BYTES, RESERVED_CYCLES, USER_REGS_ADDR}, TerminateState, MAX_INSN_CYCLES};
use risc0_zkvm::{sha::{Digest, Digestible}, MaybePruned, Output};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use serde_json::json;
use std::{env, fs, io::{self, BufRead, Read, Write}, path::{Path, PathBuf}};

#[path = "../vm_pages.rs"]
mod pages;
#[path = "../vm_io.rs"]
mod ports;
#[path = "../vm_scope.rs"]
mod scope;
use pages::Cut;
use ports::{PortState, Ports, Profile};

#[derive(Serialize, Deserialize)]
struct Burst {
    pre: Digest,
    port: PortState,
    total: u64,
    cycles: u32,
    cut: Cut,
    data: Vec<u8>,
}

#[derive(Serialize)]
struct Statement {
    pre: String,
    post: String,
    siblings: usize,
    changed_pages: usize,
    changed_forks: usize,
    #[serde(flatten)]
    run: Execution,
}

#[derive(Serialize)]
struct Execution {
    before: PortState,
    after: PortState,
    input_size: u64,
    cycles: u32,
    paging: u64,
    pages: usize,
    exit: &'static str,
    output: Option<String>,
    #[serde(skip_serializing_if="Option::is_none")]
    schedule_scratch: Option<[u64;4]>,
}

fn decode<T: DeserializeOwned>(bytes: &[u8]) -> Result<T> {
    Ok(bincode::DefaultOptions::new().with_fixint_encoding().with_limit(bytes.len() as u64)
        .reject_trailing_bytes().deserialize(bytes)?)
}

fn journal_digest(bytes: &[u8]) -> Digest {
    Output { journal: MaybePruned::Value(bytes.to_vec()), assumptions: MaybePruned::Pruned(Digest::ZERO) }.digest()
}

#[derive(Clone, Copy)]
struct Input<'a> {
    port: PortState,
    total: u64,
    cycles: u32,
    pages: &'a [(u32, Page)],
    data: &'a [u8],
    // None runs the ordinary ABI, false reports counters, true enforces the guard.
    schedule: Option<bool>,
}

fn validate_input(po2: usize, input: Input<'_>, exact_pages: bool) -> Result<()> {
    ensure!((15..=20).contains(&po2) && input.cycles > 0 && (input.cycles as usize) <= 1 << po2,
            "invalid RV32 burst budget");
    ensure!((!exact_pages || input.pages.len() <= 1 << po2) && input.port.offset <= input.total
            && input.data.len() as u64 <= input.total-input.port.offset, "invalid page count or private input");
    // The host ABI peeks at user registers only. These share the authenticated suspend page.
    ensure!(input.pages.binary_search_by_key(&(USER_REGS_ADDR.0/(PAGE_BYTES as u32)), |p| p.0).is_ok(),
            "missing host register page");
    Ok(())
}

fn execute(profile: &Profile, po2: usize, input: Input<'_>, mut image: MemoryImage, check_all: bool, exact_pages: bool)
    -> Result<(Execution, MemoryImage, Digest, Vec<u32>)> {
    validate_input(po2, input, exact_pages)?;
    let host = Ports::new(profile, input.data, input.total, input.port)?;
    let pre = image.image_id();
    let mut actual = None;
    let result = Executor::new(image, &host, None, vec![], None).run(
        po2, MAX_INSN_CYCLES, CycleLimit::Soft(u64::from(input.cycles)), |s| {
            ensure!(actual.is_none(), "replay exceeded a single segment");
            let indices = s.partial_image.get_page_indexes();
            let allowed = if exact_pages {
                indices.iter().copied().eq(input.pages.iter().map(|p| p.0))
            } else {
                indices.iter().all(|i| input.pages.binary_search_by_key(i, |p| p.0).is_ok())
            };
            ensure!(allowed, "execution used a different page cut");
            actual = Some((s.claim, indices));
            Ok(())
        })?;
    let (actual, indices) = actual.context("missing replayed execution")?;
    let claim = &result.claim;
    ensure!(result.segments == 1 && result.user_cycles == u64::from(input.cycles)
            && result.user_cycles+result.paging_cycles <= 1 << po2
            && claim.pre_state == pre && claim.input == Digest::ZERO
            && actual.pre_state == claim.pre_state && actual.post_state == claim.post_state
            && actual.terminate_state == claim.terminate_state && actual.output == claim.output,
            "incorrect execution extent or state");
    let run = execution_output(input, po2, indices.len(), result.paging_cycles, claim.terminate_state,
        claim.output, host.state(), check_all)?;
    Ok((run, result.post_image, claim.post_state, indices.into_iter().collect()))
}

fn execution_output(input: Input<'_>, po2: usize, pages: usize, paging: u64,
                    stop: Option<TerminateState>, output: Option<Digest>, after: PortState, check_all: bool)
    -> Result<Execution> {
    if check_all {
        ensure!(after.offset-input.port.offset == input.data.len() as u64, "unused segment input bytes");
    }
    let exit = match stop {
        None => {
            // In the pinned ISA resume dirties the register page before the first instruction.
            // Suspend and commit only store PC, mode and registers on that already-dirty page.
            ensure!(output.is_none() && u64::from(input.cycles)+paging+RESERVED_CYCLES as u64
                    > ((1usize << po2)-MAX_INSN_CYCLES) as u64, "premature or noncanonical interior split");
            "split"
        }
        Some(t) => {
            ensure!(output.is_some() && after.offset == input.total, "incomplete terminal input or output");
            match ExitCode::from_pair(t.a0.into(),t.a1.into())? {
                ExitCode::Halted(0) => "halt",
                ExitCode::Paused(0) => "pause",
                _ => bail!("unsuccessful guest termination"),
            }
        }
    };
    Ok(Execution { before: input.port, after, input_size: input.total, cycles: input.cycles,
                   paging, pages, exit, output: output.map(hex::encode), schedule_scratch: None })
}

fn replay(profile: &Profile, po2: usize, burst: &Burst, witness: &[u8], check_all: bool) -> Result<Statement> {
    let input = Input { port: burst.port, total: burst.total, cycles: burst.cycles, pages: &burst.cut.pages, data: witness, schedule:None };
    validate_input(po2, input, true)?;
    let (image, opening) = burst.cut.initial(burst.pre)?;
    let (run, mut final_image, expected, _) = execute(profile, po2, input, image, check_all, true)?;
    let (post, changed_pages, changed_forks) = opening.finish(&burst.cut, &mut final_image)?;
    ensure!(post == expected, "different verified ending image");
    Ok(Statement { pre: hex::encode(burst.pre), post: hex::encode(post), siblings: burst.cut.siblings.len(),
        changed_pages, changed_forks, run })
}

fn read_frame<R: Read>(input: &mut R, limit: usize) -> Result<Option<Vec<u8>>> {
    let mut len = [0; 4];
    if input.read(&mut len[..1])? == 0 { return Ok(None); }
    input.read_exact(&mut len[1..])?;
    let n = u32::from_be_bytes(len) as usize;
    ensure!(n > 0 && n <= limit, "invalid detached witness extent");
    let mut buf = vec![0; n];
    input.read_exact(&mut buf)?;
    Ok(Some(buf))
}

fn cap(po2: usize) -> Result<usize> {
    ensure!((15..=20).contains(&po2), "unsupported RV32 segment profile");
    Ok((1 << po2)*(PAGE_BYTES + 32*22 + 64))
}

fn record(program: &Path, po2: usize, expected_exit: &str, out: &Path) -> Result<()> {
    let limit = cap(po2)?;
    ensure!(matches!(expected_exit, "pause" | "halt"), "invalid program role");
    fs::create_dir_all(out)?;
    let bytes = fs::read(program)?;
    let binary = ProgramBinary::decode(&bytes)?;
    let profile = Profile::from_binary(&binary)?;
    fs::write(out.join("profile.bin"), bincode::serialize(&profile)?)?;
    let initial = binary.to_image()?;
    let mut previous: Option<MemoryImage> = None;
    for (frame, line) in io::stdin().lock().lines().enumerate() {
        let [input, expected]: [PathBuf; 2] = serde_json::from_str(&line?)?;
        let data = fs::read(input)?;
        let journal = fs::read(expected)?;
        let total = data.len() as u64;
        let mut image = previous.take().unwrap_or_else(||initial.clone());
        let start = image.image_id();
        let host = Ports::new(&profile, &data, total, PortState::default())?;
        let dir = out.join(frame.to_string());
        fs::create_dir_all(&dir)?;
        let mut cursor = PortState::default();
        let mut end = start;
        let mut statements = Vec::new();
        let result = Executor::new(image, &host, None, vec![], None).run(po2,MAX_INSN_CYCLES,CycleLimit::None,|mut s| {
            ensure!(s.claim.pre_state == end && s.index == statements.len() as u64, "unlinked emitted segment");
            let mut burst = Burst { pre: end, port: cursor, total, cycles: s.suspend_cycle,
                cut: Cut::capture(&mut s.partial_image)?, data: Vec::new() };
            let row = replay(&profile,po2,&burst,&data[cursor.offset as usize..],false)?;
            ensure!(row.post == hex::encode(s.claim.post_state) && row.run.output == s.claim.output.map(hex::encode)
                && row.run.paging == u64::from(s.paging_cycles), "independent sparse replay differs from original execution");
            burst.data = data[cursor.offset as usize..row.run.after.offset as usize].to_vec();
            cursor = row.run.after;
            end = s.claim.post_state;
            let packed = bincode::serialize(&burst)?;
            ensure!(packed.len() <= limit, "encoded witness exceeds public profile");
            fs::write(dir.join(format!("{}.part", statements.len())), packed)?;
            statements.push(row);
            Ok(())
        })?;
        let last = statements.last().context("empty frame")?;
        ensure!(last.run.exit == expected_exit && last.run.output == Some(hex::encode(journal_digest(&journal)))
            && result.claim.post_state == end && result.segments == statements.len() as u64
            && host.state() == cursor && cursor.offset == total, "incorrect complete VM frame");
        fs::write(dir.join("segments.json"),serde_json::to_vec(&statements)?)?;
        fs::write(dir.join("journal"),&journal)?;
        println!("{}",json!({"frame":frame,"segments":statements.len(),"cycles":result.user_cycles,"paging":result.paging_cycles,
                             "pre":hex::encode(start),"post":hex::encode(end),"exit":last.run.exit}));
        if expected_exit == "pause" { previous = Some(result.post_image); }
    }
    Ok(())
}

fn main() -> Result<()> {
    let args: Vec<_> = env::args().skip(1).collect();
    match args.as_slice() {
        [action, program, po2, role] if matches!(action.as_str(),"scope-genesis"|"scope-genesis-safe"|"scope-genesis-audit") =>
            scope::direct(Path::new(program), po2.parse()?, role, None, scope::schedule_mode(action))?,
        [action, program, po2, role, dest] if action == "scope-record" =>
            scope::direct(Path::new(program), po2.parse()?, role, Some(Path::new(dest)), None)?,
        [action, profile, po2] if action == "scope-flat" || action == "scope-group" =>
            scope::flat(Path::new(profile), po2.parse()?, None, action == "scope-group")?,
        [action, profile, po2, pre] if action == "scope-flat" =>
            scope::flat(Path::new(profile), po2.parse()?, Some(pre.as_str()), false)?,
        [action] if action == "scope-anchor-build" => scope::anchor_build()?,
        [action] if action == "scope-anchor" => scope::anchor_check()?,
        [action, original, dest] if action == "scope-pack" =>
            scope::pack(Path::new(original), Path::new(dest))?,
        [action, file, size] if matches!(action.as_str(), "scope-check" | "scope-check-full" | "scope-check-cover" |
                                         "scope-check-safe" | "scope-check-audit") =>
            scope::check(Path::new(file), size.parse()?, matches!(action.as_str(),"scope-check-full"|"scope-check-cover"),
                         action != "scope-check-cover",scope::schedule_mode(action))?,
        [action, binary, out] if action == "profile" => {
            let packed = fs::read(binary)?;
            let p = Profile::from_binary(&ProgramBinary::decode(&packed)?)?;
            fs::write(out,bincode::serialize(&p)?)?;
            println!("{}",json!({"root":hex::encode(p.root),"image":hex::encode(p.image_id),"sites":p.sites}));
        }
        [action, program, size, role, dir] if action == "record" =>
            record(Path::new(program),size.parse()?,role,Path::new(dir))?,
        [action, file, size] if action == "check" => {
            let po2 = size.parse()?;
            let limit = cap(po2)?;
            let profile: Profile = decode(&fs::read(file)?)?;
            let mut input = io::stdin().lock();
            let mut output = io::stdout().lock();
            while let Some(payload) = read_frame(&mut input,limit)? {
                let burst: Burst = decode(&payload)?;
                let stmt = replay(&profile,po2,&burst,&burst.data,true)?;
                serde_json::to_writer(&mut output,&stmt)?;
                writeln!(output)?;
                output.flush()?;
            }
        }
        _ => bail!("expected profile PROGRAM OUT, record PROGRAM PO2 pause|halt OUT, check PROFILE PO2, \
                    scope-pack OLD NEW, scope-check[-full|-cover] PROFILE PO2, scope-flat PROFILE PO2 [PRE], \
                    scope-group PROFILE PO2, scope-anchor[-build], scope-record PROGRAM PO2 pause|halt OUT, \
                    or scope-genesis PROGRAM PO2 pause|halt"),
    }
    Ok(())
}
