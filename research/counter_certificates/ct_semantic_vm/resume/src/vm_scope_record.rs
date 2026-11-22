//! Direct production from the pinned executable and raw guest inputs.
use super::*;
use std::collections::{BTreeMap, BTreeSet};

struct Recorder {
    profile: Profile,
    profile_hash: String,
    genesis: MemoryImage,
    image: MemoryImage,
    memory: BTreeMap<u32, Page>,
}

impl Recorder {
    fn new(program: &Path) -> Result<Self> {
        let file = fs::read(program)?;
        let binary = ProgramBinary::decode(&file)?;
        let profile = Profile::from_binary(&binary)?;
        let profile_hash = hex::encode(Impl::hash_bytes(&bincode::serialize(&profile)?).as_bytes());
        let genesis = binary.to_image()?;
        let memory = genesis.clone().into_pages();
        Ok(Self { profile, profile_hash, image: genesis.clone(), genesis, memory })
    }

    fn reset(&mut self) {
        self.image = self.genesis.clone();
        self.memory = self.genesis.clone().into_pages();
    }

    fn frame(&mut self, po2: usize, role: &str, data: &[u8], record: Option<(&Path,&[u8])>, schedule:Option<bool>) -> Result<serde_json::Value> {
        let total = data.len() as u64;
        let mut before = PortState::default();
        let mut written = BTreeSet::new();
        let mut footprint = BTreeSet::new();
        let mut segment_rows = Vec::new();
        let mut cycles = 0u64;
        let mut paging = 0u64;
        let mut count = 0u64;
        let mut scratch = [0u64;4];
        let (exit, output) = loop {
            let input = Input { port: before, total, cycles: 0, pages: &[], data: &data[usize::try_from(before.offset)?..], schedule };
            let (run, touched, dirty) = engine::discover(&self.profile, po2, input, &mut self.memory, record.is_some())?;
            if let Some(values)=run.schedule_scratch {
                for (sum,v) in scratch.iter_mut().zip(values) { *sum=sum.checked_add(v).context("scratch count overflow")?; }
            }
            written.extend(dirty);
            if let Some((folder, _)) = record {
                let mut pages = Vec::with_capacity(touched.len());
                for (index, original, _) in touched {
                    footprint.insert(index);
                    pages.push((index, original));
                }
                let packet = ScopedBurst { tag: TAG, port: before, total, cycles: run.cycles, pages,
                    data: data[usize::try_from(before.offset)?..usize::try_from(run.after.offset)?].to_vec() };
                fs::write(folder.join(format!("{count}.scope")), bincode::serialize(&packet)?)?;
                segment_rows.push(serde_json::to_value(&run)?);
            }
            before = run.after;
            cycles = cycles.checked_add(u64::from(run.cycles)).context("frame cycle overflow")?;
            paging = paging.checked_add(run.paging).context("frame paging overflow")?;
            count += 1;
            if run.exit != "split" { break (run.exit, run.output.context("missing public output")?); }
        };
        ensure!(exit == role && before.offset == total, "unexpected direct program result");
        if let Some((folder, journal)) = record {
            ensure!(output == hex::encode(journal_digest(journal)), "incorrect expected public journal");
            let proof: Vec<_> = pages::image_frontier(&mut self.image, &footprint)?.into_iter().map(hex::encode).collect();
            fs::write(folder.join("siblings.json"), serde_json::to_vec(&proof)?)?;
            fs::write(folder.join("segments.json"), serde_json::to_vec(&segment_rows)?)?;
            fs::write(folder.join("journal"), journal)?;
        }
        let pre = self.image.image_id();
        let mut changed = 0;
        for index in written {
            let value = self.memory.get(&index).context("missing execution write")?;
            if self.image.get_page(index)?.data() != value.data() {
                self.image.set_page(index, value.clone());
                changed += 1;
            }
        }
        self.image.update_digests();
        let mut summary = json!({"pre":hex::encode(pre),"post":hex::encode(self.image.image_id()),
            "before":PortState::default(),"after":before,"input_size":total,"cycles":cycles,"paging":paging,
            "segments":count,"exit":exit,"output":output,"profile":self.profile_hash,
            "image":hex::encode(self.profile.image_id),"po2":po2,"changed_pages":changed});
        if schedule.is_some() { summary["schedule_scratch"]=json!(scratch); }
        if let Some((folder, _)) = record {
            fs::write(folder.join("boundary.json"), serde_json::to_vec(&summary)?)?;
        }
        Ok(summary)
    }
}

fn raw_frame(r: &mut impl Read) -> Result<Option<Vec<u8>>> {
    let mut length = [0;4];
    if r.read(&mut length[..1])? == 0 { return Ok(None); }
    r.read_exact(&mut length[1..])?;
    let n = u64::from(u32::from_be_bytes(length));
    let mut data = Vec::new();
    r.take(n).read_to_end(&mut data)?;
    ensure!(data.len() as u64 == n, "truncated complete original input");
    Ok(Some(data))
}

pub fn direct(program: &Path, po2: usize, role: &str, dest: Option<&Path>, schedule:Option<bool>) -> Result<()> {
    ensure!(engine::DIRECT, "build the deterministic direct executor with build_sparse_replay.py --scoped");
    cap(po2)?;
    ensure!(matches!(role, "halt" | "pause"), "unknown original program role");
    let mut recorder = Recorder::new(program)?;
    let mut stdin = io::stdin().lock();
    let mut stdout = io::stdout().lock();
    if let Some(out) = dest {
        fs::create_dir_all(out)?;
        let file = out.join("profile.bin");
        let bytes = bincode::serialize(&recorder.profile)?;
        if file.exists() {
            ensure!(fs::read(&file)? == bytes, "different existing program profile");
        } else {
            fs::File::create_new(file)?.write_all(&bytes)?;
        }
    }
    for frame in 0u64.. {
        let summary = if let Some(out) = dest {
            let mut line = String::new();
            if stdin.read_line(&mut line)? == 0 { break; }
            let [input, journal]: [PathBuf;2] = serde_json::from_str(&line)?;
            let data = fs::read(input)?;
            let expected = fs::read(journal)?;
            let dir = out.join(frame.to_string());
            ensure!(!dir.exists(), "frame was already recorded");
            let partial = out.join(format!(".frame-{frame}-{}",std::process::id()));
            fs::create_dir(&partial)?;
            let result = recorder.frame(po2, role, &data, Some((&partial,&expected)), schedule);
            if let Err(err) = result {
                fs::remove_dir_all(&partial)?;
                return Err(err);
            }
            fs::rename(partial, dir)?;
            result?
        } else {
            let Some(data) = raw_frame(&mut stdin)? else { break };
            recorder.frame(po2, role, &data, None, schedule)?
        };
        serde_json::to_writer(&mut stdout, &summary)?;
        writeln!(stdout)?;
        stdout.flush()?;
        if role == "halt" { recorder.reset(); }
    }
    Ok(())
}
