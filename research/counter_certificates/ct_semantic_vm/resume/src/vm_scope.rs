//! Independent execution on a declared set of pages. The final caller anchors
//! the joined page statements at its real memory boundaries.
use super::*;
use hex::FromHex;
use risc0_circuit_rv32im::execute::MEMORY_PAGES;
use risc0_zkvm::sha::{Impl, Sha256};

const TAG: [u8; 8] = *b"RVscop01";

#[derive(Serialize, Deserialize)]
struct ScopedBurst {
    tag: [u8; 8],
    port: PortState,
    total: u64,
    cycles: u32,
    pages: Vec<(u32, Page)>,
    data: Vec<u8>,
}

#[derive(Serialize)]
struct ScopedStatement {
    #[serde(flatten)]
    run: Execution,
    profile: String,
    image: String,
    po2: usize,
    rows: Vec<(u32, String, String)>,
    changed_pages: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    writes: Option<Vec<(u32, String)>>,
}

pub fn pack(original: &Path, dest: &Path) -> Result<()> {
    let b: Burst = decode(&fs::read(original)?)?;
    let scope = ScopedBurst { tag: TAG, port: b.port, total: b.total, cycles: b.cycles, pages: b.cut.pages, data: b.data };
    fs::write(dest, bincode::serialize(&scope)?)?;
    Ok(())
}

fn statement(profile: &Profile, profile_hash: &str, po2: usize, burst: ScopedBurst,
             emit_writes: bool, exact: bool) -> Result<ScopedStatement> {
    ensure!(burst.tag == TAG && !burst.pages.is_empty() && burst.pages.len() <= MEMORY_PAGES
            && (!exact || burst.pages.len() <= 1 << po2)
            && burst.pages.last().unwrap().0 < MEMORY_PAGES as u32
            && burst.pages.windows(2).all(|p| p[0].0 < p[1].0)
            && burst.pages.iter().all(|(_, page)| page.data().len() == PAGE_BYTES), "invalid scoped page table");
    let mut image = MemoryImage::default();
    let mut digests = Vec::with_capacity(burst.pages.len());
    for (index, page) in &burst.pages {
        let hash = page.digest();
        image.set_page_with_digest(*index, page.clone(), hash);
        digests.push(hash);
    }
    image.update_digests();
    let input = Input { port: burst.port, total: burst.total, cycles: burst.cycles, pages: &burst.pages, data: &burst.data };
    let (run, mut post_image, _, touched) = execute(profile, po2, input, image, true, exact)?;
    let mut rows = Vec::with_capacity(touched.len());
    let mut writes = emit_writes.then(Vec::new);
    let mut changed_pages = 0;
    for index in touched {
        let i = burst.pages.binary_search_by_key(&index, |p| p.0).unwrap();
        let before = digests[i];
        let page = post_image.get_page(index)?;
        let after = if page.data() == burst.pages[i].1.data() {
            before
        } else {
            changed_pages += 1;
            if let Some(items) = &mut writes {
                items.push((index, hex::encode(page.data())));
            }
            page.digest()
        };
        rows.push((index, hex::encode(before), hex::encode(after)));
    }
    Ok(ScopedStatement { run, profile: profile_hash.to_owned(), image: hex::encode(profile.image_id),
                         po2, rows, changed_pages, writes })
}

pub fn check(file: &Path, po2: usize, emit_writes: bool, exact: bool) -> Result<()> {
    let limit = cap(po2)?;
    let bytes = fs::read(file)?;
    let profile: Profile = decode(&bytes)?;
    let profile_hash = hex::encode(Impl::hash_bytes(&bytes).as_bytes());
    let mut input = io::stdin().lock();
    let mut output = io::stdout().lock();
    while let Some(packet) = read_frame(&mut input, limit)? {
        let stmt = statement(&profile, &profile_hash, po2, decode(&packet)?, emit_writes, exact)?;
        serde_json::to_writer(&mut output, &stmt)?;
        writeln!(output)?;
        output.flush()?;
    }
    Ok(())
}

pub fn anchor_build() -> Result<()> {
    let files: Vec<PathBuf> = serde_json::from_reader(io::stdin().lock())?;
    let mut cut = pages::UnionCut::default();
    for file in files {
        let burst: Burst = decode(&fs::read(file)?)?;
        cut.include(&burst.cut)?;
    }
    let proof: Vec<String> = cut.finish()?.into_iter().map(hex::encode).collect();
    serde_json::to_writer(io::stdout().lock(), &proof)?;
    println!();
    Ok(())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Anchor {
    pre: String,
    post: String,
    rows: Vec<(u32, String, String)>,
    siblings: Vec<String>,
}

pub fn anchor_check() -> Result<()> {
    let mut output = io::stdout().lock();
    for line in io::stdin().lock().lines() {
        let a: Anchor = serde_json::from_str(&line?)?;
        let rows = a.rows.iter().map(|(index, before, after)| Ok((*index,
            (Digest::from_hex(before)?, Digest::from_hex(after)?)))).collect::<Result<Vec<_>>>()?;
        let siblings = a.siblings.iter().map(Digest::from_hex).collect::<std::result::Result<Vec<_>, _>>()?;
        let cost = pages::verify_anchor(Digest::from_hex(&a.pre)?, Digest::from_hex(&a.post)?, &rows, &siblings)?;
        serde_json::to_writer(&mut output, &json!({"pre":a.pre,"post":a.post,"pages":rows.len(),
            "siblings":siblings.len(),"changed_pages":cost.changed_pages,"old_forks":cost.old_forks,
            "changed_forks":cost.changed_forks}))?;
        writeln!(output)?;
        output.flush()?;
    }
    Ok(())
}
