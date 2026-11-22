//! Flat control for the same raw execution. A working page map spans all its
//! segments. Only the first page values and the segment inputs cross the wire.
use super::*;
use std::collections::{BTreeMap, BTreeSet};

fn fixed<const N: usize>(r: &mut impl Read) -> Result<[u8; N]> {
    let mut b = [0; N];
    r.read_exact(&mut b)?;
    Ok(b)
}

fn number(r: &mut impl Read) -> Result<usize> {
    Ok(u32::from_be_bytes(fixed(r)?) as usize)
}

fn field(r: &mut impl Read, limit: usize) -> Result<Vec<u8>> {
    let n = number(r)?;
    ensure!(n <= limit, "oversized flat proof field");
    let mut data = vec![0; n];
    r.read_exact(&mut data)?;
    Ok(data)
}

#[derive(Deserialize)]
struct SegmentPort {
    port: PortState,
    total: u64,
    cycles: u32,
}

pub fn flat(file: &Path, po2: usize, starting_root: Option<&str>, group: bool) -> Result<()> {
    let limit = cap(po2)?;
    let bytes = fs::read(file)?;
    let profile: Profile = decode(&bytes)?;
    let profile_hash = hex::encode(Impl::hash_bytes(&bytes).as_bytes());
    let mut r = io::stdin().lock();
    ensure!(fixed::<8>(&mut r)? == *if group { b"RVgroup1" } else { b"RVflat01" }, "wrong flat/group proof format");
    let count = number(&mut r)?;
    ensure!(count > 0, "empty flat execution");
    let mut siblings = Vec::new();
    let boundary = if group { None } else {
        let post = Digest::from(fixed::<32>(&mut r)?);
        let journal = field(&mut r, 1024)?;
        let outside = number(&mut r)?;
        ensure!(outside <= MEMORY_PAGES, "oversized flat frontier");
        for _ in 0..outside {
            siblings.push(Digest::from(fixed::<32>(&mut r)?));
        }
        Some((post,journal))
    };
    let n = number(&mut r)?;
    ensure!(n > 0 && n <= MEMORY_PAGES, "invalid flat page count");
    let mut initial = BTreeMap::new();
    // Page's public deserializer checks the fixed native width.
    let mut encoded_page = vec![0; 8 + PAGE_BYTES];
    encoded_page[..8].copy_from_slice(&(PAGE_BYTES as u64).to_le_bytes());
    for _ in 0..n {
        let index = number(&mut r)?;
        ensure!(index < MEMORY_PAGES && initial.last_key_value().is_none_or(|(&old, _)| old < index as u32),
                "invalid flat page ordering");
        r.read_exact(&mut encoded_page[8..])?;
        initial.insert(index as u32, decode::<Page>(&encoded_page)?);
    }
    let mut memory = initial.clone();
    let mut seen = BTreeSet::new();
    let mut expected_port = (!group).then(PortState::default);
    let mut total = None;
    let mut output = io::stdout().lock();
    for i in 0..count {
        let meta: SegmentPort = decode(&fixed::<28>(&mut r)?)?;
        let data = field(&mut r, limit)?;
        ensure!(expected_port.is_none_or(|p| meta.port == p) && total.is_none_or(|t| t == meta.total) && meta.port.offset <= meta.total
                && data.len() as u64 <= meta.total - meta.port.offset, "different flat private input");
        total = Some(meta.total);
        let input = Input { port: meta.port, total: meta.total, cycles: meta.cycles, pages: &[], data: &data, schedule:None };
        let (run, touched, changed) = engine::flat_segment(&profile, po2, input, &mut memory)?;
        for index in touched {
            ensure!(initial.contains_key(&index), "execution touched an undeclared flat page");
            seen.insert(index);
        }
        expected_port = Some(run.after);
        if i + 1 == count {
            if let Some((_, journal)) = &boundary {
                ensure!(run.exit != "split" && run.output == Some(hex::encode(journal_digest(journal))),
                        "incorrect terminal journal or stop");
            }
        } else {
            ensure!(run.exit == "split" && run.output.is_none(), "early terminal result");
        }
        let mut info = serde_json::to_value(run)?;
        let fields = info.as_object_mut().unwrap();
        fields.insert("changed_pages".into(), json!(changed));
        fields.insert("profile".into(), json!(profile_hash));
        fields.insert("image".into(), json!(hex::encode(profile.image_id)));
        fields.insert("po2".into(), json!(po2));
        serde_json::to_writer(&mut output, &info)?;
        writeln!(output)?;
    }
    ensure!(seen.len() == initial.len() && r.read(&mut [0])? == 0, "unused flat page or trailing evidence");
    let mut rows = Vec::with_capacity(initial.len());
    for (index, before_page) in initial {
        let after_page = memory.get(&index).context("missing final flat page")?;
        let before = before_page.digest();
        let after = if before_page.data() == after_page.data() { before } else { after_page.digest() };
        rows.push((index,(before,after)));
    }
    let mut summary = json!({"segments":count,"rows":null,"anchor":null});
    if let Some((post,journal)) = &boundary {
        summary["post"] = json!(hex::encode(post));
        summary["journal"] = json!(hex::encode(journal));
    }
    if let Some(raw_pre) = starting_root {
        let (post, _) = boundary.context("group accepts a conditional memory scope")?;
        let cost = pages::verify_anchor(Digest::from_hex(raw_pre)?, post, &rows, &siblings)?;
        summary["anchor"] = json!({"pre":raw_pre, "post":hex::encode(post), "pages":rows.len(),
            "siblings":siblings.len(),"changed_pages":cost.changed_pages,"old_forks":cost.old_forks,
            "changed_forks":cost.changed_forks});
    } else {
        summary["rows"] = json!(rows.iter().map(|(i,(a,b))| (i,hex::encode(a),hex::encode(b))).collect::<Vec<_>>());
    }
    serde_json::to_writer(&mut output, &summary)?;
    writeln!(output)?;
    output.flush()?;
    Ok(())
}
