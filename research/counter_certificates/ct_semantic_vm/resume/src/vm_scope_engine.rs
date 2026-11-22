//! Portable reference implementation using the unmodified SDK.
use super::*;
use std::collections::BTreeMap;

pub(super) const DIRECT: bool = false;

pub(super) fn discover(_: &Profile, _: usize, _: Input<'_>, _: &mut BTreeMap<u32, Page>, _: bool)
    -> Result<(Execution, Vec<(u32, Page, Page)>, Vec<u32>)> {
    bail!("direct production requires build_sparse_replay.py --scoped")
}

pub(super) fn project(profile: &Profile, po2: usize, input: Input<'_>, exact: bool)
    -> Result<(Execution, Vec<(usize, Digest, Page)>)> {
    ensure!(input.schedule.is_none(),"schedule guard requires the scoped SDK build");
    let mut image = MemoryImage::default();
    let mut digests = Vec::with_capacity(input.pages.len());
    for (index, page) in input.pages {
        let hash = page.digest();
        image.set_page_with_digest(*index, page.clone(), hash);
        digests.push(hash);
    }
    image.update_digests();
    let (run, mut final_image, _, touched) = execute(profile, po2, input, image, true, exact)?;
    let mut rows = Vec::with_capacity(touched.len());
    for index in touched {
        let i = input.pages.binary_search_by_key(&index, |p| p.0).unwrap();
        rows.push((i, digests[i], final_image.get_page(index)?));
    }
    Ok((run, rows))
}

pub(super) fn flat_segment(profile: &Profile, po2: usize, input: Input<'_>, memory: &mut BTreeMap<u32, Page>)
    -> Result<(Execution, Vec<u32>, usize)> {
    let cover: Vec<_> = memory.iter().map(|(&i, page)| (i, page.clone())).collect();
    let (run, result) = project(profile, po2, Input { pages: &cover, ..input }, false)?;
    let mut touched = Vec::with_capacity(result.len());
    let mut changed = 0;
    for (pos, _, after) in result {
        let (index, before) = &cover[pos];
        touched.push(*index);
        if before.data() != after.data() {
            memory.insert(*index, after);
            changed += 1;
        }
    }
    Ok((run, touched, changed))
}
