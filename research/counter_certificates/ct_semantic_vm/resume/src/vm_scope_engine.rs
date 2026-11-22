//! Portable reference implementation using the unmodified SDK.
use super::*;

pub(super) fn project(profile: &Profile, po2: usize, input: Input<'_>, exact: bool)
    -> Result<(Execution, Vec<(usize, Digest, Page)>)> {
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
