//! A canonical cut of the SDK image tree. Only supplied pages and opaque siblings cross the wire.
use anyhow::{ensure, Context, Result};
use risc0_binfmt::{MemoryImage, Page};
use risc0_circuit_rv32im::execute::{MEMORY_PAGES, PAGE_BYTES};
use risc0_zkp::{
    core::hash::poseidon2::{poseidon2_mix, CELLS},
    field::{baby_bear::BabyBearElem, Elem},
};
use risc0_zkvm::sha::Digest;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Clone, Serialize, Deserialize)]
pub struct Cut {
    pub pages: Vec<(u32, Page)>,
    pub siblings: Vec<Digest>,
}

fn pair(left: Digest, right: Digest) -> Digest {
    let mut cells = [BabyBearElem::ZERO; CELLS];
    for (i, (&a, &b)) in left.as_words().iter().zip(right.as_words()).enumerate() {
        cells[i] = BabyBearElem::new(b);
        cells[8+i] = BabyBearElem::new(a);
    }
    poseidon2_mix(&mut cells);
    Digest::new(std::array::from_fn(|i| cells[i].as_u32()))
}

fn canonical(digest: &Digest) -> bool {
    digest.as_words().iter().all(|&v| v < 2_013_265_921)
}

enum Position {
    Open(usize),
    Opaque(u32),
    Join,
}

fn schedule(pages: &[(u32, Page)]) -> Result<Vec<Position>> {
    fn walk(pages: &[(u32, Page)], next: &mut usize, node: u32, start: u32, size: u32,
            out: &mut Vec<Position>) -> Result<()> {
        if *next == pages.len() || pages[*next].0 >= start+size {
            out.push(Position::Opaque(node));
        } else if size == 1 {
            ensure!(pages[*next].0 == start, "wrong page location");
            out.push(Position::Open(*next));
            *next += 1;
        } else {
            let half = size/2;
            walk(pages,next,2*node,start,half,out)?;
            walk(pages,next,2*node+1,start+half,half,out)?;
            out.push(Position::Join);
        }
        Ok(())
    }
    let mut next = 0;
    let mut out = Vec::new();
    walk(pages,&mut next,1,0,MEMORY_PAGES as u32,&mut out)?;
    ensure!(next == pages.len(), "unconsumed page location");
    Ok(out)
}

pub struct Opening {
    order: Vec<Position>,
    old: Vec<Digest>,
}

impl Opening {
    /// Retain already-verified child hashes whenever that actual subrange is unchanged.
    pub fn finish(&self, cut: &Cut, image: &mut MemoryImage) -> Result<(Digest,usize,usize)> {
        let mut stack = Vec::<(Digest,bool)>::new();
        let (mut changed_pages,mut changed_nodes) = (0,0);
        for (kind, &previous) in self.order.iter().zip(&self.old) {
            let value = match *kind {
                Position::Open(i) => {
                    let (index, ref old) = cut.pages[i];
                    let new = image.get_page(index)?;
                    if new.data() == old.data() { (previous,false) } else {
                        changed_pages += 1;
                        (new.digest(),true)
                    }
                }
                Position::Opaque(_) => (previous,false),
                Position::Join => {
                    let (r,cr) = stack.pop().unwrap();
                    let (l,cl) = stack.pop().unwrap();
                    if cl || cr {
                        changed_nodes += 1;
                        (pair(l,r),true)
                    } else { (previous,false) }
                }
            };
            stack.push(value);
        }
        ensure!(stack.len() == 1 && stack[0].0 == image.image_id(), "computed post-state changed outside the cut");
        Ok((stack[0].0,changed_pages,changed_nodes))
    }
}

impl Cut {
    pub fn capture(image: &mut MemoryImage) -> Result<Self> {
        let pages = image.get_page_indexes().into_iter()
            .map(|index| Ok((index, image.get_page(index)?))).collect::<Result<Vec<_>>>()?;
        let mut siblings = Vec::new();
        for pos in schedule(&pages)? {
            if let Position::Opaque(idx) = pos { siblings.push(*image.get_digest(idx)?); }
        }
        Ok(Self { pages, siblings })
    }

    pub fn initial(&self, expected: Digest) -> Result<(MemoryImage,Opening)> {
        ensure!(!self.pages.is_empty() && self.pages.len() <= MEMORY_PAGES
            && self.pages.last().unwrap().0 < MEMORY_PAGES as u32
            && self.pages.windows(2).all(|p| p[0].0 < p[1].0)
            && self.siblings.iter().all(canonical), "invalid canonical memory cut");
        let order = schedule(&self.pages)?;
        let mut image = MemoryImage::default();
        let mut old = Vec::with_capacity(order.len());
        let mut stack = Vec::new();
        let mut siblings = self.siblings.iter();
        let mut opaque = Vec::with_capacity(self.siblings.len());
        for pos in &order {
            let h = match *pos {
                Position::Open(i) => {
                    let (index, ref page) = self.pages[i];
                    ensure!(page.data().len() == PAGE_BYTES, "different page width");
                    let h = page.digest();
                    image.set_page_with_digest(index,page.clone(),h);
                    h
                }
                Position::Opaque(node) => {
                    let h = *siblings.next().context("missing opaque subtree")?;
                    opaque.push((node,h));
                    h
                }
                Position::Join => {
                    let right = stack.pop().unwrap();
                    pair(stack.pop().unwrap(),right)
                }
            };
            stack.push(h);
            old.push(h);
        }
        ensure!(siblings.next().is_none() && stack.as_slice() == [expected], "incorrect starting root or surplus siblings");
        for (node,h) in opaque { image.set_digest(node,h); }
        image.update_digests();
        ensure!(image.image_id() == expected, "different reconstructed SDK image");
        Ok((image,Opening { order, old }))
    }
}

/// The addresses are part of the public ABI of this pinned executable. No host string lookup
/// reads an unauthenticated guest page during a burst.
pub fn call_sites(user: &[u8], kernel: &[u8], names: &[&str]) -> Result<BTreeMap<u32, usize>> {
    use elf::{abi::PT_LOAD, endian::LittleEndian, ElfBytes};
    let mut sites = BTreeMap::new();
    for bytes in [user, kernel] {
        let elf = ElfBytes::<LittleEndian>::minimal_parse(bytes)?;
        for segment in elf.segments().context("missing ELF segments")?.iter().filter(|s| s.p_type == PT_LOAD) {
            let data = elf.segment_data(&segment)?;
            for (kind, name) in names.iter().enumerate() {
                let mut needle = name.as_bytes().to_vec();
                needle.push(0);
                for (offset, part) in data.windows(needle.len()).enumerate() {
                    if part == needle {
                        let addr = u32::try_from(segment.p_vaddr.checked_add(offset as u64).context("address overflow")?)?;
                        let old = sites.insert(addr, kind);
                        ensure!(old.is_none_or(|v| v == kind), "ambiguous syscall site");
                    }
                }
            }
        }
    }
    Ok(sites)
}

#[cfg(test)]
mod tests {
    use super::*;
    use risc0_binfmt::WordAddr;

    #[test]
    fn exact_cut_accepts_only_committed_pages_and_the_prescribed_siblings() {
        let mut image = MemoryImage::default();
        for (i, value) in [(1,17), (4,52), (2097155,9)] {
            let mut page = Page::default();
            page.store(WordAddr(2),value);
            image.set_page(i,page);
        }
        image.update_digests();
        let pre = image.image_id();
        let proof = Cut::capture(&mut image).unwrap();
        assert_eq!(proof.pages.len(),3);
        let (mut restored,opening) = proof.initial(pre).unwrap();
        assert_eq!(opening.finish(&proof,&mut restored).unwrap(),(pre,0,0));
        let mut changed = restored.get_page(4).unwrap();
        changed.store(WordAddr(2),123);
        restored.set_page(4,changed.clone());
        restored.update_digests();
        image.set_page(4,changed);
        image.update_digests();
        assert_eq!(opening.finish(&proof,&mut restored).unwrap(),(image.image_id(),1,22));

        let mut extra = proof.clone();
        extra.siblings.push(Digest::ZERO);
        assert!(extra.initial(pre).is_err());
        let mut altered = proof.clone();
        altered.pages[1].1 = Page::default();
        assert!(altered.initial(pre).is_err());
        let mut wrong_order = proof;
        wrong_order.pages.swap(0,1);
        assert!(wrong_order.initial(pre).is_err());
    }
}
