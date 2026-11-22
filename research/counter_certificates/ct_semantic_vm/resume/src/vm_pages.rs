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
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Serialize, Deserialize)]
pub struct Cut {
    pub pages: Vec<(u32, Page)>,
    pub siblings: Vec<Digest>,
}

pub(crate) fn pair(left: Digest, right: Digest) -> Digest {
    let mut cells = [BabyBearElem::ZERO; CELLS];
    for (i, (&a, &b)) in left.as_words().iter().zip(right.as_words()).enumerate() {
        cells[i] = BabyBearElem::new(b);
        cells[8+i] = BabyBearElem::new(a);
    }
    poseidon2_mix(&mut cells);
    Digest::new(std::array::from_fn(|i| cells[i].as_u32()))
}

pub(crate) fn canonical(digest: &Digest) -> bool {
    digest.as_words().iter().all(|&v| v < 2_013_265_921)
}

pub(crate) enum Position {
    Open(usize),
    Opaque(u32),
    Join,
}

pub(crate) fn schedule<T>(pages: &[(u32, T)]) -> Result<Vec<Position>> {
    fn walk<T>(pages: &[(u32, T)], next: &mut usize, node: u32, start: u32, size: u32,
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

/// Native SDK frontier for the union of several chronological partial executions.
/// A subtree outside the union retains its initial value throughout the interval.
#[derive(Default)]
pub struct UnionCut {
    pages: BTreeSet<u32>,
    outside: BTreeMap<u32, Digest>,
}

impl UnionCut {
    pub fn include(&mut self, cut: &Cut) -> Result<()> {
        ensure!(!cut.pages.is_empty() && cut.pages.last().unwrap().0 < MEMORY_PAGES as u32
                && cut.pages.windows(2).all(|p| p[0].0 < p[1].0), "invalid historical segment pages");
        self.pages.extend(cut.pages.iter().map(|p| p.0));
        let mut supplied = cut.siblings.iter();
        for pos in schedule(&cut.pages)? {
            if let Position::Opaque(node) = pos {
                let value = *supplied.next().context("missing historical sibling")?;
                ensure!(canonical(&value), "noncanonical historical sibling");
                self.outside.entry(node).or_insert(value);
            }
        }
        ensure!(supplied.next().is_none(), "unused historical sibling");
        Ok(())
    }

    pub fn finish(self) -> Result<Vec<Digest>> {
        if self.pages.is_empty() { return Ok(Vec::new()); }
        let keys: Vec<_> = self.pages.into_iter().map(|i| (i, ())).collect();
        let mut output = Vec::new();
        for pos in schedule(&keys)? {
            if let Position::Opaque(node) = pos {
                output.push(*self.outside.get(&node).context("missing union frontier node")?);
            }
        }
        Ok(output)
    }
}

pub struct AnchorCost {
    pub changed_pages: usize,
    pub old_forks: usize,
    pub changed_forks: usize,
}

pub fn image_frontier(image: &mut MemoryImage, indices: &BTreeSet<u32>) -> Result<Vec<Digest>> {
    if indices.is_empty() { return Ok(Vec::new()); }
    let keys: Vec<_> = indices.iter().map(|&i| (i, ())).collect();
    let mut siblings = Vec::new();
    for op in schedule(&keys)? {
        if let Position::Opaque(i) = op { siblings.push(*image.get_digest(i)?); }
    }
    Ok(siblings)
}

pub fn verify_anchor(pre: Digest, post: Digest, rows: &[(u32, (Digest, Digest))], siblings: &[Digest])
    -> Result<AnchorCost> {
    ensure!(canonical(&pre) && canonical(&post) && siblings.iter().all(canonical)
            && rows.iter().all(|(i, (old, new))| *i < MEMORY_PAGES as u32 && canonical(old) && canonical(new))
            && rows.windows(2).all(|p| p[0].0 < p[1].0), "invalid native scope anchor");
    let mut work = AnchorCost { changed_pages: 0, old_forks: 0, changed_forks: 0 };
    if rows.is_empty() {
        ensure!(pre == post && siblings.is_empty(), "different empty-scope memory states");
        return Ok(work);
    }
    let mut outside = siblings.iter();
    let mut stack = Vec::new();
    for pos in schedule(rows)? {
        let (old, new) = match pos {
            Position::Open(i) => {
                let (old, new) = rows[i].1;
                work.changed_pages += usize::from(old != new);
                (old, new)
            }
            Position::Opaque(_) => {
                let h = *outside.next().context("missing native union sibling")?;
                (h, h)
            }
            Position::Join => {
                let (right_old, right_new) = stack.pop().unwrap();
                let (left_old, left_new) = stack.pop().unwrap();
                let before = pair(left_old, right_old);
                work.old_forks += 1;
                let after = if left_old == left_new && right_old == right_new {
                    before
                } else {
                    work.changed_forks += 1;
                    pair(left_new, right_new)
                };
                (before, after)
            }
        };
        stack.push((old, new));
    }
    ensure!(outside.next().is_none() && stack.as_slice() == [(pre, post)], "incorrect native union roots or unused sibling");
    Ok(work)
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

    fn subset(image: &mut MemoryImage, indices: &[u32]) -> Cut {
        let pages: Vec<_> = indices.iter().map(|&i| (i,image.get_page(i).unwrap())).collect();
        let mut siblings = Vec::new();
        for step in schedule(&pages).unwrap() {
            if let Position::Opaque(i) = step {
                siblings.push(*image.get_digest(i).unwrap());
            }
        }
        Cut { pages, siblings }
    }

    #[test]
    fn joined_scopes_use_one_shared_native_frontier_across_changes() {
        let mut image = MemoryImage::default();
        let zero = Page::default().digest();
        let initial = image.image_id();
        let mut first = Page::default();
        first.store(WordAddr(1),19);
        let mut last = Page::default();
        last.store(WordAddr(1),37);
        let a = subset(&mut image, &[1, 13]);
        image.set_page(1,first.clone());
        image.update_digests();
        let b = subset(&mut image, &[1, 6]);
        image.set_page(6,last.clone());
        image.update_digests();
        let final_root = image.image_id();
        let rows = [(1,(zero,first.digest())),(6,(zero,last.digest())),(13,(zero,zero))];
        let mut collector = UnionCut::default();
        collector.include(&a).unwrap();
        collector.include(&b).unwrap();
        let proof = collector.finish().unwrap();
        let stats = verify_anchor(initial,final_root,&rows,&proof).unwrap();
        assert_eq!(stats.changed_pages,2);
        assert_eq!(stats.old_forks,rows.len()+proof.len()-1);
        assert!(verify_anchor(initial,final_root,&rows[..2],&proof).is_err());
        assert!(verify_anchor(initial,final_root,&rows,&proof[1..]).is_err());
        assert!(verify_anchor(initial,final_root,&rows,&[proof.clone(),vec![zero]].concat()).is_err());
        assert!(verify_anchor(initial,initial,&rows,&proof).is_err());
    }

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
