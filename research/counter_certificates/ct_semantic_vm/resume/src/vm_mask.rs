//! Native page and node encodings with a fixed impossible page preimage.
use anyhow::{ensure, Result};
use risc0_circuit_rv32im::execute::{MEMORY_PAGES, PAGE_BYTES};
use risc0_zkp::{core::hash::poseidon2::unpadded_hash, field::{baby_bear::BabyBearElem, Elem}};
use risc0_zkvm::sha::Digest;

use super::pages::{canonical, pair, schedule, Position};

pub fn poison_levels() -> Vec<Digest> {
    // Page::digest absorbs exactly PAGE_BYTES/2 little-endian 16-bit limbs
    // with this field sponge. No byte page has 65,536 as its final limb.
    let mut limbs = vec![BabyBearElem::ZERO; PAGE_BYTES / 2];
    *limbs.last_mut().unwrap() = BabyBearElem::new(65536);
    let mut digest = Digest::new(unpadded_hash(limbs.iter()).map(|x| x.as_u32()));
    let mut levels = vec![digest];
    for _ in 0..MEMORY_PAGES.ilog2() {
        digest = pair(digest, digest);
        levels.push(digest);
    }
    levels
}

pub fn frontier<T>(rows: &[(u32,T)]) -> Result<Vec<Digest>> {
    ensure!(!rows.is_empty() && rows.last().unwrap().0 < MEMORY_PAGES as u32
            && rows.windows(2).all(|p|p[0].0 < p[1].0), "invalid masked page positions");
    let levels = poison_levels();
    let mut siblings = Vec::new();
    for step in schedule(rows)? {
        if let Position::Opaque(i) = step {
            siblings.push(levels[(MEMORY_PAGES.ilog2() - i.ilog2()) as usize]);
        }
    }
    Ok(siblings)
}

pub fn roots(rows: &[(u32,(Digest,Digest))]) -> Result<(Digest,Digest)> {
    ensure!(rows.iter().all(|(_, (a,b))|canonical(a) && canonical(b)), "noncanonical native masked page digest");
    let outside = frontier(rows)?;
    let mut outside = outside.into_iter();
    let mut stack = Vec::<(Digest,Digest)>::new();
    for step in schedule(rows)? {
        let value = match step {
            Position::Open(i) => rows[i].1,
            Position::Opaque(_) => {
                let h = outside.next().unwrap();
                (h,h)
            }
            Position::Join => {
                let (rb,ra) = stack.pop().unwrap();
                let (lb,la) = stack.pop().unwrap();
                let before = pair(lb,rb);
                let after = if lb == la && rb == ra { before } else { pair(la,ra) };
                (before,after)
            }
        };
        stack.push(value);
    }
    Ok(stack.pop().unwrap())
}

#[cfg(test)]
mod tests {
    use super::*;
    use risc0_binfmt::{Page, WordAddr};

    #[test]
    fn field_sponge_accepts_real_limb_sequence_and_distinguishes_sentinel() {
        let mut page = Page::default();
        page.store(WordAddr(0), 0x01020304);
        page.store(WordAddr(PAGE_BYTES as u32 / 4 - 1), 0xF1E2D3C4);
        let limbs: Vec<_> = page.data().chunks_exact(2).map(|p| BabyBearElem::new(u16::from_le_bytes([p[0],p[1]]) as u32)).collect();
        assert_eq!(page.digest(),Digest::new(unpadded_hash(limbs.iter()).map(|x|x.as_u32())));
        assert_ne!(poison_levels()[0],page.digest());
        assert_ne!(poison_levels()[0],Page::default().digest());
    }
}
