//! Shared verifier for the original and masked RV32 memory roots.
use super::native::{self, WIDTH};
use anyhow::{ensure, Context, Result};
use risc0_zkvm::sha::Digest;
use std::io::Read;
type Pair = (Digest, Digest);

fn join(left: Pair, right: Pair, hashes: &mut u64) -> Pair {
    let first = native::pair(left.0, right.0);
    *hashes += 1;
    let last = if left.0 == left.1 && right.0 == right.1 {
        first
    } else {
        *hashes += 1;
        native::pair(left.1, right.1)
    };
    (first, last)
}

#[derive(Default)]
struct Builder {
    cursor: u32,
    stack: Vec<(u32, Pair)>,
    hashes: u64,
}

impl Builder {
    fn append(&mut self, mut h: u32, mut v: Pair, poison: &[Digest]) -> Result<()> {
        ensure!(h <= WIDTH.ilog2(), "invalid native subtree height");
        let width = 1u32 << h;
        ensure!(
            self.cursor % width == 0 && self.cursor <= WIDTH - width,
            "misaligned native subtree"
        );
        self.cursor += width;
        while self.stack.last().is_some_and(|row| row.0 == h) {
            let left = self.stack.pop().unwrap().1;
            if left == (poison[h as usize], poison[h as usize]) && left == v {
                let z = poison[h as usize + 1];
                v = (z, z);
            } else {
                v = join(left, v, &mut self.hashes);
            }
            h += 1;
        }
        self.stack.push((h, v));
        Ok(())
    }

    fn gap(
        &mut self,
        stop: u32,
        poison: &[Digest],
        mut supply: impl FnMut(u32) -> Result<Digest>,
    ) -> Result<()> {
        ensure!(
            self.cursor <= stop && stop <= WIDTH,
            "overlapping or out-of-range native fragments"
        );
        while self.cursor < stop {
            let h = self
                .cursor
                .trailing_zeros()
                .min((stop - self.cursor).ilog2());
            let v = supply(h)?;
            self.append(h, (v, v), poison)?;
        }
        Ok(())
    }

    fn end(self) -> Result<Pair> {
        ensure!(
            self.cursor == WIDTH && self.stack.len() == 1 && self.stack[0].0 == WIDTH.ilog2(),
            "incomplete native roots"
        );
        Ok(self.stack[0].1)
    }
}

fn read_u32(r: &mut &[u8]) -> Result<u32> {
    let mut data = [0; 4];
    r.read_exact(&mut data)?;
    Ok(u32::from_be_bytes(data))
}
fn read_byte(r: &mut &[u8]) -> Result<u8> {
    let mut data = [0; 1];
    r.read_exact(&mut data)?;
    Ok(data[0])
}
fn read_hash(r: &mut &[u8]) -> Result<Digest> {
    let mut data = [0; 32];
    r.read_exact(&mut data)?;
    let d = Digest::from(data);
    ensure!(native::canonical(&d), "noncanonical native witness digest");
    Ok(d)
}

pub struct Counts {
    pub groups: u32,
    pub participants: u64,
    pub outside: u32,
    pub absolute_hashes: u64,
    pub mask_hashes: u64,
    pub wire_bytes: usize,
}

pub fn verify(pre: Digest, post: Digest, segments: &[Pair], packet: &[u8]) -> Result<Counts> {
    let mut r = packet
        .strip_prefix(b"NQread01")
        .context("invalid native join packet")?;
    let poison = native::poison_levels();
    let outside = read_u32(&mut r)?;
    let bytes = 32usize
        .checked_mul(outside as usize)
        .context("excessive native frontier")?;
    ensure!(bytes <= r.len(), "missing native outside hashes");
    let (mut siblings, remaining) = r.split_at(bytes);
    r = remaining;
    let groups = read_u32(&mut r)?;
    ensure!(groups <= WIDTH, "too many native fragments");
    let mut full = Builder::default();
    let mut masked: Vec<_> = (0..segments.len()).map(|_| Builder::default()).collect();
    let mut participants = 0u64;
    for _ in 0..groups {
        let base = read_u32(&mut r)?;
        let height = u32::from(read_byte(&mut r)?);
        let degree = read_u32(&mut r)?;
        ensure!(
            degree > 0 && degree as usize <= masked.len() && height <= WIDTH.ilog2(),
            "invalid participants or height"
        );
        full.gap(base, &poison, |_| read_hash(&mut siblings))?;
        let first = read_hash(&mut r)?;
        ensure!(
            first != poison[height as usize],
            "absent marker used for a present native region"
        );
        let mut value = first;
        let mut prev = None;
        for _ in 0..degree {
            let i = read_u32(&mut r)? as usize;
            ensure!(
                i < masked.len() && prev.is_none_or(|p| p < i),
                "invalid native source order"
            );
            prev = Some(i);
            let after = match read_byte(&mut r)? {
                0 => value,
                1 => {
                    let v = read_hash(&mut r)?;
                    ensure!(v != value, "duplicated unchanged native value");
                    v
                }
                _ => anyhow::bail!("invalid native change flag"),
            };
            ensure!(
                after != poison[height as usize],
                "present native region became an absent marker"
            );
            masked[i].gap(base, &poison, |h| Ok(poison[h as usize]))?;
            masked[i].append(height, (value, after), &poison)?;
            value = after;
        }
        participants += u64::from(degree);
        full.append(height, (first, value), &poison)?;
    }
    full.gap(WIDTH, &poison, |_| read_hash(&mut siblings))?;
    ensure!(
        siblings.is_empty() && r.is_empty(),
        "surplus native join evidence"
    );
    let absolute_hashes = full.hashes;
    ensure!(
        full.end()? == (pre, post),
        "different original native transition"
    );
    let mut mask_hashes = 0;
    for (mut tree, pair) in masked.into_iter().zip(segments) {
        tree.gap(WIDTH, &poison, |h| Ok(poison[h as usize]))?;
        mask_hashes += tree.hashes;
        ensure!(tree.end()? == *pair, "different native masked segment");
    }
    Ok(Counts {
        groups,
        participants,
        outside,
        absolute_hashes,
        mask_hashes,
        wire_bytes: packet.len(),
    })
}
