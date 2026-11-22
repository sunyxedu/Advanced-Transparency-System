//! Bind the native masked roots of independently certified segments to one absolute native transition.
use anyhow::{ensure, Context, Result};
use risc0_circuit_rv32im::execute::MEMORY_PAGES;
use risc0_zkvm::sha::Digest;
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    env, fs,
    io::{BufRead, BufReader, Read},
    path::Path,
};
#[allow(dead_code)]
#[path = "../vm_mask.rs"]
mod mask;
#[allow(dead_code)]
#[path = "../vm_pages.rs"]
mod pages;

const WIDTH: u32 = MEMORY_PAGES as u32;
type Pair = (Digest, Digest);

fn digest(s: &str) -> Result<Digest> {
    let bytes: [u8; 32] = hex::decode(s)?
        .try_into()
        .ok()
        .context("wrong native digest width")?;
    let d = Digest::from(bytes);
    ensure!(pages::canonical(&d), "noncanonical native digest");
    Ok(d)
}

fn join(left: Pair, right: Pair, hashes: &mut u64) -> Pair {
    let first = pages::pair(left.0, right.0);
    *hashes += 1;
    let last = if left.0 == left.1 && right.0 == right.1 {
        first
    } else {
        *hashes += 1;
        pages::pair(left.1, right.1)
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

#[derive(Deserialize)]
struct Anchor {
    pre: String,
    post: String,
    siblings: Vec<String>,
}

#[derive(Deserialize, Serialize)]
struct Claims {
    pre: String,
    post: String,
    segments: Vec<[String; 2]>,
}

struct Region {
    base: u32,
    height: u32,
    first: Digest,
    effects: Vec<(u32, Digest)>,
}

impl Region {
    fn compatible(&self, other: &Self) -> bool {
        let width = 1u32 << self.height;
        self.height == other.height
            && self.base % (2 * width) == 0
            && self.base + width == other.base
            && self.effects.len() == other.effects.len()
            && self
                .effects
                .iter()
                .zip(&other.effects)
                .all(|(a, b)| a.0 == b.0)
    }

    fn combine(self, other: Self) -> Self {
        let mut l = self.first;
        let mut r = other.first;
        let first = pages::pair(l, r);
        let mut current = first;
        let mut effects = Vec::with_capacity(self.effects.len());
        for ((i, a), (_, b)) in self.effects.into_iter().zip(other.effects) {
            if (l, r) != (a, b) {
                current = pages::pair(a, b);
            }
            effects.push((i, current));
            (l, r) = (a, b);
        }
        Self {
            base: self.base,
            height: self.height + 1,
            first,
            effects,
        }
    }
}

fn encode(regions: &[Region], outside: &[String]) -> Result<Vec<u8>> {
    let mut out = b"NQread01".to_vec();
    out.extend(u32::try_from(outside.len())?.to_be_bytes());
    for h in outside {
        out.extend(digest(h)?.as_bytes());
    }
    out.extend(u32::try_from(regions.len())?.to_be_bytes());
    for group in regions {
        out.extend(group.base.to_be_bytes());
        out.push(group.height as u8);
        out.extend(u32::try_from(group.effects.len())?.to_be_bytes());
        out.extend(group.first.as_bytes());
        let mut previous = group.first;
        for &(src, value) in &group.effects {
            out.extend(src.to_be_bytes());
            out.push(u8::from(previous != value));
            if previous != value {
                out.extend(value.as_bytes());
            }
            previous = value;
        }
    }
    Ok(out)
}

fn prepare(rows: &Path, anchor: Anchor, singles: bool) -> Result<(Claims, Vec<u8>)> {
    let mut claims = Claims {
        pre: anchor.pre,
        post: anchor.post,
        segments: Vec::new(),
    };
    let mut pages = BTreeMap::<u32, Region>::new();
    let poison = mask::poison_levels();
    for line in BufReader::new(fs::File::open(rows)?).lines() {
        let i = u32::try_from(claims.segments.len())?;
        let decoded: Vec<(u32, String, String)> = serde_json::from_str(&line?)?;
        let mut leaf = Vec::with_capacity(decoded.len());
        for (index, a, b) in decoded {
            let pair = (digest(&a)?, digest(&b)?);
            ensure!(
                index < WIDTH && leaf.last().is_none_or(|&(p, _)| p < index),
                "invalid input page order"
            );
            ensure!(
                pair.0 != poison[0] && pair.1 != poison[0],
                "absent marker used as a present page"
            );
            let region = pages.entry(index).or_insert_with(|| Region {
                base: index,
                height: 0,
                first: pair.0,
                effects: Vec::new(),
            });
            ensure!(
                region.effects.last().map_or(region.first, |x| x.1) == pair.0,
                "disagreeing native segment boundary"
            );
            region.effects.push((i, pair.1));
            leaf.push((index, pair));
        }
        let (a, b) = if leaf.is_empty() {
            (*poison.last().unwrap(), *poison.last().unwrap())
        } else {
            mask::roots(&leaf)?
        };
        claims.segments.push([hex::encode(a), hex::encode(b)]);
    }
    let mut regions: Vec<Region> = Vec::new();
    for mut item in pages.into_values() {
        while !singles && regions.last().is_some_and(|x| x.compatible(&item)) {
            item = regions.pop().unwrap().combine(item);
        }
        regions.push(item);
    }
    Ok((claims, encode(&regions, &anchor.siblings)?))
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
    ensure!(pages::canonical(&d), "noncanonical native witness digest");
    Ok(d)
}

#[derive(Serialize)]
struct Counts {
    groups: u32,
    participants: u64,
    outside: u32,
    absolute_hashes: u64,
    mask_hashes: u64,
    wire_bytes: usize,
}

fn verify(claims: &Claims, packet: &[u8]) -> Result<Counts> {
    let mut r = packet
        .strip_prefix(b"NQread01")
        .context("invalid native join packet")?;
    let poison = mask::poison_levels();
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
    let mut masked: Vec<_> = (0..claims.segments.len())
        .map(|_| Builder::default())
        .collect();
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
        full.end()? == (digest(&claims.pre)?, digest(&claims.post)?),
        "different original native transition"
    );
    let mut mask_hashes = 0;
    for (mut tree, pair) in masked.into_iter().zip(&claims.segments) {
        tree.gap(WIDTH, &poison, |h| Ok(poison[h as usize]))?;
        mask_hashes += tree.hashes;
        ensure!(
            tree.end()? == (digest(&pair[0])?, digest(&pair[1])?),
            "different native masked segment"
        );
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

fn main() -> Result<()> {
    let args: Vec<_> = env::args().skip(1).collect();
    let report = match args.as_slice() {
        [mode, rows, anchor, claims_path, proof] if mode == "prepare" || mode == "singleton" => {
            let (claims, packet) = prepare(
                Path::new(rows),
                serde_json::from_reader(fs::File::open(anchor)?)?,
                mode == "singleton",
            )?;
            let result = verify(&claims, &packet)?;
            fs::write(claims_path, serde_json::to_vec(&claims)?)?;
            fs::write(proof, packet)?;
            result
        }
        [mode, claims, proof] if mode == "verify" => verify(
            &serde_json::from_reader(fs::File::open(claims)?)?,
            &fs::read(proof)?,
        )?,
        _ => anyhow::bail!("use prepare|singleton ROWS ANCHOR CLAIMS PROOF or verify CLAIMS PROOF"),
    };
    println!("{}", serde_json::to_string(&report)?);
    Ok(())
}
