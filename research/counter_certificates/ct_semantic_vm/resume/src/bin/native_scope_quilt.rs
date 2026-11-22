//! Bind the native masked roots of independently certified segments to one absolute native transition.
use anyhow::{ensure, Context, Result};
use risc0_circuit_rv32im::execute::MEMORY_PAGES;
use risc0_zkvm::sha::Digest;
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    env, fs,
    io::{BufRead, BufReader},
    path::Path,
};
#[allow(dead_code)]
#[path = "../vm_mask.rs"]
mod mask;
#[allow(dead_code)]
#[path = "../vm_pages.rs"]
mod pages;

const WIDTH: u32 = MEMORY_PAGES as u32;
mod native {
    pub(super) use super::mask::poison_levels;
    pub(super) use super::pages::{canonical, pair};
    pub(super) const WIDTH: u32 = super::WIDTH;
}
#[path = "../../../native_quilt_check.rs"]
mod core;

fn digest(s: &str) -> Result<Digest> {
    let bytes: [u8; 32] = hex::decode(s)?
        .try_into()
        .ok()
        .context("wrong native digest width")?;
    let d = Digest::from(bytes);
    ensure!(pages::canonical(&d), "noncanonical native digest");
    Ok(d)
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

fn verify(claims: &Claims, packet: &[u8]) -> Result<serde_json::Value> {
    let roots: Vec<_> = claims
        .segments
        .iter()
        .map(|p| Ok((digest(&p[0])?, digest(&p[1])?)))
        .collect::<Result<_>>()?;
    let c = core::verify(digest(&claims.pre)?, digest(&claims.post)?, &roots, packet)?;
    Ok(
        serde_json::json!({"groups":c.groups,"participants":c.participants,"outside":c.outside,
        "absolute_hashes":c.absolute_hashes,"mask_hashes":c.mask_hashes,"wire_bytes":c.wire_bytes}),
    )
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
