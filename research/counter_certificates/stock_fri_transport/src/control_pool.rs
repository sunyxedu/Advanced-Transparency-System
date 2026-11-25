use crate::native::{native_parts, suite, Proof, Reader, Table};
use anyhow::{ensure, Context, Result};
use risc0_zkp::core::digest::Digest;
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::Path,
};

pub const MAGIC: &[u8; 8] = b"SrcSet01";

fn put(out: &mut Vec<u8>, words: &[u32]) {
    for w in words {
        out.extend(w.to_le_bytes());
    }
}

pub fn read(data: &[u8], expect: &Digest) -> Result<Table> {
    use risc0_zkp::adapter::TapsProvider;
    ensure!(
        data.len() >= 52
            && &data[..8] == MAGIC
            && &data[20..52] == expect.as_bytes()
            && data.len() % 4 == 0,
        "unrelated public opening dictionary"
    );
    let n = u32::from_le_bytes(data[8..12].try_into()?) as usize;
    let cols = u32::from_le_bytes(data[12..16].try_into()?) as usize;
    let count = u32::from_le_bytes(data[16..20].try_into()?) as usize;
    ensure!(
        n.is_power_of_two()
            && n <= 1 << (risc0_zkp::MAX_CYCLES_PO2 + 2)
            && cols == risc0_circuit_recursion::CIRCUIT.code_size()
            && count > 0
            && count <= n
            && count <= (data.len() - 52) / (4 * (1 + cols)),
        "wrong public row extent"
    );
    let words: Vec<_> = data[52..]
        .chunks_exact(4)
        .map(|w| u32::from_le_bytes(w.try_into().unwrap()))
        .collect();
    let mut src = Reader(&words);
    let coords = src.take(count)?;
    ensure!(
        coords.windows(2).all(|v| v[0] < v[1]) && (coords[count - 1] as usize) < n,
        "noncanonical public row coordinates"
    );
    let indices: BTreeSet<_> = coords.iter().map(|&v| v as usize).collect();
    let mut t = Table::new(n, cols);
    let hash = suite();
    for &i in &indices {
        t.record(i, src.take(cols)?.to_vec(), hash.hashfn.as_ref())?;
    }
    let (sides, absent) = t.cut(&indices);
    for k in sides.into_iter().chain(absent) {
        let h = src.digest()?;
        ensure!(
            hash.hashfn.is_digest_valid(&h),
            "invalid public subtree hash"
        );
        t.nodes.insert(k, h);
    }
    ensure!(src.0.is_empty(), "trailing public control words");
    t.fill(&indices, hash.hashfn.as_ref())?;
    ensure!(t.root() == expect, "incorrect native code dictionary");
    Ok(t)
}

pub fn build(expected: &Digest, paths: impl Iterator<Item = String>, out: &Path) -> Result<()> {
    let mut merged: Option<Table> = None;
    let mut first: BTreeMap<usize, usize> = BTreeMap::new();
    let (mut online, mut independent, mut independent_rows) = (0, 0, 0);
    let (mut first_cap, mut first_rows) = (0, 0);
    for (when, path) in paths.enumerate() {
        let raw = fs::read(path)?;
        let (seal, tail) = native_parts(&raw)?;
        ensure!(
            tail.get(..32) == Some(expected.as_bytes()),
            "cannot pool different public programs"
        );
        let mut proof = Proof::parse(&seal)?;
        let t = proof.tables.remove(1);
        ensure!(t.root() == expected, "unrelated public code commitment");
        let root = merged.get_or_insert_with(|| Table::new(t.n, t.cols));
        ensure!(
            root.n == t.n && root.cols == t.cols,
            "different code domain"
        );
        let xs = t.rows.keys().copied().collect();
        let (sides, unseen) = t.cut(&xs);
        if when == 0 {
            first_cap = t.cap - unseen.len();
            first_rows = t.rows.len();
        }
        independent += sides.len() + unseen.len();
        independent_rows += t.rows.len();
        online += sides
            .iter()
            .chain(&unseen)
            .filter(|v| !root.nodes.contains_key(v))
            .count();
        for ix in t.rows.keys() {
            let mut i = t.n + ix;
            while i >= t.cap {
                first.entry(i).or_insert(when);
                i /= 2;
            }
        }
        for (i, h) in t.nodes {
            if let Some(old) = root.nodes.insert(i, h) {
                ensure!(old == h, "inconsistent original code node");
            }
        }
        for (i, row) in t.rows {
            if let Some(old) = root.rows.get(&i) {
                ensure!(old == &row, "inconsistent code row");
            } else {
                root.rows.insert(i, row);
            }
        }
    }
    let t = merged.context("empty control enrollment")?;
    let xs: BTreeSet<_> = t.rows.keys().copied().collect();
    let (sides, unseen) = t.cut(&xs);
    let joined = sides.len() + unseen.len();
    let final_cap = t.cap - unseen.len();
    let extra = first
        .keys()
        .filter(|&&p| match (first.get(&(2 * p)), first.get(&(2 * p + 1))) {
            (Some(l), Some(r)) => l != r,
            _ => false,
        })
        .count()
        + final_cap
        - first_cap;
    ensure!(
        online == joined + extra && extra <= xs.len() - first_rows,
        "incremental public opening identity failed"
    );
    let mut wire = MAGIC.to_vec();
    put(&mut wire, &[t.n as u32, t.cols as u32, xs.len() as u32]);
    wire.extend(expected.as_bytes());
    for &ix in &xs {
        put(&mut wire, &[ix as u32]);
    }
    for r in t.rows.values() {
        put(&mut wire, r);
    }
    for k in sides.into_iter().chain(unseen) {
        wire.extend(t.nodes[&k].as_bytes());
    }
    ensure!(
        read(&wire, expected)?.rows == t.rows,
        "did not reconstruct every genuine pooled row"
    );
    fs::write(out, wire)?;
    println!("rows={} row_uses={} independent_siblings={} online_siblings={} joint_siblings={} asynchronous_extra={}",
             xs.len(),independent_rows,independent,online,joined,extra);
    Ok(())
}
