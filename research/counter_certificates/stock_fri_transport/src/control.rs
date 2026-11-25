use crate::native::{field, native_parts, suite, Proof, Table};
use anyhow::{ensure, Context, Result};
use risc0_zkp::core::digest::Digest;
use std::{
    collections::BTreeMap,
    fs,
    io::{BufWriter, Read, Write},
    os::unix::fs::FileExt,
    path::Path,
};

const MAGIC: &[u8; 8] = b"SrcCtrl1";
const FULL: &[u8; 8] = b"SrcRows1";
const HEADER: u64 = 52;

pub struct Control {
    pub n: usize,
    pub width: usize,
    nodes: Vec<Digest>,
    disk: Option<(fs::File, usize)>,
    pooled: Option<Table>,
    pub token: Option<[u8; 32]>,
}

impl Control {
    pub fn from_layer(n: usize, layer: Vec<Digest>, expected: &Digest) -> Result<Self> {
        let width = layer.len();
        ensure!(
            width.is_power_of_two() && n.is_power_of_two() && width <= n,
            "invalid immutable control layer"
        );
        let suite = suite();
        ensure!(
            layer.iter().all(|d| suite.hashfn.is_digest_valid(d)),
            "invalid control field digest"
        );
        let mut nodes = vec![Digest::ZERO; width];
        nodes.extend(layer);
        for i in (1..width).rev() {
            nodes[i] = *suite.hashfn.hash_pair(&nodes[2 * i], &nodes[2 * i + 1]);
        }
        ensure!(
            &nodes[1] == expected,
            "immutable control layer does not open its original root"
        );
        Ok(Self {
            n,
            width,
            nodes,
            disk: None,
            pooled: None,
            token: None,
        })
    }

    pub fn supplies(&self, index: usize) -> bool {
        if let Some(t) = &self.pooled {
            return t.nodes.contains_key(&index);
        }
        self.disk.is_some() || index < 2 * self.width
    }

    pub fn row(&self, i: usize) -> Result<Option<Vec<u32>>> {
        if let Some(t) = &self.pooled {
            return Ok(t.rows.get(&i).cloned());
        }
        if let Some((file, cols)) = &self.disk {
            ensure!(i < self.n, "unknown control coordinate");
            let start = HEADER + 32 * (2 * self.width as u64 - 1) + 4 * (i * cols) as u64;
            let mut data = vec![0u8; 4 * cols];
            file.read_exact_at(&mut data, start)?;
            return Ok(Some(
                data.chunks_exact(4)
                    .map(|w| u32::from_le_bytes(w.try_into().unwrap()))
                    .collect(),
            ));
        }
        Ok(None)
    }

    pub fn get(&self, index: usize) -> Result<Option<Digest>> {
        if let Some(t) = &self.pooled {
            return Ok(t.nodes.get(&index).copied());
        }
        if let Some((file, _)) = &self.disk {
            let hash = suite();
            ensure!(
                index > 0 && index < 2 * self.n,
                "unknown registered code node"
            );
            if index < 2 * self.width {
                let mut bytes = [0; 32];
                file.read_exact_at(&mut bytes, HEADER + 32 * (index as u64 - 1))?;
                let d = Digest::from(bytes);
                ensure!(
                    hash.hashfn.is_digest_valid(&d),
                    "invalid locally supplied digest"
                );
                return Ok(Some(d));
            }
            if index >= self.n {
                let row = self
                    .row(index - self.n)?
                    .context("missing public code row")?;
                return Ok(Some(*hash.hashfn.hash_elem_slice(&field(&row)?)));
            }
            return Ok(Some(*hash.hashfn.hash_pair(
                &self.get(2 * index)?.unwrap(),
                &self.get(2 * index + 1)?.unwrap(),
            )));
        }
        Ok(self.nodes.get(index).copied())
    }

    pub fn has_row(&self, i: usize) -> bool {
        self.disk.is_some()
            || self
                .pooled
                .as_ref()
                .is_some_and(|t| t.rows.contains_key(&i))
    }

    pub fn write_full(
        &self,
        path: &Path,
        planes: &[Vec<risc0_zkp::field::baby_bear::BabyBearElem>],
    ) -> Result<()> {
        ensure!(
            self.disk.is_none() && planes.iter().all(|v| v.len() == self.n),
            "different public table domain"
        );
        let mut f = BufWriter::new(fs::File::create(path)?);
        f.write_all(FULL)?;
        f.write_all(&(self.n as u32).to_le_bytes())?;
        f.write_all(&(self.width as u32).to_le_bytes())?;
        f.write_all(&(planes.len() as u32).to_le_bytes())?;
        f.write_all(self.nodes[1].as_bytes())?;
        for h in &self.nodes[1..] {
            f.write_all(h.as_bytes())?;
        }
        let mut row = vec![0; 4 * planes.len()];
        for i in 0..self.n {
            for (slot, p) in row.chunks_exact_mut(4).zip(planes) {
                slot.copy_from_slice(&p[i].as_u32_montgomery().to_le_bytes());
            }
            f.write_all(&row)?;
        }
        f.flush()?;
        Ok(())
    }

    pub fn write(&self, path: &Path) -> Result<()> {
        let mut buf = MAGIC.to_vec();
        buf.extend((self.n as u32).to_le_bytes());
        buf.extend((self.width as u32).to_le_bytes());
        for h in &self.nodes[self.width..] {
            buf.extend(h.as_bytes());
        }
        fs::write(path, buf)?;
        Ok(())
    }

    pub fn read(path: &Path, expected: &Digest) -> Result<Self> {
        let mut file = fs::File::open(path)?;
        let mut tag = [0; 8];
        file.read_exact(&mut tag)?;
        if &tag == crate::control_pool::MAGIC {
            use sha2::{Digest as _, Sha256};
            let mut data = tag.to_vec();
            file.read_to_end(&mut data)?;
            let t = crate::control_pool::read(&data, expected)?;
            let token = Sha256::digest(&data).into();
            return Ok(Self {
                n: t.n,
                width: t.cap,
                nodes: vec![],
                disk: None,
                pooled: Some(t),
                token: Some(token),
            });
        }
        if &tag == FULL {
            let mut meta = [0; 44];
            file.read_exact(&mut meta)?;
            let n = u32::from_le_bytes(meta[..4].try_into()?) as usize;
            let width = u32::from_le_bytes(meta[4..8].try_into()?) as usize;
            let cols = u32::from_le_bytes(meta[8..12].try_into()?) as usize;
            ensure!(
                width.is_power_of_two()
                    && n.is_power_of_two()
                    && width <= n
                    && &meta[12..] == expected.as_bytes(),
                "different original public control bank"
            );
            use risc0_zkp::adapter::TapsProvider;
            ensure!(
                cols == risc0_circuit_recursion::CIRCUIT.code_size(),
                "unexpected recursion code columns"
            );
            ensure!(
                file.metadata()?.len()
                    == HEADER + 32 * (2 * width as u64 - 1) + 4 * (n as u64) * (cols as u64),
                "incomplete local control table"
            );
            return Ok(Self {
                n,
                width,
                nodes: vec![],
                disk: Some((file, cols)),
                pooled: None,
                token: None,
            });
        }
        let mut data = tag.to_vec();
        file.read_to_end(&mut data)?;
        ensure!(
            data.len() >= 16 && &data[..8] == MAGIC,
            "wrong installed control bank"
        );
        let n = u32::from_le_bytes(data[8..12].try_into()?) as usize;
        let width = u32::from_le_bytes(data[12..16].try_into()?) as usize;
        ensure!(
            width.checked_mul(32) == Some(data.len() - 16),
            "bad complete control row extent"
        );
        let cells = data[16..]
            .chunks_exact(32)
            .map(|b| {
                Digest::new(std::array::from_fn(|i| {
                    u32::from_le_bytes(b[4 * i..4 * i + 4].try_into().unwrap())
                }))
            })
            .collect();
        Self::from_layer(n, cells, expected)
    }
}

/// A donor may be untrusted. The complete level must independently reproduce the installed root.
pub fn harvest(
    root: &Digest,
    wanted: usize,
    paths: impl Iterator<Item = String>,
    path: &Path,
) -> Result<usize> {
    ensure!(
        wanted.is_power_of_two(),
        "requested public level must have power-of-two width"
    );
    let mut known = BTreeMap::new();
    let mut domain = None;
    let mut count = 0;
    for file in paths {
        let raw = fs::read(file)?;
        let (raw_seal, tail) = native_parts(&raw)?;
        if tail.get(..32) != Some(root.as_bytes()) {
            continue;
        }
        let proof = Proof::parse(&raw_seal)?;
        let code = &proof.tables[1];
        ensure!(
            code.root() == root && wanted <= code.n,
            "wrong control donor"
        );
        if let Some(n) = domain {
            ensure!(n == code.n, "inconsistent code domain");
        } else {
            domain = Some(code.n);
        }
        for (&i, &h) in code.nodes.range(wanted..2 * wanted) {
            if let Some(previous) = known.insert(i, h) {
                ensure!(h == previous, "changed immutable control cell");
            }
        }
        count += 1;
        if known.len() == wanted {
            break;
        }
    }
    ensure!(
        known.len() == wanted,
        "incomplete original control layer: {}/{}",
        known.len(),
        wanted
    );
    Control::from_layer(
        domain.context("no control donors")?,
        known.into_values().collect(),
        root,
    )?
    .write(path)?;
    Ok(count)
}
