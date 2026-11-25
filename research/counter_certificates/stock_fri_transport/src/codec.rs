use crate::algebra;
use crate::control::Control;
use crate::native::{Proof, Reader, Suite, Table, Transcript, BASE_ORDER, WIDTH};
use anyhow::{ensure, Context, Result};
use risc0_circuit_recursion::CircuitImpl;
use risc0_zkp::adapter::CircuitInfo;
use risc0_zkp::core::digest::Digest;
use risc0_zkp::field::{baby_bear::BabyBearExtElem as Ext, ExtElem};
use risc0_zkp::{FRI_FOLD, QUERIES};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Native,
    Cap,
    Forward,
    Roots,
    Positions,
    State,
}

impl Mode {
    pub const ALL: [Self; 6] = [
        Self::Native,
        Self::Cap,
        Self::Forward,
        Self::Roots,
        Self::Positions,
        Self::State,
    ];
    pub fn name(self) -> &'static str {
        ["native", "cap", "forward", "roots", "positions", "state"][self as usize]
    }
    pub fn parse(value: &str) -> Result<Self> {
        Self::ALL
            .into_iter()
            .find(|m| m.name() == value)
            .context("unknown receipt transport")
    }
    fn caps(self) -> bool {
        matches!(self, Self::Cap | Self::Forward)
    }
    fn known(self) -> bool {
        matches!(
            self,
            Self::Forward | Self::Roots | Self::Positions | Self::State
        )
    }
}

/// Rice-coded successive gaps cost at most k*floor(log2(D/k))+3k bits.
fn encode_indices(xs: &BTreeSet<usize>, domain: usize) -> Vec<u8> {
    let mut bytes = vec![xs.len() as u8];
    let low = (domain / xs.len()).ilog2() as usize;
    let mut off = 0;
    let mut bit = |value: usize| {
        if off % 8 == 0 {
            bytes.push(0);
        }
        let index = bytes.len() - 1;
        bytes[index] |= ((value & 1) as u8) << (off % 8);
        off += 1;
    };
    let mut start = 0;
    for &x in xs {
        let gap = x - start;
        for j in 0..low {
            bit(gap >> j);
        }
        for _ in 0..(gap >> low) {
            bit(1);
        }
        bit(0);
        start = x + 1;
    }
    bytes
}

fn decode_indices(bytes: &[u8], domain: usize) -> Result<BTreeSet<usize>> {
    let (&count, bits) = bytes.split_first().context("missing geometry")?;
    let k = usize::from(count);
    ensure!(k > 0 && k <= QUERIES && k <= domain, "bad query count");
    let low = (domain / k).ilog2() as usize;
    ensure!(
        bits.len() <= (k * (low + 3)).div_ceil(8),
        "oversized query geometry"
    );
    let mut off = 0;
    let mut bit = || -> Result<usize> {
        let b = *bits.get(off / 8).context("incomplete query geometry")?;
        let value = usize::from((b >> (off % 8)) & 1);
        off += 1;
        Ok(value)
    };
    let mut result = BTreeSet::new();
    let mut start = 0;
    for _ in 0..k {
        let mut gap = 0;
        for j in 0..low {
            gap |= bit()? << j;
        }
        while bit()? != 0 {
            gap += 1 << low;
        }
        let x = start + gap;
        ensure!(x < domain, "query coordinate beyond domain");
        result.insert(x);
        start = x + 1;
    }
    ensure!(
        encode_indices(&result, domain) == bytes,
        "noncanonical geometry"
    );
    Ok(result)
}

fn projected(xs: &BTreeSet<usize>, n: usize) -> BTreeSet<usize> {
    xs.iter().map(|x| x % n).collect()
}

fn append_openings(
    t: &Table,
    prev: &BTreeSet<usize>,
    fold: bool,
    mode: Mode,
    bank: Option<&Control>,
    out: &mut Vec<u32>,
) {
    let xs = projected(prev, t.n);
    for &idx in &xs {
        let words = &t.rows[&idx];
        if bank.is_some_and(|b| b.has_row(idx)) {
            continue;
        }
        if fold && mode.known() {
            for (j, &w) in words.iter().enumerate() {
                if !prev.contains(&(idx + (j % FRI_FOLD) * t.n)) {
                    out.push(w);
                }
            }
        } else {
            out.extend(words);
        }
    }
    let (mut sides, unseen) = t.cut(&xs);
    if !mode.caps() {
        sides.extend(unseen);
    }
    for id in sides {
        if !bank.is_some_and(|b| b.supplies(id)) {
            out.extend(t.nodes[&id].as_words());
        }
    }
}

pub fn encode(
    p: &Proof,
    mode: Mode,
    control: &Digest,
    bank: Option<&Control>,
) -> Result<(Vec<u8>, Vec<u32>)> {
    ensure!(
        p.tables[1].root() == control,
        "receipt control field differs from committed code"
    );
    if let Some(b) = bank {
        ensure!(
            mode != Mode::Native && b.n == p.tables[1].n && b.width >= p.tables[1].cap,
            "unsupported public control extent"
        );
    }
    if mode == Mode::Native {
        return Ok((vec![], p.emit()));
    }
    let xs: BTreeSet<_> = p.order.iter().copied().collect();
    let mut out = p.globals.clone();
    out.extend(&p.taps);
    if mode.caps() {
        out.extend(&p.final_poly);
        for (i, t) in p.tables.iter().enumerate() {
            if i != 1 || bank.is_none() {
                t.cap_words(&mut out);
            }
        }
    } else if mode == Mode::State {
        let hash = crate::native::suite();
        let state = crate::coins::state(p, &hash)?;
        ensure!(
            crate::coins::order(&state, p.tables[0].n)? == p.order,
            "non-stock squeezing state"
        );
        out.extend(state);
    } else if mode == Mode::Roots {
        for (i, t) in p.tables.iter().enumerate() {
            if i != 1 {
                out.extend(t.root().as_words());
            }
        }
        let fs = Transcript::new(&p.globals)?;
        let d = fs
            .suite
            .hashfn
            .hash_elem_slice(&crate::native::field(&p.final_poly)?);
        out.extend(d.as_words());
    }
    let mut prev = xs.clone();
    for (i, t) in p.tables.iter().enumerate() {
        append_openings(
            t,
            &prev,
            i >= 4,
            mode,
            if i == 1 { bank } else { None },
            &mut out,
        );
        prev = projected(&prev, t.n);
    }
    if !mode.caps() {
        out.extend(algebra::high_coefficients(
            &p.final_poly,
            p.degree,
            prev.len(),
        ));
    }
    let geometry = if mode == Mode::Positions {
        encode_indices(&xs, p.tables[0].n)
    } else {
        vec![]
    };
    Ok((geometry, out))
}

fn earlier(fs: &mut Transcript, roots: &[Digest], taps: &[u32]) -> Result<(Ext, Ext)> {
    let mut z = None;
    for id in BASE_ORDER {
        let challenge = fs.base_root(id, &roots[id]);
        if id == 3 {
            z = challenge;
        }
    }
    Ok((z.context("missing DEEP challenge")?, fs.taps(taps)?))
}

fn open_table(
    t: &mut Table,
    prev: &BTreeSet<usize>,
    goals: Option<&BTreeMap<usize, Ext>>,
    src: &mut Reader,
    mode: Mode,
    fs: &Transcript,
    bank: Option<&Control>,
    packed: bool,
) -> Result<BTreeSet<usize>> {
    let xs = projected(prev, t.n);
    for &idx in &xs {
        let mut row = Vec::with_capacity(t.cols);
        if let Some(data) = bank.map(|b| b.row(idx)).transpose()?.flatten() {
            row = data;
        } else if let Some(known) = goals {
            for lane in 0..WIDTH {
                for k in 0..FRI_FOLD {
                    if let Some(value) = known.get(&(idx + k * t.n)) {
                        row.push(value.subelems()[lane].as_u32_montgomery());
                    } else {
                        row.push(src.take(1)?[0]);
                    }
                }
            }
        } else {
            row.extend(src.take(t.cols)?);
        }
        if packed {
            t.queue_row(idx, row)?;
        } else {
            t.record(idx, row, fs.suite.hashfn.as_ref())?;
        }
    }
    let (mut sides, unseen) = t.cut(&xs);
    if !mode.caps() {
        sides.extend(unseen);
    }
    for n in sides {
        let d = match bank.map(|b| b.get(n)).transpose()?.flatten() {
            Some(d) => d,
            None => src.digest()?,
        };
        ensure!(
            fs.suite.hashfn.is_digest_valid(&d),
            "invalid transported Merkle word"
        );
        ensure!(t.nodes.insert(n, d).is_none(), "duplicate compact boundary");
    }
    if packed {
        t.finish_queued(fs.suite.hashfn.as_ref())?;
    } else {
        t.fill(&xs, fs.suite.hashfn.as_ref())?;
    }
    Ok(xs)
}

pub fn decode(
    words: &[u32],
    geometry: &[u8],
    mode: Mode,
    control: &Digest,
    suite: &Suite,
    bank: Option<&Control>,
    packed: bool,
    capture: Option<&mut Option<crate::playback::Calls>>,
) -> Result<Vec<u32>> {
    if mode == Mode::Native {
        ensure!(geometry.is_empty(), "unexpected geometry");
        return Ok(words.to_vec());
    }
    let mut src = Reader(words);
    let mut p = Proof::shape(src.take(CircuitImpl::OUTPUT_SIZE + 1)?)?;
    if let Some(b) = bank {
        ensure!(
            b.n == p.tables[1].n && b.width >= p.tables[1].cap,
            "different preprocessed control scope"
        );
    }
    p.taps = src.take(Proof::tap_words())?.to_vec();
    let mut fs = Transcript::using(&p.globals, suite.clone())?;
    let domain = p.tables[0].n;
    let mut seeds = Vec::new();
    let mut held_coins = None;
    let xs = if mode == Mode::Positions {
        decode_indices(geometry, domain)?
    } else if mode == Mode::State {
        ensure!(geometry.is_empty(), "unexpected coordinate prelude");
        let state = src.take(crate::coins::SIZE)?.to_vec();
        let order = crate::coins::order(&state, domain)?;
        held_coins = Some(state);
        order.into_iter().collect()
    } else {
        ensure!(geometry.is_empty(), "unexpected announced indices");
        let last = if mode.caps() {
            p.final_poly = src.take(WIDTH * p.degree)?.to_vec();
            for (i, t) in p.tables.iter_mut().enumerate() {
                if let Some(b) = bank.filter(|_| i == 1) {
                    for cell in 1..2 * t.cap {
                        t.nodes
                            .insert(cell, b.get(cell)?.context("missing code cap")?);
                    }
                } else {
                    t.read_cap(&mut src, fs.suite.hashfn.as_ref())?;
                }
                seeds.push(*t.root());
            }
            *fs.suite
                .hashfn
                .hash_elem_slice(&crate::native::field(&p.final_poly)?)
        } else {
            for i in 0..p.tables.len() {
                seeds.push(if i == 1 { *control } else { src.digest()? });
            }
            src.digest()?
        };
        ensure!(
            seeds
                .iter()
                .chain([&last])
                .all(|d| fs.suite.hashfn.is_digest_valid(d)),
            "invalid Fiat-Shamir commitment"
        );
        let mut bootstrap = Transcript::using(&p.globals, suite.clone())?;
        earlier(&mut bootstrap, &seeds, &p.taps)?;
        for root in &seeds[4..] {
            bootstrap.fold_root(root);
        }
        bootstrap.rng.mix(&last);
        (0..QUERIES)
            .map(|_| bootstrap.rng.random_bits(domain.ilog2() as usize) as usize)
            .collect()
    };
    for (i, t) in p.tables[..4].iter_mut().enumerate() {
        open_table(
            t,
            &xs,
            None,
            &mut src,
            mode,
            &fs,
            if i == 1 { bank } else { None },
            packed,
        )?;
    }
    let root: Vec<_> = p.tables[..4].iter().map(|t| *t.root()).collect();
    ensure!(&root[1] == control, "wrong original recursion control");
    let (z, mix) = earlier(&mut fs, &root, &p.taps)?;
    let mut goals = if mode.known() {
        algebra::first(&p, &xs, z, mix)?
    } else {
        BTreeMap::new()
    };
    let mut prev = xs.clone();
    for t in &mut p.tables[4..] {
        let incoming = mode.known().then_some(&goals);
        prev = open_table(t, &prev, incoming, &mut src, mode, &fs, None, packed)?;
        let mix = fs.fold_root(t.root());
        if mode.known() {
            goals = algebra::fold(t, mix)?;
        }
    }
    if !mode.caps() {
        let saved = p.degree.min(goals.len());
        p.final_poly =
            algebra::restore_polynomial(src.take(WIDTH * (p.degree - saved))?, p.degree, &goals)?;
    }
    ensure!(src.0.is_empty(), "trailing transported native words");
    p.order = fs.queries(&p.final_poly, domain)?;
    let actual: BTreeSet<_> = p.order.iter().copied().collect();
    ensure!(
        actual == xs,
        "announced queries disagree with original Fiat-Shamir transcript"
    );
    if !seeds.is_empty() {
        ensure!(
            seeds.iter().zip(&p.tables).all(|(r, t)| r == t.root()),
            "unreproduced Merkle seed"
        );
    }
    if let Some(state) = held_coins {
        ensure!(
            crate::coins::state(&p, suite)? == state,
            "unreproduced Fiat-Shamir state"
        );
    }
    if let Some(store) = capture {
        *store = Some(crate::playback::Calls::from_proof(&p));
    }
    Ok(p.emit())
}
