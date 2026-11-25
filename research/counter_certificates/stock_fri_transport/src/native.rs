use anyhow::{ensure, Context, Result};
use risc0_circuit_recursion::{CircuitImpl, CIRCUIT};
use risc0_zkp::adapter::{CircuitInfo, TapsProvider, PROOF_SYSTEM_INFO};
use risc0_zkp::core::digest::Digest;
use risc0_zkp::core::hash::{hash_suite_from_name, HashFn, HashSuite, Rng};
use risc0_zkp::field::baby_bear::{BabyBear, BabyBearElem as Fp, BabyBearExtElem as Ext, P};
use risc0_zkp::field::ExtElem;
use risc0_zkp::{FRI_FOLD, INV_RATE, MAX_CYCLES_PO2, QUERIES};
use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, BTreeSet};

pub type Suite = HashSuite<BabyBear>;
pub type Hash = dyn HashFn<BabyBear>;
pub const WIDTH: usize = 4;
const FINAL_DEGREE: usize = 256;
pub const BASE_ORDER: [usize; 4] = [1, 2, 0, 3];

pub struct Reader<'a>(pub &'a [u32]);

impl<'a> Reader<'a> {
    pub fn take(&mut self, n: usize) -> Result<&'a [u32]> {
        let (head, rest) = self
            .0
            .split_at_checked(n)
            .context("truncated native word stream")?;
        self.0 = rest;
        Ok(head)
    }

    pub fn digest(&mut self) -> Result<Digest> {
        Ok(Digest::new(self.take(8)?.try_into()?))
    }
}

pub fn field(words: &[u32]) -> Result<Vec<Fp>> {
    ensure!(words.iter().all(|&w| w < P), "invalid Baby Bear word");
    Ok(words.iter().copied().map(Fp::new_raw).collect())
}

pub fn extensions(words: &[u32]) -> Result<Vec<Ext>> {
    ensure!(words.len() % WIDTH == 0, "unaligned extension elements");
    Ok(field(words)?
        .chunks_exact(WIDTH)
        .map(|cs| Ext::from_subelems(cs.iter().copied()))
        .collect())
}

pub fn suite() -> Suite {
    hash_suite_from_name("poseidon2").expect("stock Poseidon2 suite")
}

pub fn native_parts(receipt: &[u8]) -> Result<(Vec<u32>, &[u8])> {
    ensure!(
        receipt.get(..4) == Some(&1u32.to_le_bytes()),
        "expected stock succinct receipt"
    );
    let count = u64::from_le_bytes(
        receipt
            .get(4..12)
            .context("truncated original receipt")?
            .try_into()?,
    );
    let bytes = usize::try_from(count)?
        .checked_mul(4)
        .context("seal size overflow")?;
    let (seal, tail) = receipt[12..]
        .split_at_checked(bytes)
        .context("truncated original seal")?;
    let words = seal
        .chunks_exact(4)
        .map(|b| u32::from_le_bytes(b.try_into().unwrap()))
        .collect();
    Ok((words, tail))
}

pub fn receipt_bytes(words: &[u32], tail: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(12 + 4 * words.len() + tail.len());
    out.extend(1u32.to_le_bytes());
    out.extend((words.len() as u64).to_le_bytes());
    for w in words {
        out.extend(w.to_le_bytes());
    }
    out.extend(tail);
    out
}

pub struct Transcript {
    pub suite: Suite,
    pub rng: Box<dyn Rng<BabyBear>>,
}

impl Transcript {
    pub fn new(globals: &[u32]) -> Result<Self> {
        Self::using(globals, suite())
    }

    pub fn using(globals: &[u32], suite: Suite) -> Result<Self> {
        let mut rng = suite.rng.new_rng();
        for info in [PROOF_SYSTEM_INFO, CircuitImpl::CIRCUIT_INFO] {
            rng.mix(&suite.hashfn.hash_elem_slice(&info.encode()));
        }
        rng.mix(&suite.hashfn.hash_elem_slice(&field(globals)?));
        Ok(Self { suite, rng })
    }

    pub fn base_root(&mut self, id: usize, root: &Digest) -> Option<Ext> {
        self.rng.mix(root);
        match id {
            2 => {
                for _ in 0..CircuitImpl::MIX_SIZE {
                    self.rng.random_elem();
                }
                None
            }
            0 | 3 => Some(self.rng.random_ext_elem()),
            _ => None,
        }
    }

    pub fn taps(&mut self, taps: &[u32]) -> Result<Ext> {
        self.rng
            .mix(&self.suite.hashfn.hash_ext_elem_slice(&extensions(taps)?));
        Ok(self.rng.random_ext_elem())
    }

    pub fn fold_root(&mut self, root: &Digest) -> Ext {
        self.rng.mix(root);
        self.rng.random_ext_elem()
    }

    pub fn queries(&mut self, final_poly: &[u32], domain: usize) -> Result<Vec<usize>> {
        self.rng
            .mix(&self.suite.hashfn.hash_elem_slice(&field(final_poly)?));
        Ok((0..QUERIES)
            .map(|_| self.rng.random_bits(domain.ilog2() as usize) as usize)
            .collect())
    }
}

pub struct Table {
    pub n: usize,
    pub cols: usize,
    pub cap: usize,
    pub nodes: BTreeMap<usize, Digest>,
    pub rows: BTreeMap<usize, Vec<u32>>,
    evaluated_parents: BTreeSet<usize>,
}

impl Table {
    pub fn new(n: usize, cols: usize) -> Self {
        let cap = 1usize << QUERIES.min(n / 2).max(1).ilog2();
        Self {
            n,
            cols,
            cap,
            nodes: BTreeMap::new(),
            rows: BTreeMap::new(),
            evaluated_parents: BTreeSet::new(),
        }
    }

    fn insert(&mut self, i: usize, d: Digest) -> Result<()> {
        match self.nodes.entry(i) {
            Entry::Vacant(e) => {
                e.insert(d);
            }
            Entry::Occupied(e) => {
                ensure!(e.get() == &d, "conflicting original Merkle node");
            }
        }
        Ok(())
    }

    pub fn read_cap(&mut self, src: &mut Reader, hash: &Hash) -> Result<()> {
        for i in self.cap..2 * self.cap {
            let d = src.digest()?;
            ensure!(hash.is_digest_valid(&d), "invalid cap digest");
            self.insert(i, d)?;
        }
        self.build_top(hash)
    }

    pub fn build_top(&mut self, hash: &Hash) -> Result<()> {
        for i in (1..self.cap).rev() {
            if self.evaluated_parents.contains(&i) {
                continue;
            }
            let d = *hash.hash_pair(
                self.nodes.get(&(2 * i)).context("missing cap cell")?,
                self.nodes.get(&(2 * i + 1)).context("missing cap cell")?,
            );
            self.insert(i, d)?;
            self.evaluated_parents.insert(i);
        }
        Ok(())
    }

    pub fn cap_words(&self, out: &mut Vec<u32>) {
        for i in self.cap..2 * self.cap {
            out.extend(self.nodes[&i].as_words());
        }
    }

    pub fn root(&self) -> &Digest {
        &self.nodes[&1]
    }

    pub fn record(&mut self, ix: usize, data: Vec<u32>, hash: &Hash) -> Result<()> {
        ensure!(ix < self.n && data.len() == self.cols, "bad original row");
        if let Some(old) = self.rows.get(&ix) {
            ensure!(old == &data, "conflicting repeated query row");
            return Ok(());
        }
        let d = *hash.hash_elem_slice(&field(&data)?);
        self.insert(self.n + ix, d)?;
        self.rows.insert(ix, data);
        Ok(())
    }

    pub fn queue_row(&mut self, ix: usize, data: Vec<u32>) -> Result<()> {
        ensure!(
            ix < self.n && data.len() == self.cols,
            "bad native row extent"
        );
        match self.rows.entry(ix) {
            Entry::Vacant(entry) => {
                entry.insert(data);
            }
            Entry::Occupied(entry) => {
                ensure!(entry.get() == &data, "conflicting repeated native row")
            }
        }
        Ok(())
    }

    fn read_branch(&mut self, ix: usize, src: &mut Reader, hash: &Hash) -> Result<()> {
        self.record(ix, src.take(self.cols)?.to_vec(), hash)?;
        let mut n = self.n + ix;
        while n >= 2 * self.cap {
            let other = src.digest()?;
            ensure!(hash.is_digest_valid(&other), "invalid native sibling");
            self.insert(n ^ 1, other)?;
            n >>= 1;
            if !self.evaluated_parents.contains(&n) {
                let d = *hash.hash_pair(&self.nodes[&(2 * n)], &self.nodes[&(2 * n + 1)]);
                self.insert(n, d)?;
                self.evaluated_parents.insert(n);
            }
        }
        Ok(())
    }

    fn queue_branch(&mut self, ix: usize, src: &mut Reader, hash: &Hash) -> Result<()> {
        self.queue_row(ix, src.take(self.cols)?.to_vec())?;
        let mut n = self.n + ix;
        while n >= 2 * self.cap {
            let sibling = src.digest()?;
            ensure!(hash.is_digest_valid(&sibling), "invalid native sibling");
            self.insert(n ^ 1, sibling)?;
            n /= 2;
        }
        Ok(())
    }

    fn emit_branch(&self, ix: usize, out: &mut Vec<u32>) {
        out.extend(&self.rows[&ix]);
        let mut n = self.n + ix;
        while n >= 2 * self.cap {
            out.extend(self.nodes[&(n ^ 1)].as_words());
            n >>= 1;
        }
    }

    pub fn cut(&self, positions: &BTreeSet<usize>) -> (Vec<usize>, Vec<usize>) {
        let mut live: BTreeSet<_> = positions.iter().map(|p| p + self.n).collect();
        let mut sides = vec![];
        while *live.first().expect("nonempty stock queries") >= 2 * self.cap {
            for &v in &live {
                if !live.contains(&(v ^ 1)) {
                    sides.push(v ^ 1);
                }
            }
            live = live.iter().map(|i| i / 2).collect();
        }
        let absent = (self.cap..2 * self.cap)
            .filter(|i| !live.contains(i))
            .collect();
        (sides, absent)
    }

    pub fn fill(&mut self, positions: &BTreeSet<usize>, hash: &Hash) -> Result<()> {
        let mut live: BTreeSet<_> = positions.iter().map(|p| p + self.n).collect();
        while *live.first().expect("nonempty stock queries") >= 2 * self.cap {
            live = live.iter().map(|i| i / 2).collect();
            for &i in &live {
                let d = *hash.hash_pair(
                    self.nodes
                        .get(&(2 * i))
                        .context("missing left native child")?,
                    self.nodes
                        .get(&(2 * i + 1))
                        .context("missing right native child")?,
                );
                self.insert(i, d)?;
            }
        }
        self.build_top(hash)
    }

    fn batch_parents(&mut self, parents: &[usize], hash: &Hash) -> Result<()> {
        let inputs: Result<Vec<_>> = parents
            .iter()
            .map(|p| {
                Ok((
                    *self
                        .nodes
                        .get(&(2 * p))
                        .context("missing batched left digest")?,
                    *self
                        .nodes
                        .get(&(2 * p + 1))
                        .context("missing batched right digest")?,
                ))
            })
            .collect();
        for (&p, digest) in parents
            .iter()
            .zip(crate::batch_hash::pairs(&inputs?, hash, true)?)
        {
            self.insert(p, digest)?;
            self.evaluated_parents.insert(p);
        }
        Ok(())
    }

    // Even when a child was supplied as another query's sibling, evaluate its
    // opened preimage and check the supplied literal before recording the edge.
    pub fn finish_queued(&mut self, hash: &Hash) -> Result<()> {
        let indices: Vec<_> = self.rows.keys().copied().collect();
        let inputs: Vec<_> = self.rows.values().map(Vec::as_slice).collect();
        let leaves = crate::batch_hash::rows(&inputs, hash, true)?;
        let mut active = Vec::with_capacity(indices.len());
        for (&ix, leaf) in indices.iter().zip(leaves) {
            self.insert(self.n + ix, leaf)?;
            active.push(self.n + ix);
        }
        while active[0] >= 2 * self.cap {
            for id in &mut active {
                *id /= 2;
            }
            active.dedup();
            self.batch_parents(&active, hash)?;
        }
        if !self.evaluated_parents.contains(&1) {
            let mut start = self.cap / 2;
            while start > 0 {
                let layer: Vec<_> = (start..2 * start).collect();
                self.batch_parents(&layer, hash)?;
                start /= 2;
            }
        }
        Ok(())
    }
}

pub struct Proof {
    pub globals: Vec<u32>,
    pub taps: Vec<u32>,
    pub final_poly: Vec<u32>,
    pub tables: Vec<Table>,
    pub order: Vec<usize>,
    pub degree: usize,
}

impl Proof {
    pub fn shape(globals: &[u32]) -> Result<Self> {
        ensure!(
            globals.len() == CircuitImpl::OUTPUT_SIZE + 1,
            "bad native globals"
        );
        let po2 = globals[CircuitImpl::OUTPUT_SIZE] as usize;
        ensure!(
            (1..=MAX_CYCLES_PO2).contains(&po2),
            "unsupported original degree"
        );
        let mut degree = 1 << po2;
        let domain = INV_RATE * degree;
        let taps = CIRCUIT.get_taps();
        let mut tables: Vec<_> = (0..3)
            .map(|g| Table::new(domain, taps.group_size(g)))
            .collect();
        tables.push(Table::new(domain, INV_RATE * WIDTH));
        while degree > FINAL_DEGREE {
            degree /= FRI_FOLD;
            tables.push(Table::new(INV_RATE * degree, FRI_FOLD * WIDTH));
        }
        Ok(Self {
            globals: globals.to_vec(),
            taps: vec![],
            final_poly: vec![],
            tables,
            order: vec![],
            degree,
        })
    }

    pub fn tap_words() -> usize {
        (CIRCUIT.get_taps().tap_size() + INV_RATE * WIDTH) * WIDTH
    }

    pub fn parse(words: &[u32]) -> Result<Self> {
        Self::parse_with_batch(words, false)
    }

    pub fn parse_with_batch(words: &[u32], packed: bool) -> Result<Self> {
        let mut src = Reader(words);
        let mut p = Self::shape(src.take(CircuitImpl::OUTPUT_SIZE + 1)?)?;
        let mut fs = Transcript::new(&p.globals)?;
        for id in BASE_ORDER {
            let t = &mut p.tables[id];
            t.read_cap(&mut src, fs.suite.hashfn.as_ref())?;
            fs.base_root(id, t.root());
        }
        p.taps = src.take(Self::tap_words())?.to_vec();
        fs.taps(&p.taps)?;
        for t in &mut p.tables[4..] {
            t.read_cap(&mut src, fs.suite.hashfn.as_ref())?;
            fs.fold_root(t.root());
        }
        p.final_poly = src.take(WIDTH * p.degree)?.to_vec();
        p.order = fs.queries(&p.final_poly, p.tables[0].n)?;
        for &ix in &p.order {
            for t in &mut p.tables {
                if packed {
                    t.queue_branch(ix % t.n, &mut src, fs.suite.hashfn.as_ref())?;
                } else {
                    t.read_branch(ix % t.n, &mut src, fs.suite.hashfn.as_ref())?;
                }
            }
        }
        ensure!(src.0.is_empty(), "trailing native seal words");
        if packed {
            for t in &mut p.tables {
                t.finish_queued(fs.suite.hashfn.as_ref())?;
            }
        }
        Ok(p)
    }

    pub fn emit(&self) -> Vec<u32> {
        let mut out = self.globals.clone();
        for id in BASE_ORDER {
            self.tables[id].cap_words(&mut out);
        }
        out.extend(&self.taps);
        for t in &self.tables[4..] {
            t.cap_words(&mut out);
        }
        out.extend(&self.final_poly);
        for &ix in &self.order {
            for t in &self.tables {
                t.emit_branch(ix % t.n, &mut out);
            }
        }
        out
    }
}
