//! Entries, bucketed level tables, Reed-Solomon encoding and row commitments.
use crate::fri::Params;
use crate::gf::{self, E};
use crate::merkle::{self, Transcript, Tree, H};
use crate::ntt;
use sha2::{Digest, Sha256};

/// Limbs of the label hash and of the value hash stored in a cell: 4 for the dictionary (PAY = 10: label hash, value hash, epoch, seq),
/// 1 for the tag ledger, whose cells are (fingerprint, position, epoch, seq).
pub static LIMBS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(4);
pub fn limbs() -> usize { LIMBS.load(std::sync::atomic::Ordering::Relaxed) }
pub fn pay() -> usize { 2 * limbs() + 2 }

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Entry { pub addr: u32, pub lh: [u64; 4], pub vh: [u64; 4], pub epoch: u64, pub seq: u64 }
fn h4(tag: u8, d: &[u8]) -> ([u64; 4], u32) {
    let mut h = Sha256::new(); h.update([tag]); h.update(d); let o: [u8; 32] = h.finalize().into();
    let mut r = [0u64; 4]; for k in 0..4 { r[k] = gf::from_bytes8(&o[8 * k..8 * k + 8]); }
    (r, u32::from_le_bytes([o[0], o[1], o[2], o[3]]))
}
pub fn label_id(label: &[u8]) -> ([u64; 4], u32) { h4(b'L', label) }
impl Entry {
    pub fn new(label: &[u8], value: &[u8], epoch: u64, seq: u64) -> Entry {
        let (lh, addr) = h4(b'L', label); let (vh, _) = h4(b'V', value);
        Entry { addr, lh, vh, epoch, seq }
    }
}
/// address component at grid level m: the slot point of `addr` in a table with 2^{j_m} slots
pub fn tower(p: &Params, addr: u32, m: usize) -> u64 { let j = p.j(m); gf::pow(gf::root(j), (addr as u64) & ((1u64 << j) - 1)) }

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind { Level(usize), Batch(u64) }
impl Kind {
    /// columns per cell
    pub fn cw(&self, p: &Params) -> usize { match self { Kind::Level(i) => 1 + (p.g - 1 - i) + pay(), Kind::Batch(_) => 1 + p.g + pay() - 1 } }
    pub fn tag(&self) -> [u8; 9] { let mut t = [0u8; 9]; match self { Kind::Level(i) => { t[0] = 1; t[1..9].copy_from_slice(&(*i as u64).to_le_bytes()); } Kind::Batch(e) => { t[0] = 2; t[1..9].copy_from_slice(&e.to_le_bytes()); } } t }
}
/// all address components A_0..A_{g-1}: one exponentiation at the top level, then repeated squaring
pub fn towers(p: &Params, addr: u32) -> Vec<u64> {
    let mut t = vec![0u64; p.g]; t[p.g - 1] = tower(p, addr, p.g - 1);
    for m in (0..p.g - 1).rev() { let mut x = t[m + 1]; for _ in 0..p.a { x = gf::mul(x, x); } t[m] = x; }
    t
}
pub fn cell_cols(p: &Params, kind: Kind, e: &Entry) -> Vec<u64> {
    let mut v = vec![1u64]; let tw = towers(p, e.addr); let l = limbs();
    match kind {
        Kind::Level(i) => { v.extend(&tw[i + 1..]); v.extend(&e.lh[..l]); v.extend(&e.vh[..l]); v.push(e.epoch); v.push(e.seq); }
        Kind::Batch(_) => { v.extend(&tw); v.extend(&e.lh[..l]); v.extend(&e.vh[..l]); v.push(e.seq); }
    }
    v
}
/// Fingerprint of cell c from a row accessor `get(col)`, at point x; components for grid levels >= mmin.
pub fn phi(p: &Params, kind: Kind, logn: usize, mmin: usize, gp: &[E], x: E, c: usize, get: &dyn Fn(usize) -> E) -> E {
    let cw = kind.cw(p); let base = c * cw; let mut acc = E::ZERO; let mut k = 0;
    match kind {
        Kind::Level(i) => {
            debug_assert!(logn == p.j(i));
            if mmin <= i { // implied components: A_i = x, A_{m-1} = A_m^(2^a)
                let mut cur = x; let mut m = i;
                loop { acc = acc.add(gp[m - mmin].mul(cur)); if m == mmin { break; } for _ in 0..p.a { cur = cur.mul(cur); } m -= 1; }
            }
            for m in (i + 1).max(mmin)..p.g { acc = acc.add(gp[m - mmin].mul(get(base + 1 + (m - i - 1)))); }
            k = p.g - mmin;
            for t in 0..pay() { acc = acc.add(gp[k].mul(get(base + 1 + (p.g - 1 - i) + t))); k += 1; }
        }
        Kind::Batch(ep) => {
            for m in mmin..p.g { acc = acc.add(gp[k].mul(get(base + 1 + m))); k += 1; }
            let l2 = 2 * limbs();
            for t in 0..l2 { acc = acc.add(gp[k].mul(get(base + 1 + p.g + t))); k += 1; }
            acc = acc.add(gp[k].mulb(ep)); k += 1;
            acc = acc.add(gp[k].mul(get(base + 1 + p.g + l2)));
        }
    }
    acc
}
/// Attack-study switch: with pins off, provers and verifiers ignore the out-of-domain pins (the protocol as it was before they existed).
pub static PINS_OFF: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
pub fn pins_on() -> bool { !PINS_OFF.load(std::sync::atomic::Ordering::Relaxed) }
/// Out-of-domain pin of a committed level table.  The point z0 and the coefficient kappa are derived from the table's root.  The pin
/// value of column polynomials f_k is sum_k kappa^k f_k(z0); it is published next to the root, and every proof that uses the table,
/// as well as the lookup chain, carries the quotient (sum_k kappa^k f_k(X) - pin) / (X - z0).  Among the codewords close to a
/// committed word at most one has the published value, so all proofs and all lookups refer to the same one.
pub fn pin_point(root: &H) -> (E, E) { let mut tr = Transcript::new(b"pin"); tr.absorb(root); (tr.chal(), tr.chal()) }
pub fn pin_of(coefs: &[Vec<u64>], root: &H) -> E {
    let (z0, kappa) = pin_point(root); let ev: Vec<E> = crate::par::map(coefs.len(), |i| ntt::eval_at(&coefs[i], z0));
    let (mut acc, mut pw) = (E::ZERO, E::ONE); for e in ev { acc = acc.add(pw.mul(e)); pw = pw.mul(kappa); } acc
}
/// the kappa-combination of one row
pub fn pin_comb(kappa: E, row: &[u64]) -> E { let (mut acc, mut pw) = (E::ZERO, E::ONE); for v in row { acc = acc.add(pw.mulb(*v)); pw = pw.mul(kappa); } acc }
#[derive(Clone)]
pub struct Table { pub kind: Kind, pub logn: usize, pub slots: Vec<Vec<Entry>>, pub coefs: Vec<Vec<u64>>, pub lde: Vec<Vec<u64>>, pub tree: Tree,
                   /// out-of-domain pin
                   pub pin: E,
                   /// attack model: the committed word differs from the codeword in this one row
                   pub patch: Option<(usize, Vec<u64>)>,
                   /// attack model (ambiguity): the committed word, when it is neither `lde` (the codeword the merge proof is made from)
                   /// nor `chain_lde` (the codeword the lookup chain is built from)
                   pub word: Option<Vec<Vec<u64>>>, pub chain_lde: Option<Vec<Vec<u64>>> }
pub fn commit_cols(p: &Params, coefs: &[Vec<u64>], logn: usize) -> (Vec<Vec<u64>>, Tree) {
    let d = 1usize << (logn + p.rho);
    let lde: Vec<Vec<u64>> = crate::par::map(coefs.len(), |k| ntt::lde(&coefs[k], d));
    let leaves: Vec<H> = row_hashes(&lde, d); crate::par::count(lde.len() * d);
    (lde, Tree::build(leaves))
}
/// low-degree extension of columns given by coefficients, without a commitment of their own
pub fn lde_cols(p: &Params, coefs: &[Vec<u64>], logn: usize) -> Vec<Vec<u64>> { let d = 1usize << (logn + p.rho); crate::par::map(coefs.len(), |k| ntt::lde(&coefs[k], d)) }
pub fn row_hashes(lde: &[Vec<u64>], d: usize) -> Vec<H> {
    let blk = 1024.min(d); let nb = d / blk;
    let parts: Vec<Vec<H>> = crate::par::map(nb, |b| { let mut row = vec![0u64; lde.len()];
        (b * blk..(b + 1) * blk).map(|x| { for (k, col) in lde.iter().enumerate() { row[k] = col[x]; } merkle::hash_row(&row) }).collect() });
    parts.into_iter().flatten().collect()
}
impl Table {
    pub fn build(p: &Params, kind: Kind, logn: usize, slots: Vec<Vec<Entry>>) -> Table {
        let n = 1usize << logn; assert_eq!(slots.len(), n);
        let cw = kind.cw(p); for s in &slots { assert!(s.len() <= p.b); }
        let blk = 256.min(n);
        let rows: Vec<Vec<u64>> = crate::par::map(n / blk, |bk| { let mut r = vec![0u64; blk * cw * p.b];
            for t in bk * blk..(bk + 1) * blk { for (c, e) in slots[t].iter().enumerate() { let o = (t - bk * blk) * cw * p.b + c * cw; r[o..o + cw].copy_from_slice(&cell_cols(p, kind, e)); } }
            r });
        let mut cols = vec![vec![0u64; n]; cw * p.b];
        crate::par::each(&mut cols, |ci, col| { for t in 0..n { col[t] = rows[t / blk][(t % blk) * cw * p.b + ci]; } });
        crate::par::each(&mut cols, |_, c| ntt::intt(c));
        let (lde, tree) = commit_cols(p, &cols, logn);
        let pin = pin_of(&cols, &tree.root());
        Table { kind, logn, slots, coefs: cols, lde, tree, pin, patch: None, word: None, chain_lde: None }
    }
    pub fn root(&self) -> H { self.tree.root() }
    /// commit to a word that differs from the codeword at (idx, col)
    pub fn corrupt(&mut self, idx: usize, col: usize, delta: u64) {
        let mut row: Vec<u64> = self.lde.iter().map(|c| c[idx]).collect(); row[col] = gf::add(row[col], delta);
        let mut leaves = self.tree.layers[0].clone(); leaves[idx] = merkle::hash_row(&row);
        self.tree = Tree::build(leaves); self.patch = Some((idx, row)); self.repin();
    }
    /// the root changed: publish the pin of the codeword `coefs` at the new point
    pub fn repin(&mut self) { self.pin = pin_of(&self.coefs, &self.tree.root()); }
    /// attack model: keep the field element at (idx, col) but commit to its second 64-bit encoding v + p (possible when v < 2^32 - 1)
    pub fn recode(&mut self, idx: usize, col: usize) {
        let mut row: Vec<u64> = self.lde.iter().map(|c| c[idx]).collect(); assert!(row[col] < u64::MAX - gf::P); row[col] += gf::P;
        let mut leaves = self.tree.layers[0].clone(); leaves[idx] = merkle::hash_row(&row);
        self.tree = Tree::build(leaves); self.patch = Some((idx, row)); self.repin();
    }
    /// attack model: add beta (X^n - 1) to one column.  Its values on the slot points do not change (every reader sees the same rows and
    /// every constraint on H still holds), but its degree is n instead of < n.
    pub fn degree_shift(&mut self, p: &Params, col: usize, beta: u64) {
        let n = 1usize << self.logn; let c = &mut self.coefs[col]; c.resize(n + 1, 0); c[0] = gf::sub(c[0], beta); c[n] = gf::add(c[n], beta);
        let d = 1usize << (self.logn + p.rho); self.lde[col] = ntt::lde(&self.coefs[col], d);
        self.tree = Tree::build(row_hashes(&self.lde, d)); self.repin();
    }
    pub fn row(&self, idx: usize) -> Vec<u64> {
        if let Some(w) = &self.word { return w.iter().map(|c| c[idx]).collect(); }
        if let Some((i, r)) = &self.patch { if *i == idx { return r.clone(); } } self.lde.iter().map(|c| c[idx]).collect()
    }
    /// commit to `word` instead of the codeword
    pub fn commit_word(&mut self, word: Vec<Vec<u64>>, chain_lde: Vec<Vec<u64>>) {
        let d = word[0].len(); self.tree = Tree::build(row_hashes(&word, d)); self.word = Some(word); self.chain_lde = Some(chain_lde); self.repin();
    }
    pub fn count(&self) -> usize { self.slots.iter().map(|s| s.len()).sum() }
}
