//! Tag ledger: a content log (MMR), short tags of the pending suffix that auditors hold exactly, and a fold-path index of flushed tags.
//!
//! A leaf of the log counts as an entry of label L only if the auditor-verified tag multiset contains (tag(L), position of the leaf).
//! Tags are short and not binding; content is bound by the log, and the position in the cell pins the leaf.
use crate::dict::{self, Dict, Digest, Path, Transition};
use crate::fri::Params;
use crate::merkle::H;
use crate::table::Entry;
use sha2::{Digest as _, Sha256};

fn sha(parts: &[&[u8]]) -> H { let mut h = Sha256::new(); for p in parts { h.update(p); } h.finalize().into() }
pub fn label_hash(label: &[u8]) -> H { sha(&[b"L", label]) }
pub fn value_hash(value: &[u8]) -> H { sha(&[b"V", value]) }
/// tag = low `tb` bits of the label hash; its low 32 bits are the index address
pub fn tag_of(lh: &H, tb: usize) -> u64 { let mut x = [0u8; 8]; x.copy_from_slice(&lh[..8]); u64::from_le_bytes(x) & ((1u64 << tb) - 1) }
/// Entries of one label are grouped into blocks; block b of a label has its own tag, so no index address has to hold more than one
/// block of cells of one label.  Block 0 uses the plain tag.  The block size is the writer's choice (`Ledger::c`, at most the cells of
/// a slot minus the room left for other labels); readers do not need it.
pub fn block_tag(lh: &H, b: usize, tb: usize) -> u64 { if b == 0 { tag_of(lh, tb) } else { tag_of(&sha(&[b"B", lh, &(b as u64).to_le_bytes()]), tb) } }
/// The last entry of a block is published under the block's seal tag: the block's tag with the top bit flipped, hence the same index
/// address and the same pending bucket.  One probe of a block shows its entries and whether it is sealed; sealing costs no extra leaf.
pub fn seal_tag(lh: &H, b: usize, tb: usize) -> u64 { block_tag(lh, b, tb) ^ (1u64 << (tb - 1)) }
/// The canonical search for the first unsealed block probes 0, 1, 3, 7, ... until a block without a seal, then bisects.
/// `path_sets(b)` = (blocks that must be sealed, blocks that must not be sealed) for the search to end at b.
pub fn path_sets(b: usize) -> (Vec<usize>, Vec<usize>) {
    if b == 0 { return (Vec::new(), vec![0]); }
    let (mut plus, mut minus) = (vec![0usize], Vec::new()); let mut k = 1;
    loop { let g = (1usize << k) - 1; if g < b { plus.push(g); k += 1; } else { minus.push(g); break; } }
    let (mut lo, mut hi) = ((1usize << (k - 1)) - 1, (1usize << k) - 1);
    while hi - lo > 1 { let mid = (lo + hi) / 2; if mid < b { plus.push(mid); lo = mid; } else { minus.push(mid); hi = mid; } }
    (plus, minus)
}
/// A leaf names its label, value, epoch, position and role.  role = 2 * block for an ordinary entry of that block, 2 * block + 1 for the
/// entry that seals it; a leaf can therefore play at most one role, whatever tags it is listed under.
fn leaf_hash(lh: &H, vh: &H, epoch: u64, pos: u64, role: u64) -> H { sha(&[&[0x20], lh, vh, &epoch.to_le_bytes(), &pos.to_le_bytes(), &role.to_le_bytes()]) }
fn node(a: &H, b: &H) -> H { sha(&[&[0x21], a, b]) }
type Tag = (u64, u64, u64); // (tag, position, epoch)
/// Index cell of a tag.  The cell stores the whole tag: the address components in a cell only determine the address modulo the slot
/// count of the largest level, and a reader must compare all `tb` bits (otherwise a leaf published under a tag that differs from the
/// label's tag only in high address bits would be invisible while pending and become visible, with an old stamp, after its flush).
pub fn cell(t: &Tag) -> Entry { Entry { addr: t.0 as u32, lh: [t.0, 0, 0, 0], vh: [t.1, 0, 0, 0], epoch: t.2, seq: t.1 } }

// ---------- Elias-Fano coding of a sorted tag list
#[derive(Default)]
struct BitW { b: Vec<u8>, n: usize }
impl BitW { fn put(&mut self, v: u64, bits: usize) { for i in 0..bits { if self.n % 8 == 0 { self.b.push(0); } if (v >> i) & 1 == 1 { *self.b.last_mut().unwrap() |= 1 << (self.n % 8); } self.n += 1; } } }
pub fn ef_encode(tags: &[u64], tb: usize) -> Vec<u8> {
    let n = tags.len(); let mut l = 0usize; while l < tb && ((n as u128) << (l + 1)) <= (1u128 << tb) { l += 1; }
    let mut w = BitW::default(); for t in tags { w.put(*t, l); }
    let mut prev = 0u64; for t in tags { let h = t >> l; for _ in 0..(h - prev) { w.put(0, 1); } w.put(1, 1); prev = h; }
    let mut out = (n as u32).to_le_bytes().to_vec(); out.push(l as u8); out.extend(w.b); out
}
pub fn ef_decode(b: &[u8], tb: usize) -> Option<Vec<u64>> {
    if b.len() < 5 { return None; }
    let n = u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as usize; let l = b[4] as usize; if l > tb || n > (b.len() - 5) * 8 { return None; }
    if (n as u128) * (l as u128 + 1) > ((b.len() - 5) as u128) * 8 { return None; }                       // every tag takes l low bits and at least one unary bit: nothing is reserved for more tags than the data can hold
    // one encoding per list: the split between low and high bits must be the encoder's choice for this n
    let mut lc = 0usize; while lc < tb && ((n as u128) << (lc + 1)) <= (1u128 << tb) { lc += 1; } if l != lc { return None; }
    let d = &b[5..]; let bit = |i: usize| -> Option<u64> { d.get(i / 8).map(|x| ((x >> (i % 8)) & 1) as u64) };
    let mut pos = 0usize; let mut lows = Vec::with_capacity(n);
    for _ in 0..n { let mut v = 0u64; for i in 0..l { v |= bit(pos)? << i; pos += 1; } lows.push(v); }
    let mut out = Vec::with_capacity(n); let mut h = 0u64;
    for lo in lows { while bit(pos)? == 0 { h += 1; pos += 1; if (h << l) >> tb != 0 { return None; } } pos += 1; out.push((h << l) | lo); }
    if d.len() != pos.div_ceil(8) || (pos..d.len() * 8).any(|i| bit(i) != Some(0)) { return None; }       // canonical: no trailing data
    if out.iter().any(|t| t >> tb != 0) || out.windows(2).any(|w| w[0] > w[1]) { return None; }
    Some(out)
}

// ---------- content log
#[derive(Default, Clone)]
pub struct Mmr { pub layers: Vec<Vec<H>> }
impl Mmr {
    pub fn size(&self) -> usize { self.layers.first().map(|l| l.len()).unwrap_or(0) }
    pub fn push(&mut self, leaf: H) {
        if self.layers.is_empty() { self.layers.push(Vec::new()); }
        self.layers[0].push(leaf); let mut l = 0;
        while self.layers[l].len() % 2 == 0 { let n = self.layers[l].len(); let h = node(&self.layers[l][n - 2], &self.layers[l][n - 1]); l += 1; if self.layers.len() == l { self.layers.push(Vec::new()); } self.layers[l].push(h); }
    }
    pub fn peaks(&self) -> Vec<(usize, H)> { let s = self.size(); (0..64).rev().filter(|l| (s >> l) & 1 == 1).map(|l| (l, self.layers[l][(s >> l) - 1])).collect() }
    pub fn path(&self, i: usize) -> Vec<H> { let (l, _) = peak_of(self.size(), i).unwrap(); (0..l).map(|k| self.layers[k][(i >> k) ^ 1]).collect() }
}
/// the peak (level, first leaf) that contains leaf i in a log of the given size
pub fn peak_of(size: usize, i: usize) -> Option<(usize, usize)> {
    let mut start = 0; for l in (0..64).rev() { if (size >> l) & 1 == 1 { if i < start + (1 << l) { return Some((l, start)); } start += 1 << l; } } None
}
pub fn verify_leaf(size: usize, peaks: &[(usize, H)], i: usize, leaf: H, path: &[H]) -> bool {
    let l = match peak_of(size, i) { Some((l, _)) => l, None => return false }; if path.len() != l { return false; }
    let mut h = leaf; let mut idx = i; for s in path { h = if idx & 1 == 0 { node(&h, s) } else { node(s, &h) }; idx >>= 1; }
    peaks.iter().any(|(pl, ph)| *pl == l && *ph == h)
}
/// The peaks of a log of `size` leaves: one perfect tree per 1-bit of size, largest first.  A digest lists exactly these levels.
pub fn peaks_ok(size: u64, peaks: &[(usize, H)]) -> bool { let want: Vec<usize> = (0..64).rev().filter(|l| (size >> l) & 1 == 1).collect(); peaks.len() == want.len() && peaks.iter().zip(want.iter()).all(|(p, l)| p.0 == *l) }
/// maximal aligned blocks (level, index) covering leaves [s, s + n), left to right
pub fn blocks(mut s: usize, n: usize) -> Vec<(usize, usize)> {
    let e = s + n; let mut out = Vec::new();
    while s < e { let mut l = 0; while s % (2 << l) == 0 && s + (2 << l) <= e { l += 1; } out.push((l, s >> l)); s += 1 << l; }
    out
}
/// what an auditor does with the block roots of a new batch
pub fn extend(peaks: &mut Vec<(usize, H)>, bl: &[(usize, usize)], roots: &[H]) {
    for ((l, _), h) in bl.iter().zip(roots) {
        peaks.push((*l, *h));
        while peaks.len() >= 2 && peaks[peaks.len() - 2].0 == peaks[peaks.len() - 1].0 { let (l2, b) = peaks.pop().unwrap(); let (_, a) = peaks.pop().unwrap(); peaks.push((l2 + 1, node(&a, &b))); }
    }
}

// ---------- parameters shared by servers, auditors and readers
/// log2 of the block cap.  Blocks with an index at or above the cap are never sealed (their seal candidates are not read), so block
/// `max_blocks()` is the last block of a label and takes every entry beyond c * max_blocks().
pub static MAX_BLOCKS_LOG: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(32);
pub fn max_blocks() -> usize { 1usize << MAX_BLOCKS_LOG.load(std::sync::atomic::Ordering::Relaxed) }
/// Block numbers, positions and the cap are computed in `usize`; the prototype is for 64-bit targets only.
const _: () = assert!(usize::BITS == 64);
/// The pending table may hold at most this many tags (64 per bucket on average); an auditor rejects an epoch that would exceed it,
/// which bounds its state and forces the server to flush.
pub fn max_pending(logb: usize) -> usize { 64usize << logb }
/// Parameter conditions: those of the index (`Params::ok`: fold arity, rate, domain sizes within the field's 2-power subgroup);
/// at least two cells per slot (a block of a label holds up to b - 1 entries); the seal bit (tb - 1) lies above the 32 address bits
/// and above the bucket bits; ledger cells have one limb;
/// and the block cap is a power of two at most 2^62 (so that block numbers, their doubles and the roles 2b + 1 fit a machine word).
pub fn params_ok(p: &Params, tb: usize, logb: usize) -> bool { p.ok() && p.b >= 2 && (33..=62).contains(&tb) && logb <= MAX_LOGB && crate::table::limbs() == 1 && MAX_BLOCKS_LOG.load(std::sync::atomic::Ordering::Relaxed) <= 62 }
/// Largest number of bucket bits of the pending table.  An auditor keeps the whole table (about 150 bytes per bucket: 2.5 GB at the
/// bound), so the bound is what a verifier can hold, not what the tag format would allow (the seal bit only needs fewer than 32).
pub const MAX_LOGB: usize = 24;
/// Hash of every parameter a digest depends on.  It is part of the digest, so parties with different parameters do not share digests.
/// Its input starts with a byte of its own (0x22): no other hash of the protocol has an input starting with it.
pub fn params_hash(p: &Params, tb: usize, logb: usize) -> H {
    let v = [p.rho, p.a, p.j0, p.g, p.q, p.b, tb, logb, MAX_BLOCKS_LOG.load(std::sync::atomic::Ordering::Relaxed), crate::table::limbs(), crate::table::pins_on() as usize, crate::fri::layer_pins_on() as usize, dict::shared_on() as usize, crate::gf::DEG];
    let mut h = Sha256::new(); h.update([0x22u8]); for x in v { h.update((x as u64).to_le_bytes()); } h.finalize().into()
}

// ---------- pending tags: a bucketed Merkle table that auditors recompute themselves
/// Bucket i holds the pending triples whose tag has low bits i, in increasing position.  Its leaf in the table is a hash chain over
/// them, so adding a triple costs one hash whatever the size of the bucket.
#[derive(Clone)]
pub struct Pending { pub logb: usize, pub buckets: Vec<Vec<Tag>>, pub layers: Vec<Vec<H>>, empty: Vec<Vec<H>> }
fn chain0(i: usize) -> H { sha(&[&[0x30u8], &(i as u32).to_le_bytes()]) }
fn chain_step(h: &H, t: &Tag) -> H { sha(&[&[0x31u8], h, &t.0.to_le_bytes(), &t.1.to_le_bytes(), &t.2.to_le_bytes()]) }
impl Pending {
    pub fn new(logb: usize) -> Pending {
        let nb = 1usize << logb; let mut layers = vec![(0..nb).map(chain0).collect::<Vec<H>>()];
        while layers.last().unwrap().len() > 1 { let p = layers.last().unwrap(); let nx: Vec<H> = (0..p.len() / 2).map(|i| node(&p[2 * i], &p[2 * i + 1])).collect(); layers.push(nx); }
        Pending { logb, buckets: vec![Vec::new(); nb], empty: layers.clone(), layers }
    }
    pub fn root(&self) -> H { self.layers.last().unwrap()[0] }
    /// `items` in increasing position.  Returns the number of hash computations (work of an auditor): one per item, plus the touched paths.
    pub fn insert(&mut self, items: &[Tag]) -> usize {
        let mask = (1usize << self.logb) - 1; let mut dirty: Vec<usize> = Vec::with_capacity(items.len());
        for it in items { let b = (it.0 as usize) & mask; self.layers[0][b] = chain_step(&self.layers[0][b], it); self.buckets[b].push(*it); dirty.push(b); }
        dirty.sort_unstable(); dirty.dedup(); let mut work = items.len();
        for k in 0..self.logb { for d in dirty.iter_mut() { *d >>= 1; } dirty.dedup(); work += dirty.len(); for &i in &dirty { self.layers[k + 1][i] = node(&self.layers[k][2 * i], &self.layers[k][2 * i + 1]); } }
        work
    }
    /// A flush: `gone` leave the table, then `added` (in increasing position, all after the ones that stay) join it.  Only the buckets
    /// that lose a triple are chained again from their start; the work is proportional to those buckets and to `added`, not to the table.
    pub fn apply(&mut self, gone: &[Tag], added: &[Tag]) -> usize {
        let mask = (1usize << self.logb) - 1; let mut work = 0usize;
        let mut lost: std::collections::BTreeMap<usize, std::collections::HashSet<u64>> = Default::default();
        for t in gone { lost.entry((t.0 as usize) & mask).or_default().insert(t.1); }
        let mut dirty: Vec<usize> = Vec::with_capacity(lost.len() + added.len());
        for (b, ps) in &lost {
            let keep: Vec<Tag> = self.buckets[*b].iter().filter(|t| !ps.contains(&t.1)).cloned().collect();
            let mut h = chain0(*b); for t in &keep { h = chain_step(&h, t); } work += keep.len() + 1;
            self.buckets[*b] = keep; self.layers[0][*b] = h; dirty.push(*b);
        }
        for it in added { let b = (it.0 as usize) & mask; self.layers[0][b] = chain_step(&self.layers[0][b], it); self.buckets[b].push(*it); dirty.push(b); }
        work += added.len(); dirty.sort_unstable(); dirty.dedup();
        for k in 0..self.logb { for d in dirty.iter_mut() { *d >>= 1; } dirty.dedup(); work += dirty.len(); for &i in &dirty { self.layers[k + 1][i] = node(&self.layers[k][2 * i], &self.layers[k][2 * i + 1]); } }
        work
    }
    pub fn clear(&mut self) { for b in self.buckets.iter_mut() { b.clear(); } self.layers = self.empty.clone(); }
    pub fn open(&self, tag: u64) -> (Vec<Tag>, Vec<H>) {
        let b = (tag as usize) & ((1 << self.logb) - 1); let mut i = b; let mut path = Vec::new();
        for k in 0..self.logb { path.push(self.layers[k][i ^ 1]); i >>= 1; }
        (self.buckets[b].clone(), path)
    }
}
pub fn verify_bucket(root: &H, logb: usize, tag: u64, bucket: &[Tag], path: &[H]) -> bool {
    if path.len() != logb { return false; }
    let b = (tag as usize) & ((1 << logb) - 1); let mut h = chain0(b); for t in bucket { h = chain_step(&h, t); } let mut i = b;
    for s in path { h = if i & 1 == 0 { node(&h, s) } else { node(s, &h) }; i >>= 1; }
    &h == root
}

// ---------- digests and messages
#[derive(Clone)]
pub struct LDigest { pub epoch: u64, pub size: u64, pub peaks: Vec<(usize, H)>, pub pend_root: H, pub index: Option<Digest>, pub ph: H }
impl LDigest {
    pub fn bytes(&self) -> usize { 16 + 33 * self.peaks.len() + 64 + self.index.as_ref().map(|d| d.bytes()).unwrap_or(0) }
    pub fn same(&self, o: &LDigest) -> bool {
        let ix = match (&self.index, &o.index) { (None, None) => true, (Some(a), Some(b)) => a.epoch == b.epoch && a.roots == b.roots && a.pins == b.pins && a.groots == b.groots && a.lpins == b.lpins && a.fin == b.fin, _ => false };
        ix && self.epoch == o.epoch && self.size == o.size && self.peaks == o.peaks && self.pend_root == o.pend_root && self.ph == o.ph
    }
}
/// What the server publishes for one epoch: the sorted tags of the batch and the block roots of the new leaves.  At a flush, also the
/// index transition, the cut (pending tags at positions >= cut stay pending: they arrived while the proof was being made) and the
/// positions below the cut that stay pending because their slots are full (sorted; normally none).
pub struct EpochMsg { pub tags: Vec<u8>, pub roots: Vec<H>, pub flush: Option<(Transition, Digest)>, pub cut: u64, pub kept: Vec<u64> }
impl EpochMsg {
    pub fn stream_bytes(&self) -> usize { self.tags.len() + 32 * self.roots.len() }
    pub fn flush_bytes(&self) -> usize { self.flush.as_ref().map(|(t, d)| t.bytes() + d.bytes() + 8 + 8 * self.kept.len()).unwrap_or(0) }
}

// ---------- auditor
#[derive(Clone)]
pub struct Auditor { pub p: Params, pub tb: usize, pub epoch: u64, pub size: usize, pub peaks: Vec<(usize, H)>, pub pending: Pending, pub list: Vec<Tag>, pub index: Option<Digest>, pub hashes: usize }
impl Auditor {
    pub fn new(p: Params, tb: usize, logb: usize) -> Auditor {
        assert!(params_ok(&p, tb, logb), "ledger parameters out of range (see ledger::params_ok)");
        Auditor { p, tb, epoch: 0, size: 0, peaks: Vec::new(), pending: Pending::new(logb), list: Vec::new(), index: None, hashes: 0 }
    }
    pub fn digest(&self) -> LDigest { LDigest { epoch: self.epoch, size: self.size as u64, peaks: self.peaks.clone(), pend_root: self.pending.root(), index: self.index.clone(), ph: params_hash(&self.p, self.tb, self.pending.logb) } }
    /// Process one epoch.  None = reject (the state is left unchanged).
    pub fn step(&mut self, m: &EpochMsg) -> Option<LDigest> {
        let logb = self.pending.logb; if !params_ok(&self.p, self.tb, logb) { return None; }
        let tags = ef_decode(&m.tags, self.tb)?; let n = tags.len(); let e = self.epoch + 1; let cap = max_pending(logb);
        let bl = blocks(self.size, n); if bl.len() != m.roots.len() { return None; }
        let items: Vec<Tag> = tags.iter().enumerate().map(|(k, t)| (*t, (self.size + k) as u64, e)).collect();
        let rest: Option<(Vec<Tag>, Vec<Tag>, Vec<Tag>)> = match &m.flush {
            None => { if m.cut != 0 || !m.kept.is_empty() || self.list.len() + n > cap { return None; } None }
            Some((t, nd)) => {
                // Every pending tag is accounted for: it goes into the new index, or it stays pending because it lies at or above the
                // cut, or because the server lists it as left over.  Which ones stay is the server's choice; the multiset of all tags
                // (pending plus index) is the same either way.
                if m.cut == 0 || m.cut > (self.size + n) as u64 || m.kept.windows(2).any(|w| w[0] >= w[1]) || m.kept.last().map(|x| *x >= m.cut).unwrap_or(false) { return None; }
                if t.batch_logn != 0 || t.batch_root != [0u8; 32] { return None; }                     // unused in a flush: one encoding only
                let keep: std::collections::HashSet<u64> = m.kept.iter().cloned().collect();
                let (mut ext, mut rest, mut found) = (Vec::new(), Vec::new(), 0usize); let (mut gone, mut added) = (Vec::new(), Vec::new()); let mut tight = false;
                for (k, x) in self.list.iter().chain(items.iter()).enumerate() {
                    let stays = if x.1 >= m.cut { true } else if keep.contains(&x.1) { found += 1; true } else { false };
                    tight |= !stays && x.1 + 1 == m.cut;
                    if stays { rest.push(*x); if k >= self.list.len() { added.push(*x); } } else { ext.push(cell(x)); if k < self.list.len() { gone.push(*x); } }
                }
                if found != keep.len() || rest.len() > cap { return None; }                            // a listed position that is not pending; too much left pending
                if !tight { return None; }                                                            // one encoding: the cut comes right after the last inserted position
                if !dict::verify_flush(&self.p, self.index.as_ref(), nd, &ext, t) { return None; }     // (it also refuses a flush that inserts nothing)
                Some((rest, gone, added))
            }
        };
        extend(&mut self.peaks, &bl, &m.roots); self.hashes += bl.len(); self.size += n; self.epoch = e;
        match (&m.flush, rest) {
            (Some((_, nd)), Some((rest, gone, added))) => { self.hashes += self.pending.apply(&gone, &added); self.list = rest; self.index = Some(nd.clone()); }
            _ => { self.hashes += self.pending.insert(&items); self.list.extend(items); }
        }
        Some(self.digest())
    }
    /// bytes an auditor keeps between epochs: the pending tags (packed), the pending table's inner nodes, the log peaks and the index digest
    pub fn state_bytes(&self) -> usize { self.list.len() * (self.tb + 7) / 8 + (32usize << self.pending.logb) * 2 + 33 * self.peaks.len() + self.index.as_ref().map(|d| d.bytes()).unwrap_or(0) }
}

// ---------- server
/// attack hook: an extra leaf of `label` listed under the entry tag or the seal tag of `block`, claiming `role`
#[derive(Clone)]
pub struct Forged { pub label: Vec<u8>, pub block: usize, pub seal_tag: bool, pub role: u64, pub value: Vec<u8> }
impl Forged {
    pub fn seal(label: &[u8], block: usize, value: &[u8]) -> Forged { Forged { label: label.to_vec(), block, seal_tag: true, role: 2 * block as u64 + 1, value: value.to_vec() } }
    pub fn entry(label: &[u8], block: usize, value: &[u8]) -> Forged { Forged { label: label.to_vec(), block, seal_tag: false, role: 2 * block as u64, value: value.to_vec() } }
}
/// attack hook: a row with this role is committed as 32 garbage bytes instead of a leaf hash (nobody can ever open that position)
pub const GARBAGE_ROLE: u64 = u64::MAX - 7;
/// attack hook: a leaf with an arbitrary published tag; `epoch` / `lpos` override what the leaf claims (None = the true ones)
#[derive(Clone)]
pub struct Row { pub tag: u64, pub lh: H, pub vh: H, pub role: u64, pub epoch: Option<u64>, pub lpos: Option<u64> }
#[derive(Clone)]
pub struct Ledger { pub p: Params, pub tb: usize, pub m: usize, pub mmr: Mmr, pub leaves: Vec<Leaf>, pub pending: Pending, pub list: Vec<Tag>, pub index: Dict, pub has_index: bool, pub epoch: u64,
                    /// attack hooks: leave the cell of this position out of the index at the next flush / give it another fingerprint;
                    /// publish a wrong tag for this label; write a wrong position into the leaf of this label
                    pub flush_omit: Option<u64>, pub flush_swap: Option<u64>, pub mistag: Option<Vec<u8>>, pub mistag_bit: usize, pub badpos: Option<Vec<u8>>,
                    /// number of entries appended per label (chooses the block); attack hook: put the next entry of this label one block too far
                    pub versions: std::collections::HashMap<H, u64>, pub preplace: Option<Vec<u8>>,
                    /// attack hooks: extra leaves appended in the next epoch
                    pub forge: Vec<Forged>, pub raw: Vec<Row>,
                    /// entries per block (the last one seals the block)
                    pub c: usize,
                    /// pending tags that the last flush could not place; they do not count towards the next flush threshold
                    pub stuck: usize,
                    /// A flush is published `lag` epochs after the pending set was cut (the time the proof takes; 0 = in the same epoch).
                    /// `job` = (epoch at which the proof is published, cut).  The prototype computes the proof when it is due.
                    pub lag: u64, pub job: Option<(u64, u64)> }
#[derive(Clone, PartialEq)]
pub struct Opening { pub pos: u64, pub lh: H, pub vh: H, pub epoch: u64, pub lpos: u64, pub role: u64, pub path: Vec<H> }
/// what a reader gets for one block: the fold path of the block's address, the pending bucket, and the leaves it has to see
/// (seal candidates in increasing position until the first valid one; entry candidates inside the block's window, newest first)
#[derive(Clone, PartialEq)]
pub struct Probe { pub index: Option<Path>, pub bucket: Vec<Tag>, pub bpath: Vec<H>, pub seals: Vec<Opening>, pub entries: Vec<Opening> }
#[derive(Clone, PartialEq)]
pub struct LProof { pub probes: Vec<Probe> }
impl LProof {
    /// bytes of (index paths, pending buckets, log openings)
    pub fn parts(&self) -> (usize, usize, usize) {
        self.probes.iter().fold((0, 0, 0), |a, b| (a.0 + b.index.as_ref().map(|p| p.bytes()).unwrap_or(0), a.1 + 24 * b.bucket.len() + 32 * b.bpath.len(),
            a.2 + b.seals.iter().chain(b.entries.iter()).map(|o| 96 + 32 * o.path.len()).sum::<usize>()))
    }
    pub fn bytes(&self) -> usize { let (a, b, c) = self.parts(); a + b + c }
}
/// (label hash, value hash, epoch, position, role)
pub type Leaf = (H, H, u64, u64, u64);
/// an entry shown to a reader: (position, epoch, value hash)
pub type Hit = (u64, u64, H);
type Cands = (Vec<(u64, u64)>, Vec<(u64, u64)>);
/// What the audited tag multiset lists for block `b` of a label: (seal candidates, oldest first; entry candidates, newest first), each
/// as (position, epoch).  None if the index path is rejected or a listed item is impossible for this digest.
fn block_cands(p: &Params, dg: &LDigest, tb: usize, lh: &H, b: usize, index: Option<&Path>, bucket: &[Tag]) -> Option<Cands> {
    let (bt, st) = (block_tag(lh, b, tb), seal_tag(lh, b, tb)); let (mut seals, mut ents) = (Vec::new(), Vec::new());
    match (&dg.index, index) {
        (Some(d), Some(path)) => { for (_, pay) in dict::verify_cells(p, d, bt as u32, path)? { if pay[0] == bt { ents.push((pay[1], pay[2])); } else if pay[0] == st { seals.push((pay[1], pay[2])); } } }
        (None, None) => {}
        _ => return None,
    }
    for (t, pos, e) in bucket { if *t == bt { ents.push((*pos, *e)); } else if *t == st { seals.push((*pos, *e)); } }
    if seals.iter().chain(ents.iter()).any(|(pos, e)| *pos >= dg.size || *e > dg.epoch || *e == 0) { return None; }
    seals.sort_unstable(); seals.dedup(); ents.sort_unstable_by(|a, b| b.cmp(a)); ents.dedup();
    Some((seals, ents))
}
/// where a reader's data comes from: the server's own store while it builds a proof, the proof while it is verified
trait Src { fn cands(&mut self, b: usize) -> Option<Cands>; fn open(&mut self, b: usize, seal: bool, pos: u64) -> Option<Leaf>; }
/// The reader's procedure for the state at the end of epoch `upto` (leaves of later epochs are ignored).  It yields the visible entries
/// of the label with epoch >= `since`, newest first (only the newest unless `all`), and the canonical block.
///
/// seal(s) = the first leaf of the label with role 2s+1 listed under the seal tag of block s (s below the cap); e(s) = its epoch
/// (infinite if none).  The *search* for the first unsealed block asks about blocks 0, 1, 3, 7, ... until one is unsealed (or the cap is
/// reached) and then bisects.  It is a fixed binary tree whose inner nodes are blocks and whose leaves are the possible answers.
/// A leaf b was the answer exactly during the window [start(b), end(b)], where start is the largest e(s) over the nodes at which the
/// path to b turns right (s sealed) and end the smallest e(s) over the nodes at which it turns left; b is *touched* if all right-turn
/// nodes are sealed and start <= end.  Visible entries:
///   - a leaf with role 2b listed under the entry tag of a touched block b, with start(b) <= epoch <= end(b);
///   - seal(b-1), if block b is touched and e(b-1) = start(b)  (the entry whose arrival opened block b).
/// Order: by block, ordinary entries by position, the sealing entry last.
///
/// The reader walks the tree depth first, newer side first, carrying the window; it enters a subtree only if the window is non-empty
/// and not entirely before `since`.  So it reads exactly the blocks on paths to touched leaves, its work is bounded by the proof it is
/// given, and the first leaf it reaches is the canonical block.  Whether a leaf of the log is visible depends only on comparisons of
/// its own epoch with the e(s), so it is decided in the leaf's own epoch.
struct Blk { seal: Option<(u64, u64, H)>, ents: Vec<(u64, u64)> }
struct Walk<'a> { lh: H, all: bool, since: u64, upto: u64, cap: usize, src: &'a mut dyn Src, seen: std::collections::BTreeMap<usize, Blk>, hits: Vec<Hit>, beta: Option<usize>, done: bool }
impl Walk<'_> {
    /// sealing epoch of block b; the first call reads the block (one probe of the proof)
    fn probe(&mut self, b: usize) -> Option<Option<u64>> {
        if let Some(x) = self.seen.get(&b) { return Some(x.seal.map(|t| t.0)); }
        let (sc, ec) = self.src.cands(b)?; let mut seal = None;
        if b < self.cap {
            for (pos, ep) in sc {
                if ep > self.upto { continue; }
                let (l2, v2, e2, lp, role) = self.src.open(b, true, pos)?;
                if l2 == self.lh && e2 == ep && lp == pos && role == 2 * b as u64 + 1 { seal = Some((ep, pos, v2)); break; }
            }
        }
        let upto = self.upto; self.seen.insert(b, Blk { seal, ents: ec.into_iter().filter(|x| x.1 <= upto).collect() }); Some(seal.map(|t| t.0))
    }
    /// block b was the answer of the search during [start, end]
    fn leaf(&mut self, b: usize, start: u64, end: u64) -> Option<()> {
        if self.beta.is_none() { self.beta = Some(b); }
        self.probe(b)?;
        let ents = self.seen[&b].ents.clone();
        for (pos, ep) in ents {
            if ep < start.max(self.since) || ep > end { continue; }
            let (l2, v2, e2, lp, role) = self.src.open(b, false, pos)?;
            if l2 == self.lh && e2 == ep && lp == pos && role == 2 * b as u64 { self.hits.push((pos, ep, v2)); if !self.all { self.done = true; return Some(()); } }
        }
        if b > 0 { if let Some((e, pos, vh)) = self.seen.get(&(b - 1)).and_then(|x| x.seal) { if e == start && e >= self.since { self.hits.push((pos, e, vh)); if !self.all { self.done = true; } } } }
        Some(())
    }
    /// the doubling part of the search: node 2^k - 1
    fn exp(&mut self, k: usize, start: u64, end: u64) -> Option<()> {
        if self.done || end < self.since { return Some(()); }
        let g = (1usize << k) - 1; if g >= self.cap { return self.leaf(self.cap, start, end); }
        let below = |w: &mut Self, s: u64, e: u64| -> Option<()> { if k == 0 { w.leaf(0, s, e) } else { w.bis((1usize << (k - 1)) - 1, g, s, e) } };
        match self.probe(g)? {
            Some(e) => {
                if e <= end { self.exp(k + 1, start.max(e), end)?; }                         // after g was sealed
                if !self.done && start <= e { below(self, start, end.min(e))?; }             // before
            }
            None => below(self, start, end)?,
        }
        Some(())
    }
    /// the bisection: the answer lies in (lo, hi]
    fn bis(&mut self, lo: usize, hi: usize, start: u64, end: u64) -> Option<()> {
        if self.done || end < self.since { return Some(()); }
        if hi - lo == 1 { return self.leaf(hi, start, end); }
        let mid = (lo + hi) / 2;
        match self.probe(mid)? {
            Some(e) => {
                if e <= end { self.bis(mid, hi, start.max(e), end)?; }
                if !self.done && start <= e { self.bis(lo, mid, start, end.min(e))?; }
            }
            None => self.bis(lo, mid, start, end)?,
        }
        Some(())
    }
}
fn walk(lh: &H, all: bool, since: u64, upto: u64, src: &mut dyn Src) -> Option<(Vec<Hit>, usize)> {
    let mut w = Walk { lh: *lh, all, since, upto, cap: max_blocks(), src, seen: Default::default(), hits: Vec::new(), beta: None, done: false };
    w.exp(0, 0, u64::MAX)?;
    let beta = w.beta?; Some((w.hits, beta))
}
struct ServerSrc<'a> { led: &'a Ledger, lh: H, dg: LDigest, probes: Vec<Probe>, at: std::collections::HashMap<usize, usize> }
impl Src for ServerSrc<'_> {
    fn cands(&mut self, b: usize) -> Option<Cands> {
        let bt = block_tag(&self.lh, b, self.led.tb);
        let index = if self.led.has_index { Some(self.led.index.lookup_at(bt as u32)) } else { None };
        let (bucket, bpath) = self.led.pending.open(bt);
        let c = block_cands(&self.led.p, &self.dg, self.led.tb, &self.lh, b, index.as_ref(), &bucket)?;
        self.at.insert(b, self.probes.len()); self.probes.push(Probe { index, bucket, bpath, seals: Vec::new(), entries: Vec::new() }); Some(c)
    }
    fn open(&mut self, b: usize, seal: bool, pos: u64) -> Option<Leaf> {
        let lf = *self.led.leaves.get(pos as usize)?; if lf.4 == GARBAGE_ROLE { return None; }             // a position nobody can open
        let o = Opening { pos, lh: lf.0, vh: lf.1, epoch: lf.2, lpos: lf.3, role: lf.4, path: self.led.mmr.path(pos as usize) };
        let pr = &mut self.probes[self.at[&b]]; if seal { pr.seals.push(o); } else { pr.entries.push(o); }
        Some(lf)
    }
}
struct ProofSrc<'a> { p: &'a Params, tb: usize, logb: usize, dg: &'a LDigest, lh: H, pf: &'a LProof, next: usize, at: std::collections::HashMap<usize, (usize, usize, usize)> }
impl Src for ProofSrc<'_> {
    fn cands(&mut self, b: usize) -> Option<Cands> {
        let k = self.next; let pr = self.pf.probes.get(k)?; self.next += 1;
        if !verify_bucket(&self.dg.pend_root, self.logb, block_tag(&self.lh, b, self.tb), &pr.bucket, &pr.bpath) { return None; }
        let c = block_cands(self.p, self.dg, self.tb, &self.lh, b, pr.index.as_ref(), &pr.bucket)?;
        self.at.insert(b, (k, 0, 0)); Some(c)
    }
    fn open(&mut self, b: usize, seal: bool, pos: u64) -> Option<Leaf> {
        let ent = self.at.get_mut(&b)?; let pr = &self.pf.probes[ent.0];
        let o = if seal { let o = pr.seals.get(ent.1)?; ent.1 += 1; o } else { let o = pr.entries.get(ent.2)?; ent.2 += 1; o };
        if o.pos != pos || !verify_leaf(self.dg.size as usize, &self.dg.peaks, pos as usize, leaf_hash(&o.lh, &o.vh, o.epoch, o.lpos, o.role), &o.path) { return None; }
        Some((o.lh, o.vh, o.epoch, o.lpos, o.role))
    }
}
impl Ledger {
    pub fn new(p: Params, tb: usize, m: usize, logb: usize) -> Ledger {
        assert!(params_ok(&p, tb, logb), "ledger parameters out of range (see ledger::params_ok)");
        Ledger { p, tb, m, mmr: Mmr::default(), leaves: Vec::new(), pending: Pending::new(logb), list: Vec::new(), index: Dict::new(p), has_index: false, epoch: 0, flush_omit: None, flush_swap: None, mistag: None, mistag_bit: tb - 2, badpos: None,
                 versions: Default::default(), preplace: None, forge: Vec::new(), raw: Vec::new(), c: p.b - 1, stuck: 0, lag: 0, job: None }
    }
    pub fn digest(&self) -> LDigest {
        LDigest { epoch: self.epoch, size: self.mmr.size() as u64, peaks: self.mmr.peaks(), pend_root: self.pending.root(), index: if self.has_index { Some(self.index.digest()) } else { None }, ph: params_hash(&self.p, self.tb, self.pending.logb) }
    }
    /// One epoch.  Entries of one label are taken in the given order; any number of them may fall into one epoch.
    pub fn append(&mut self, items: &[(Vec<u8>, Vec<u8>)]) -> EpochMsg {
        let e = self.epoch + 1; let s = self.mmr.size(); let tb = self.tb; let c = self.c; let cap = max_blocks(); assert!(c >= 1, "a block holds at least one entry");
        let mut rows: Vec<(u64, H, H, u64, bool, Option<u64>, Option<u64>)> = Vec::new();
        for (l, v) in items {
            let lh = label_hash(l); let cnt = self.versions.entry(lh).or_insert(0); let n = *cnt as usize; let b = (n / c).min(cap);
            let (mut t, role) = if self.preplace.as_deref() == Some(&l[..]) { (block_tag(&lh, b + 1, tb), 2 * (b as u64 + 1)) }          // one block too far
                                else { *cnt += 1; if b < cap && n % c == c - 1 { (seal_tag(&lh, b, tb), 2 * b as u64 + 1) } else { (block_tag(&lh, b, tb), 2 * b as u64) } };   // the last entry of a block seals it
            if self.mistag.as_deref() == Some(&l[..]) { t ^= 1u64 << self.mistag_bit; }
            rows.push((t, lh, value_hash(v), role, self.badpos.as_deref() == Some(&l[..]), None, None));
        }
        for f in std::mem::take(&mut self.forge) { let lh = label_hash(&f.label); rows.push((if f.seal_tag { seal_tag(&lh, f.block, tb) } else { block_tag(&lh, f.block, tb) }, lh, value_hash(&f.value), f.role, false, None, None)); }
        for r in std::mem::take(&mut self.raw) { rows.push((r.tag, r.lh, r.vh, r.role, false, r.epoch, r.lpos)); }
        rows.sort_by_key(|r| r.0);                                                                     // stable: equal tags keep their order
        let tags: Vec<u64> = rows.iter().map(|r| r.0).collect();
        for (k, (_, lh, vh, role, bad, eo, lo)) in rows.iter().enumerate() {
            let pos = (s + k) as u64; let lpos = lo.unwrap_or(if *bad { pos + 1 } else { pos }); let le = eo.unwrap_or(e);
            self.mmr.push(if *role == GARBAGE_ROLE { [0x55u8; 32] } else { leaf_hash(lh, vh, le, lpos, *role) }); self.leaves.push((*lh, *vh, le, lpos, *role));
        }
        let roots: Vec<H> = blocks(s, rows.len()).iter().map(|(l, i)| self.mmr.layers[*l][*i]).collect();
        let its: Vec<Tag> = tags.iter().enumerate().map(|(k, t)| (*t, (s + k) as u64, e)).collect();
        self.list.extend(&its); self.pending.insert(&its); self.epoch = e;
        // (A production server keeps the pending table under `max_pending` by deferring updates; the prototype leaves that to the caller
        // and lets the auditor's rejection show.)
        // enough new tags: cut the pending set here and start the flush proof; it is published `lag` epochs later
        if self.job.is_none() && self.list.len() >= self.m.saturating_add(self.stuck) { self.job = Some((e + self.lag, (s + rows.len()) as u64)); }
        let (mut flush, mut cut, mut kept) = (None, 0u64, Vec::new());
        if let Some((due, c0)) = self.job { if e >= due {
            let full: Vec<Entry> = self.list.iter().filter(|x| x.1 < c0).map(cell).collect(); let mut es = full.clone();
            if let Some(pos) = self.flush_omit.take() { es.retain(|c| c.seq != pos); self.index.strict = false; self.index.ext_override = Some(full.clone()); }
            if let Some(pos) = self.flush_swap.take() { for c in es.iter_mut() { if c.seq == pos { c.lh[0] ^= 1; } } self.index.strict = false; self.index.ext_override = Some(full.clone()); }
            let (t, left) = self.index.flush(es, true); self.index.ext_override = None; self.index.strict = true;
            let keep: std::collections::HashSet<u64> = left.iter().map(|c| c.seq).collect(); self.job = None;
            // A refusal places nothing, so every tag the attempt tried (those below the cut) counts as stuck: the next flush starts
            // when `m` further tags have arrived, as the comment below says; retrying every epoch would just repeat the same refusal.
            self.stuck = if t.is_some() { keep.len() } else { self.list.iter().filter(|x| x.1 < c0).count() };
            // A flush inserts at least one tag.  If none of the tags below the cut can be placed, the index is left as it was and no flush
            // is published; the next one is started when `m` further tags have arrived.
            if let Some(t) = t {
                let rest: Vec<Tag> = self.list.iter().filter(|x| x.1 >= c0 || keep.contains(&x.1)).cloned().collect();
                // The message has one encoding: its cut comes right after the last inserted position, and only the left-over positions
                // below that are listed (a left-over position above it stays pending like any tag above the cut).
                cut = self.list.iter().filter(|x| x.1 < c0 && !keep.contains(&x.1)).map(|x| x.1).max().expect("a flush inserts at least one tag") + 1;
                kept = keep.iter().cloned().filter(|x| *x < cut).collect(); kept.sort_unstable();
                self.pending.clear(); self.pending.insert(&rest); self.list = rest; self.has_index = true;
                flush = Some((t, self.index.digest()));
            }
        } }
        EpochMsg { tags: ef_encode(&tags, self.tb), roots, flush, cut, kept }
    }
    /// Proof for the newest entry of `label` (or for all of them) among those of epochs `since`..=`upto`, as of the end of epoch `upto`.
    /// None if no proof exists (a listed position cannot be opened).
    pub fn try_lookup_range(&self, label: &[u8], all: bool, since: u64, upto: u64) -> Option<LProof> {
        let lh = label_hash(label); let mut src = ServerSrc { led: self, lh, dg: self.digest(), probes: Vec::new(), at: Default::default() };
        walk(&lh, all, since, upto, &mut src)?; Some(LProof { probes: src.probes })
    }
    pub fn lookup_range(&self, label: &[u8], all: bool, since: u64, upto: u64) -> LProof { self.try_lookup_range(label, all, since, upto).expect("own data") }
    pub fn lookup_at(&self, label: &[u8], all: bool, upto: u64) -> LProof { self.lookup_range(label, all, 0, upto) }
    pub fn lookup(&self, label: &[u8], all: bool) -> LProof { self.lookup_at(label, all, self.epoch) }
}
/// Entries of `label` with epoch in `since`..=`upto` that are visible at the end of epoch `upto` (<= the digest's epoch), newest first:
/// (position, epoch, value hash), only the newest one unless `all`; and the canonical block at `upto`.  None = reject.  Every step of
/// the reader is determined by the audited tag multiset and the log, so there is one accepted answer.
pub fn verify_lookup_range(p: &Params, tb: usize, logb: usize, dg: &LDigest, label: &[u8], pf: &LProof, all: bool, since: u64, upto: u64) -> Option<(Vec<Hit>, usize)> {
    if !params_ok(p, tb, logb) || dg.ph != params_hash(p, tb, logb) || upto > dg.epoch || !peaks_ok(dg.size, &dg.peaks) { return None; }   // (the list of peaks has one shape per log size: one encoding per digest)
    let lh = label_hash(label); let mut src = ProofSrc { p, tb, logb, dg, lh, pf, next: 0, at: Default::default() };
    let r = walk(&lh, all, since, upto, &mut src)?;
    if src.next != pf.probes.len() || src.at.values().any(|(k, s, e)| *s != pf.probes[*k].seals.len() || *e != pf.probes[*k].entries.len()) { return None; }   // nothing unused
    Some(r)
}
pub fn verify_lookup_at(p: &Params, tb: usize, logb: usize, dg: &LDigest, label: &[u8], pf: &LProof, all: bool, upto: u64) -> Option<(Vec<Hit>, usize)> { verify_lookup_range(p, tb, logb, dg, label, pf, all, 0, upto) }
pub fn verify_lookup_full(p: &Params, tb: usize, logb: usize, dg: &LDigest, label: &[u8], pf: &LProof, all: bool) -> Option<(Vec<Hit>, usize)> { verify_lookup_at(p, tb, logb, dg, label, pf, all, dg.epoch) }
pub fn verify_lookup(p: &Params, tb: usize, logb: usize, dg: &LDigest, label: &[u8], pf: &LProof, all: bool) -> Option<Vec<Hit>> { verify_lookup_full(p, tb, logb, dg, label, pf, all).map(|x| x.0) }
