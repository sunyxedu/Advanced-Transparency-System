//! SHA-256 Merkle tree over rows of field elements, plus a Fiat-Shamir transcript.
use crate::gf::{self, E};
use sha2::{Digest, Sha256};
pub type H = [u8; 32];

pub fn hash_row(row: &[u64]) -> H {
    let mut h = Sha256::new(); h.update([0u8]);
    for x in row { h.update(x.to_le_bytes()); }
    h.finalize().into()
}
pub fn node(a: &H, b: &H) -> H { let mut h = Sha256::new(); h.update([1u8]); h.update(a); h.update(b); h.finalize().into() }

#[derive(Clone)]
pub struct Tree { pub layers: Vec<Vec<H>> }
impl Tree {
    pub fn build(leaves: Vec<H>) -> Tree {
        assert!(leaves.len().is_power_of_two());
        let mut layers = vec![leaves];
        while layers.last().unwrap().len() > 1 {
            let p = layers.last().unwrap();
            let nx: Vec<H> = if p.len() >= 4096 { crate::par::map(p.len() / 2, |i| node(&p[2 * i], &p[2 * i + 1])) } else { (0..p.len() / 2).map(|i| node(&p[2 * i], &p[2 * i + 1])).collect() };
            layers.push(nx);
        }
        Tree { layers }
    }
    pub fn root(&self) -> H { self.layers.last().unwrap()[0] }
    pub fn open(&self, mut i: usize) -> Vec<H> {
        let mut out = Vec::new();
        for l in 0..self.layers.len() - 1 { out.push(self.layers[l][i ^ 1]); i >>= 1; }
        out
    }
}
pub fn verify(root: &H, mut i: usize, leaf: H, path: &[H], depth: usize) -> bool {
    if path.len() != depth { return false; }
    let mut h = leaf;
    for s in path { h = if i & 1 == 0 { node(&h, s) } else { node(s, &h) }; i >>= 1; }
    i == 0 && &h == root
}

/// Several arrays of row digests of different power-of-two lengths under one root (the idea of Plonky3's mixed matrix commitment
/// `MerkleTreeMmcs`).  A node at depth d stands for the positions congruent to its index r modulo 2^d; its children are the nodes
/// r and r + 2^d at depth d + 1; where an array of length 2^d is given, its entry r is hashed into node (d, r).  One path of the
/// longest array's depth therefore opens, in every array, the entry at the path's index reduced modulo that array's length: the
/// positions that one fold path visits in tables of different sizes.
#[derive(Clone)]
pub struct Mmcs { pub depth: usize, pub layers: Vec<Vec<H>> }
fn node_inj(a: &H, b: &H, r: &H) -> H { let mut h = Sha256::new(); h.update([6u8]); h.update(a); h.update(b); h.update(r); h.finalize().into() }
impl Mmcs {
    /// `arrays`: (d, digests) with digests.len() == 2^d, at most one array per depth; the deepest array supplies the leaves.
    pub fn build(mut arrays: Vec<(usize, Vec<H>)>) -> Mmcs {
        arrays.sort_by_key(|a| a.0); for w in arrays.windows(2) { assert!(w[0].0 < w[1].0, "one array per depth"); }
        for a in &arrays { assert_eq!(a.1.len(), 1usize << a.0); }
        let (depth, leaves) = arrays.pop().expect("at least one array");
        let mut layers: Vec<Vec<H>> = (0..=depth).map(|_| Vec::new()).collect(); layers[depth] = leaves;
        for d in (0..depth).rev() {
            let inj = arrays.iter().find(|a| a.0 == d).map(|a| &a.1); let below = &layers[d + 1]; let half = 1usize << d;
            let f = |r: usize| match inj { Some(a) => node_inj(&below[r], &below[r + half], &a[r]), None => node(&below[r], &below[r + half]) };
            let nx: Vec<H> = if half >= 4096 { crate::par::map(half, f) } else { (0..half).map(f).collect() };
            layers[d] = nx;
        }
        Mmcs { depth, layers }
    }
    pub fn root(&self) -> H { self.layers[0][0] }
    /// siblings of the path of `idx` (an index of the deepest array), deepest first
    pub fn open(&self, idx: usize) -> Vec<H> { (0..self.depth).rev().map(|d| self.layers[d + 1][(idx & ((2usize << d) - 1)) ^ (1 << d)]).collect() }
}
/// `inj(d)`: the digest of the array entry at depth d on this path (position idx mod 2^d), None if no array has that depth.
/// The deepest array must have depth `depth`.
pub fn mmcs_verify(root: &H, idx: usize, depth: usize, inj: &dyn Fn(usize) -> Option<H>, path: &[H]) -> bool {
    if path.len() != depth || (depth < usize::BITS as usize && idx >> depth != 0) { return false; }
    let mut cur = match inj(depth) { Some(h) => h, None => return false };
    for (n, d) in (0..depth).rev().enumerate() {
        let (l, r) = if (idx >> d) & 1 == 0 { (&cur, &path[n]) } else { (&path[n], &cur) };
        cur = match inj(d) { Some(h) => node_inj(l, r, &h), None => node(l, r) };
    }
    &cur == root
}
/// the low `bits` bits of x in reverse order: position x of an `Mmcs` path is leaf bitrev(x) of an ordinary tree with the same siblings
pub fn bitrev(x: usize, bits: usize) -> usize { if bits == 0 { 0 } else { x.reverse_bits() >> (usize::BITS as usize - bits) } }

#[derive(Clone)]
pub struct Transcript { pub st: H }
impl Transcript {
    pub fn new(tag: &[u8]) -> Self { let mut h = Sha256::new(); h.update(b"foldlog/v0"); h.update(tag); Transcript { st: h.finalize().into() } }
    pub fn absorb(&mut self, d: &[u8]) { let mut h = Sha256::new(); h.update([2u8]); h.update(self.st); h.update(d); self.st = h.finalize().into(); }
    pub fn absorb_e(&mut self, v: &[E]) { let mut b = Vec::with_capacity(v.len() * 8 * gf::DEG); for e in v { for c in e.0 { b.extend(c.to_le_bytes()); } } self.absorb(&b); }
    /// A uniform element of the extension field: each limb is read as a 64-bit integer and the draw is repeated (the state is
    /// hashed again) if a limb is not below p, so no field element is more likely than another.
    pub fn chal(&mut self) -> E {
        loop {
            let mut h = Sha256::new(); h.update([3u8]); h.update(self.st); self.st = h.finalize().into();
            let mut a = [0u64; gf::DEG]; let mut ok = true;
            for d in 0..gf::DEG { let mut x = [0u8; 8]; x.copy_from_slice(&self.st[8 * d..8 * d + 8]); a[d] = u64::from_le_bytes(x); ok &= a[d] < gf::P; }
            if ok { return E(a); }
        }
    }
    /// 64 uniform bits.  Arguments that share their query positions each reduce this value modulo their own power-of-two domain size.
    pub fn draw64(&mut self) -> u64 {
        let mut h = Sha256::new(); h.update([4u8]); h.update(self.st); self.st = h.finalize().into();
        let mut x = [0u8; 8]; x.copy_from_slice(&self.st[0..8]); u64::from_le_bytes(x)
    }
    pub fn index(&mut self, bound: usize) -> usize {
        let mut h = Sha256::new(); h.update([4u8]); h.update(self.st); self.st = h.finalize().into();
        let mut x = [0u8; 8]; x.copy_from_slice(&self.st[0..8]); (u64::from_le_bytes(x) % bound as u64) as usize
    }
}

/// Multiproof encoding of several authentication paths of one tree: only the sibling digests that cannot be recomputed from the opened
/// leaves, level by level, in increasing index order.  `items` = (leaf index, leaf digest, full path).
pub fn compress(depth: usize, items: &[(usize, H, Vec<H>)]) -> Vec<H> {
    let mut known: Vec<usize> = items.iter().map(|x| x.0).collect(); known.sort_unstable(); known.dedup(); let mut out = Vec::new();
    for l in 0..depth {
        for &i in &known { if known.binary_search(&(i ^ 1)).is_err() { let it = items.iter().find(|x| (x.0 >> l) == i).unwrap(); out.push(it.2[l]); } }
        for i in known.iter_mut() { *i >>= 1; } known.dedup();
    }
    out
}
/// Inverse of `compress`: the full path of every item, or None if the encoding has the wrong length.  A verifier expands and then checks
/// every path against the root as usual, so soundness does not depend on this function.
pub fn expand(depth: usize, items: &[(usize, H)], sibs: &[H]) -> Option<Vec<Vec<H>>> { expand_with(depth, items, sibs, &|_, _, a, b| node(a, b)) }
/// The same with the rule that combines two children: `comb(l, i, left, right)` is the node with index i at height l + 1 above the leaves.
/// For a mixed-size tree the items are given at bit-reversed indices and the rule adds the injected digest of that node.
pub fn expand_with(depth: usize, items: &[(usize, H)], sibs: &[H], comb: &dyn Fn(usize, usize, &H, &H) -> H) -> Option<Vec<Vec<H>>> {
    let mut cur: std::collections::BTreeMap<usize, H> = items.iter().map(|x| (x.0, x.1)).collect();
    if items.iter().any(|x| cur[&x.0] != x.1) { return None; }                       // two different leaves at one index
    let mut used = 0; let mut levels: Vec<std::collections::BTreeMap<usize, H>> = Vec::new();
    for _ in 0..depth {
        let mut sib = std::collections::BTreeMap::new(); let mut next = std::collections::BTreeMap::new();
        for (&i, h) in &cur {
            let s = match cur.get(&(i ^ 1)) { Some(s) => *s, None => { let s = *sibs.get(used)?; used += 1; s } };
            sib.insert(i, s); next.insert(i >> 1, if i & 1 == 0 { comb(levels.len(), i >> 1, h, &s) } else { comb(levels.len(), i >> 1, &s, h) });
        }
        levels.push(sib); cur = next;
    }
    if used != sibs.len() { return None; }
    Some(items.iter().map(|x| (0..depth).map(|l| levels[l][&(x.0 >> l)]).collect()).collect())
}
/// number of sibling digests in a batched (deduplicated) opening of `idx` leaves in a tree of the given depth
pub fn multiproof_siblings(depth: usize, idx: &[usize]) -> usize {
    let mut s: Vec<usize> = idx.to_vec(); s.sort_unstable(); s.dedup(); let mut n = 0;
    for _ in 0..depth {
        for i in &s { if s.binary_search(&(i ^ 1)).is_err() { n += 1; } }
        for i in s.iter_mut() { *i >>= 1; } s.dedup();
    }
    n
}
/// node rule of a mixed-size tree for `expand_with`: `inj(d, r)` is the injected digest of node (d, r), if an array has depth d
pub fn mmcs_comb<'a>(depth: usize, inj: &'a dyn Fn(usize, usize) -> Option<H>) -> impl Fn(usize, usize, &H, &H) -> H + 'a {
    move |l: usize, i: usize, a: &H, b: &H| { let d = depth - 1 - l; match inj(d, bitrev(i, d)) { Some(h) => node_inj(a, b, &h), None => node(a, b) } }
}
