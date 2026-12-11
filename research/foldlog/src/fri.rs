//! Mixed-size FRI chain: layer i lives on D_i (order 2^{j_i+rho}), j_i = j0 + a*i.
//! g_top = contrib_top;  g_{i-1} = fold_{alpha_i}(g_i) + contrib_{i-1};  g_0 is sent as coefficients.
//!
//! Layer pins (used by the lookup chain of the dictionary, not by the chain inside a merge proof): after the root of layer i is
//! absorbed a point z_i is drawn, the prover publishes y_i = g_i(z_i), and the next layer is built from the layer and its quotient,
//!   g_{i-1} = fold_{alpha_i}(g_i) + alpha_i^{2^a} fold_{alpha_i}((g_i - y_i) / (X - z_i)) + contrib_{i-1}.
//! Both terms are needed: the quotient alone would bound deg g_i only by n_i instead of n_i - 1, and the slack would grow from layer
//! to layer; with the raw term the test certifies deg g_i < n_i, and the quotient then gives g_i(z_i) = y_i.  The coefficients are the
//! powers 1, alpha, ..., alpha^{2^{a+1}-1} of one challenge.
//! The y_i are part of the digest.  A later epoch that reuses layer i and recomputes the layers below has to use the same y_i, so its
//! new layers are tied to the one codeword near the committed word that takes the value y_i at z_i (the out-of-domain technique of
//! DEEP-FRI, with the sample kept in the digest).
use crate::gf::{self, E};
use crate::merkle::{self, Transcript, Tree, H};
use crate::ntt;

/// Attack model: where a cheating prover (one whose last layer is not of low degree) interpolates its final polynomial.  Default: the
/// positions 1 mod 2^rho.  With this switch: the systematic positions.  With query positions shared between the merge proof and the
/// chain audit the second choice is the stronger attacker: at systematic positions an ambiguous table word agrees with both of its
/// codewords (except in the victim's slot), so both arguments pass when every position drawn is a multiple of 2^rho.
pub static CHEAT_AT_SLOTS: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
#[derive(Clone, Copy, Debug)]
pub struct Params { pub rho: usize, pub a: usize, pub j0: usize, pub g: usize, pub q: usize, pub b: usize }
impl Params {
    pub fn j(&self, i: usize) -> usize { self.j0 + self.a * i }
    pub fn dlog(&self, i: usize) -> usize { self.j(i) + self.rho }
    pub fn m(&self, i: usize) -> usize { 1 << (self.dlog(i) - self.a) }
    /// Conditions on the parameters that every verifier checks before anything else (a verifier with other parameters would index
    /// outside the tables of roots of unity and of fold coefficients): rate 2^-rho with rho >= 1; fold arity 2^a with 1 <= a <= 7;
    /// at least one level, one cell per slot and one query; and the largest evaluation domain, the one of level g - 1, has at
    /// most 2^32 points (the 2-power subgroup of the field).
    pub fn ok(&self) -> bool {
        (1..=7).contains(&self.a) && (1..=31).contains(&self.rho) && self.j0 <= 31 && (1..=32).contains(&self.g) && (1..=256).contains(&self.b) && (1..=65536).contains(&self.q)
            && self.j0 + self.a * (self.g - 1) + self.rho <= 32
    }
}
#[derive(Clone)]
pub struct Layer { pub evals: Vec<E>, pub tree: Tree }
/// Switch for attack studies and for reproducing the protocol as it was before layer pins existed.
pub static LAYER_PINS_OFF: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
pub fn layer_pins_on() -> bool { !LAYER_PINS_OFF.load(std::sync::atomic::Ordering::Relaxed) }
#[derive(Clone)]
pub struct Chain { pub top: usize, pub layers: Vec<Option<Layer>>, pub fin: Vec<E>, pub alphas: Vec<E>, pub xis: Vec<E>, pub end: Transcript, pub ok: bool,
                   /// layer pins: the points z_i and the published values y_i (zero where unused)
                   pub zs: Vec<E>, pub ys: Vec<E>,
                   /// per layer: transcript state before the layer is processed, and the folded input entering it
                   pub pre: Vec<Option<Transcript>>, pub hin: Vec<Option<Vec<E>>> }
pub type Opening = (Vec<E>, Vec<H>);

pub fn leaf_hash(c: &[E]) -> H { let mut r = Vec::with_capacity(c.len() * gf::DEG); for e in c { r.extend(e.0); } merkle::hash_row(&r) }

/// fold the 2^a values on the coset {x*zeta^k} to the value at x^{2^a}
pub fn fold_coset(vals: &[E], alpha: E, xinv: u64, a: usize) -> E {
    use std::sync::OnceLock;
    static TAB: OnceLock<Vec<(Vec<u64>, u64)>> = OnceLock::new(); // per arity: powers of zeta^{-1}, 1/2^a
    let tab = TAB.get_or_init(|| (0..8).map(|a| { let n = 1usize << a; let zi = gf::inv(gf::root(a)); let mut z = vec![1u64; n]; for k in 1..n { z[k] = gf::mul(z[k - 1], zi); } (z, gf::inv(n as u64)) }).collect());
    let n = 1usize << a; let (zpow, ninv) = (&tab[a].0, tab[a].1);
    let t = alpha.mulb(xinv); let mut tp = E::ONE; let mut acc = E::ZERO;
    for i in 0..n {
        let mut c = E::ZERO;
        for k in 0..n { c = c.add(vals[k].mulb(zpow[(i * k) % n])); }
        acc = acc.add(c.mulb(ninv).mul(tp)); tp = tp.mul(t);
    }
    acc
}
/// the values of (g - y) / (X - z) on the coset {x zeta^k}, in place; None if z lies on the coset
pub fn quot_coset(vals: &mut [E], x: u64, a: usize, z: E, y: E) -> Option<()> {
    let zeta = gf::root(a); let mut xk = x; let mut den = Vec::with_capacity(vals.len());
    for _ in 0..vals.len() { let d = E::b(xk).sub(z); if d.is_zero() { return None; } den.push(d); xk = gf::mul(xk, zeta); }
    gf::batch_inv(&mut den);
    for (v, d) in vals.iter_mut().zip(den.iter()) { *v = v.sub(y).mul(*d); }
    Some(())
}
/// alpha^{2^a}: the coefficient of the quotient term of a pinned layer
pub fn pin_coef(alpha: E, a: usize) -> E { alpha.pow(1u64 << a) }
/// Fold every coset of a layer.  `pin = (z, y)`: fold_alpha(g) + alpha^{2^a} fold_alpha((g - y)/(X - z)).
pub fn fold_all(v: &[E], alpha: E, dlog: usize, a: usize, pin: Option<(E, E)>) -> Vec<E> {
    let m = 1usize << (dlog - a); let w = gf::root(dlog); let wi = gf::inv(w); let blk = 512.min(m); let na = 1usize << a; let zeta = gf::root(a); let pc = pin_coef(alpha, a);
    let parts: Vec<Vec<E>> = crate::par::map(m / blk, |b| {
        let mut xinv = gf::pow(wi, (b * blk) as u64); let mut buf = vec![E::ZERO; na]; let mut qb = vec![E::ZERO; na]; let mut out = Vec::with_capacity(blk);
        let mut den: Vec<E> = Vec::new();
        if let Some((z, _)) = pin { let mut x = gf::pow(w, (b * blk) as u64); for _ in 0..blk { let mut xk = x; for _ in 0..na { den.push(E::b(xk).sub(z)); xk = gf::mul(xk, zeta); } x = gf::mul(x, w); } gf::batch_inv(&mut den); }
        for r in b * blk..(b + 1) * blk {
            for k in 0..na { buf[k] = v[r + k * m]; }
            let mut h = fold_coset(&buf, alpha, xinv, a);
            if let Some((_, y)) = pin { for k in 0..na { qb[k] = buf[k].sub(y).mul(den[(r - b * blk) * na + k]); } h = h.add(pc.mul(fold_coset(&qb, alpha, xinv, a))); }
            out.push(h); xinv = gf::mul(xinv, wi);
        }
        out });
    parts.into_iter().flatten().collect()
}
/// Value at z of the polynomial of degree < n = 2^{dlog - rho} whose values on the coset {w h : h^n = 1} (the domain points with index
/// 1 mod 2^rho) are those of `v`.  For a codeword every coset gives the same polynomial; the attack hooks leave this coset untouched.
pub fn eval_from_coset(v: &[E], dlog: usize, rho: usize, z: E) -> E {
    let n = 1usize << (dlog - rho); let w = gf::root(dlog); let wn = gf::root(dlog - rho); let u = z.mulb(gf::inv(w));      // f(z) = f'(z / w), f'(X) = f(w X)
    let blk = 1024.min(n);
    let parts: Vec<E> = crate::par::map(n / blk, |b| {
        let mut h = gf::pow(wn, (b * blk) as u64); let mut hs = Vec::with_capacity(blk); let mut den = Vec::with_capacity(blk);
        for _ in 0..blk { hs.push(h); den.push(u.sub(E::b(h))); h = gf::mul(h, wn); }
        gf::batch_inv(&mut den); let mut acc = E::ZERO;
        for t in 0..blk { acc = acc.add(v[((b * blk + t) << rho) + 1].mul(den[t]).mulb(hs[t])); }
        acc });
    let sum = parts.iter().fold(E::ZERO, |a, x| a.add(*x));
    sum.mul(u.pow(n as u64).sub(E::ONE)).mulb(gf::inv(n as u64))                                                      // L_t(u) = (h_t / n) (u^n - 1) / (u - h_t)
}
pub fn commit(p: &Params, top: usize, tr: Transcript, absorb: &dyn Fn(usize) -> H, contrib: &dyn Fn(usize, E) -> Option<Vec<E>>, cheat: bool) -> Chain {
    commit_from(p, top, tr, absorb, contrib, cheat, None, None, false)
}
/// What the attack hook `mix` returns for a layer: the word to commit and, optionally, other values for the prover to continue with
/// (the published pin is taken from them and the layers below are folded from them) in place of the layer's own values.
pub type Mixed = (Vec<E>, Option<Vec<E>>);
/// `reuse = (old chain, t)`: layers above t are taken from the old chain; only layers t..0 are recomputed.
/// `mix`: attack hook.  Called with (layer, xi, the layer's values); it may return another word to commit for this layer, while the
/// layers below keep following the given values.
/// `lp`: layer pins (see the module comment).
pub fn commit_from(p: &Params, top: usize, tr0: Transcript, absorb: &dyn Fn(usize) -> H, contrib: &dyn Fn(usize, E) -> Option<Vec<E>>, cheat: bool, reuse: Option<(Chain, usize)>,
                   mix: Option<&dyn Fn(usize, E, &[E]) -> Option<Mixed>>, lp: bool) -> Chain {
    let mut layers: Vec<Option<Layer>> = (0..=top).map(|_| None).collect();
    let (mut alphas, mut xis) = (vec![E::ZERO; top + 1], vec![E::ZERO; top + 1]); let (mut zs, mut ys) = (vec![E::ZERO; top + 1], vec![E::ZERO; top + 1]);
    let mut pre: Vec<Option<Transcript>> = vec![None; top + 1]; let mut hin: Vec<Option<Vec<E>>> = vec![None; top + 1];
    let mut cur: Option<Vec<E>> = None; let mut fin = Vec::new(); let mut ok = true; let mut tr = tr0; let mut first = top;
    if let Some((mut old, t)) = reuse {
        assert!(old.top == top && t < top);
        for i in t + 1..=top { layers[i] = old.layers[i].take(); alphas[i] = old.alphas[i]; xis[i] = old.xis[i]; zs[i] = old.zs[i]; ys[i] = old.ys[i]; pre[i] = old.pre[i].take(); hin[i] = old.hin[i].take(); }
        tr = old.pre[t].take().unwrap(); cur = old.hin[t].clone(); first = t;
    }
    for i in (0..=first).rev() {
        pre[i] = Some(tr.clone()); hin[i] = cur.clone();
        tr.absorb(&absorb(i)); let xi = tr.chal(); xis[i] = xi;
        let mut v = cur.take().unwrap_or_else(|| vec![E::ZERO; 1 << p.dlog(i)]);
        if let Some(c) = contrib(i, xi) { for (x, y) in v.iter_mut().zip(c.iter()) { *x = x.add(*y); } }
        if i > 0 {
            let m = p.m(i);
            let (word, follow): (Option<Vec<E>>, Option<Vec<E>>) = match mix.and_then(|f| f(i, xi, &v)) { Some((w, s)) => (Some(w), s), None => (None, None) };
            let w: &Vec<E> = word.as_ref().unwrap_or(&v);
            let leaves: Vec<H> = crate::par::map(m, |r| { let c: Vec<E> = (0..(1 << p.a)).map(|k| w[r + k * m]).collect(); leaf_hash(&c) });
            let tree = Tree::build(leaves); tr.absorb(&tree.root()); crate::par::count(v.len() * gf::DEG);
            let base: &Vec<E> = follow.as_ref().unwrap_or(&v);
            let pin = if lp { let z = tr.chal(); let y = eval_from_coset(base, p.dlog(i), p.rho, z); tr.absorb_e(&[y]); zs[i] = z; ys[i] = y; Some((z, y)) } else { None };
            let alpha = tr.chal(); alphas[i] = alpha;
            cur = Some(fold_all(base, alpha, p.dlog(i), p.a, pin));
            layers[i] = Some(Layer { evals: word.unwrap_or(v), tree });
        } else {
            let co = ntt::intt_e(&v); let n = 1usize << p.j(0);
            fin = co[..n].to_vec();
            if co[n..].iter().any(|e| !e.is_zero()) {
                ok = false;
                if cheat {
                    if CHEAT_AT_SLOTS.load(std::sync::atomic::Ordering::Relaxed) {
                        // the final polynomial through the systematic positions (the slot points): a path passes the last check
                        // exactly when its position in layer 0 is a multiple of 2^rho
                        let sub: Vec<E> = (0..n).map(|t| v[t << p.rho]).collect(); fin = ntt::intt_e(&sub);
                    } else {
                        let sub: Vec<E> = (0..n).map(|t| v[(t << p.rho) + 1]).collect(); let g = gf::root(p.dlog(0));
                        let cs: Vec<Vec<u64>> = ntt::split(&sub).iter().map(|c| ntt::coset_interp(c, g)).collect(); fin = ntt::join(&cs);
                    }
                }
            }
            tr.absorb_e(&fin);
        }
    }
    Chain { top, layers, fin, alphas, xis, end: tr, ok, zs, ys, pre, hin }
}
impl Chain {
    pub fn roots(&self) -> Vec<H> { self.layers.iter().map(|l| l.as_ref().map(|x| x.tree.root()).unwrap_or([0u8; 32])).collect() }
    /// openings for a path that starts in layer `start` at domain index `idx`
    pub fn open(&self, p: &Params, start: usize, mut idx: usize) -> Vec<Opening> {
        let mut out = Vec::new();
        for i in (1..=start).rev() {
            let l = self.layers[i].as_ref().unwrap(); let m = p.m(i); let r = idx % m;
            out.push(((0..(1 << p.a)).map(|k| l.evals[r + k * m]).collect(), l.tree.open(r))); idx = r;
        }
        out
    }
}
/// Replay the Fiat-Shamir transcript from public data.  `lpins`: the published layer pins y_i (None: a chain without layer pins).
/// Returns (alphas, xis, the pin points z_i, the final transcript state).
pub fn replay(top: usize, mut tr: Transcript, absorb: &dyn Fn(usize) -> H, groots: &[H], fin: &[E], lpins: Option<&[E]>) -> (Vec<E>, Vec<E>, Vec<E>, Transcript) {
    let (mut alphas, mut xis, mut zs) = (vec![E::ZERO; top + 1], vec![E::ZERO; top + 1], vec![E::ZERO; top + 1]);
    for i in (0..=top).rev() {
        tr.absorb(&absorb(i)); xis[i] = tr.chal();
        if i > 0 { tr.absorb(&groots[i]); if let Some(ys) = lpins { zs[i] = tr.chal(); tr.absorb_e(&[ys[i]]); } alphas[i] = tr.chal(); } else { tr.absorb_e(fin); }
    }
    (alphas, xis, zs, tr)
}
/// Verify one fold path. If `check_first`, the opened value at `idx` in layer `start` must equal contrib(start, idx).
/// `lp = (zs, ys)`: layer pins; an opened coset contributes fold(g) + alpha^{2^a} fold((g - y_i)/(X - z_i)).
pub fn verify_path(p: &Params, start: usize, mut idx: usize, check_first: bool, groots: &[H], alphas: &[E], fin: &[E],
                   ops: &[Opening], lp: Option<(&[E], &[E])>, contrib_at: &mut dyn FnMut(usize, usize) -> Option<E>) -> bool {
    if ops.len() != start || fin.len() != (1 << p.j(0)) || !gf::canon_e(fin) { return false; }
    let mut h = E::ZERO; let mut first = true;
    for (n, i) in (1..=start).rev().enumerate() {
        let (coset, path) = &ops[n]; let m = p.m(i);
        if coset.len() != (1 << p.a) || idx >= (m << p.a) || !gf::canon_e(coset) { return false; }
        let (r, k) = (idx % m, idx / m);
        if !merkle::verify(&groots[i], r, leaf_hash(coset), path, p.dlog(i) - p.a) { return false; }
        if !first || check_first {
            let c = match contrib_at(i, idx) { Some(c) => c, None => return false };
            if coset[k] != h.add(c) { return false; }
        }
        first = false;
        let xr = gf::pow(gf::root(p.dlog(i)), r as u64);
        h = match lp {
            Some((zs, ys)) => { let mut qv = coset.clone(); if quot_coset(&mut qv, xr, p.a, zs[i], ys[i]).is_none() { return false; } let xi = gf::inv(xr);
                                fold_coset(coset, alphas[i], xi, p.a).add(pin_coef(alphas[i], p.a).mul(fold_coset(&qv, alphas[i], xi, p.a))) }
            None => fold_coset(coset, alphas[i], gf::inv(xr), p.a),
        };
        idx = r;
    }
    if start == 0 && !check_first { return false; }
    let c = match contrib_at(0, idx) { Some(c) => c, None => return false };
    let y = E::b(gf::pow(gf::root(p.dlog(0)), idx as u64));
    ntt::eval_e_at(fin, y) == h.add(c)
}
