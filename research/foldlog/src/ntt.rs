//! Radix-2 NTT over Goldilocks (natural order in, natural order out).
use crate::gf::{self, E};

fn bitrev(v: &mut [u64]) {
    let n = v.len(); let lg = n.trailing_zeros();
    if lg == 0 { return; }
    for i in 0..n { let j = (i as u64).reverse_bits() >> (64 - lg); if (i as u64) < j { v.swap(i, j as usize); } }
}
fn core(v: &mut [u64], w: u64) {
    let n = v.len(); bitrev(v);
    let lg = n.trailing_zeros() as usize;
    let mut roots = vec![1u64; n / 2 + 1];
    for i in 1..n / 2 { roots[i] = gf::mul(roots[i - 1], w); }
    let mut len = 2;
    for _ in 0..lg {
        let step = n / len;
        for s in (0..n).step_by(len) {
            for k in 0..len / 2 {
                let t = gf::mul(v[s + k + len / 2], roots[k * step]);
                let u = v[s + k];
                v[s + k] = gf::add(u, t); v[s + k + len / 2] = gf::sub(u, t);
            }
        }
        len *= 2;
    }
}
/// coefficients -> evaluations on the subgroup of order n
pub fn ntt(v: &mut [u64]) { let k = v.len().trailing_zeros() as usize; core(v, gf::root(k)); }
/// evaluations -> coefficients
pub fn intt(v: &mut [u64]) {
    let k = v.len().trailing_zeros() as usize; core(v, gf::inv(gf::root(k)));
    let ni = gf::inv(v.len() as u64); for x in v.iter_mut() { *x = gf::mul(*x, ni); }
}
/// coefficients (len n) -> evaluations on subgroup of order m >= n
pub fn lde(coef: &[u64], m: usize) -> Vec<u64> { let mut v = coef.to_vec(); v.resize(m, 0); ntt(&mut v); v }
/// coefficients -> evaluations on coset g*H, |H| = m
pub fn coset_eval(coef: &[u64], m: usize, g: u64) -> Vec<u64> {
    let mut v = coef.to_vec(); v.resize(m, 0);
    let mut s = 1u64; for x in v.iter_mut() { *x = gf::mul(*x, s); s = gf::mul(s, g); }
    ntt(&mut v); v
}
/// evaluations on coset g*H -> coefficients
pub fn coset_interp(ev: &[u64], g: u64) -> Vec<u64> {
    let mut v = ev.to_vec(); intt(&mut v);
    let gi = gf::inv(g); let mut s = 1u64;
    for x in v.iter_mut() { *x = gf::mul(*x, s); s = gf::mul(s, gi); }
    v
}
pub fn split(v: &[E]) -> Vec<Vec<u64>> { (0..gf::DEG).map(|d| v.iter().map(|e| e.0[d]).collect()).collect() }
pub fn join(c: &[Vec<u64>]) -> Vec<E> { (0..c[0].len()).map(|i| { let mut a = [0u64; gf::DEG]; for d in 0..gf::DEG { a[d] = c[d][i]; } E(a) }).collect() }
pub fn intt_e(v: &[E]) -> Vec<E> { let mut c = split(v); for x in c.iter_mut() { intt(x); } join(&c) }
/// Horner evaluation of base-field coefficients at an extension point
pub fn eval_at(coef: &[u64], z: E) -> E { let mut r = E::ZERO; for c in coef.iter().rev() { r = r.mul(z).add(E::b(*c)); } r }
pub fn eval_e_at(coef: &[E], z: E) -> E { let mut r = E::ZERO; for c in coef.iter().rev() { r = r.mul(z).add(*c); } r }
