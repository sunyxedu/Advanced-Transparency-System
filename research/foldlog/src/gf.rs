//! Goldilocks field F_p, p = 2^64 - 2^32 + 1, and its quadratic extension F_p[X]/(X^2 - 7).
pub const P: u64 = 0xFFFF_FFFF_0000_0001;
const EPS: u64 = 0xFFFF_FFFF; // 2^32 - 1 = 2^64 mod p

#[inline] pub fn add(a: u64, b: u64) -> u64 {
    let (s, c) = a.overflowing_add(b);
    let (mut r, c2) = s.overflowing_add(if c { EPS } else { 0 });
    if c2 { r = r.wrapping_add(EPS); }
    if r >= P { r - P } else { r }
}
#[inline] pub fn sub(a: u64, b: u64) -> u64 {
    let (d, bo) = a.overflowing_sub(b);
    if bo { d.wrapping_sub(EPS) } else { d }
}
#[inline] pub fn neg(a: u64) -> u64 { if a == 0 { 0 } else { P - a } }
#[inline] fn reduce128(x: u128) -> u64 {
    let lo = x as u64; let hi = (x >> 64) as u64;
    let hh = hi >> 32; let hl = hi & EPS;
    let (mut t, bo) = lo.overflowing_sub(hh);
    if bo { t = t.wrapping_sub(EPS); }
    let m = hl * EPS;
    let (mut r, c) = t.overflowing_add(m);
    if c { r = r.wrapping_add(EPS); }
    if r >= P { r - P } else { r }
}
#[inline] pub fn mul(a: u64, b: u64) -> u64 { reduce128((a as u128) * (b as u128)) }
pub fn pow(mut b: u64, mut e: u64) -> u64 {
    let mut r = 1u64;
    while e > 0 { if e & 1 == 1 { r = mul(r, b); } b = mul(b, b); e >>= 1; }
    r
}
pub fn inv(a: u64) -> u64 { assert!(a != 0); pow(a, P - 2) }
/// primitive 2^k-th root of unity, k <= 32
pub fn root(k: usize) -> u64 {
    static R: std::sync::OnceLock<[u64; 33]> = std::sync::OnceLock::new();
    R.get_or_init(|| { let mut r = [0u64; 33]; r[32] = pow(7, (P - 1) >> 32); for i in (0..32).rev() { r[i] = mul(r[i + 1], r[i + 1]); } r })[k]
}
pub fn from_bytes8(b: &[u8]) -> u64 {
    let mut x = [0u8; 8]; x.copy_from_slice(&b[..8]);
    let v = u64::from_le_bytes(x); if v >= P { v - P } else { v }
}

/// Extension field K = F_p[X]/(X^DEG - NR): DEG = 2 with NR = 7, or DEG = 3 with NR = 2 (2 is not a cube mod p).
pub const DEG: usize = 3;
pub const NR: u64 = if DEG == 2 { 7 } else { 2 };
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct E(pub [u64; DEG]);
impl Default for E { fn default() -> Self { E::ZERO } }
impl E {
    pub const ZERO: E = E([0; DEG]);
    pub const ONE: E = { let mut a = [0; DEG]; a[0] = 1; E(a) };
    #[inline] pub fn b(x: u64) -> E { let mut a = [0; DEG]; a[0] = x; E(a) }
    #[inline] pub fn unit(d: usize) -> E { let mut a = [0; DEG]; a[d] = 1; E(a) }
    #[inline] pub fn from_slice(v: &[u64]) -> E { let mut a = [0; DEG]; a.copy_from_slice(&v[..DEG]); E(a) }
    #[inline] pub fn add(self, o: E) -> E { let mut r = self.0; for d in 0..DEG { r[d] = add(r[d], o.0[d]); } E(r) }
    #[inline] pub fn sub(self, o: E) -> E { let mut r = self.0; for d in 0..DEG { r[d] = sub(r[d], o.0[d]); } E(r) }
    #[inline] pub fn mul(self, o: E) -> E {
        let (a, b) = (&self.0, &o.0); let mut r = [0u64; DEG];
        for i in 0..DEG { for j in 0..DEG { let t = mul(a[i], b[j]); if i + j < DEG { r[i + j] = add(r[i + j], t); } else { r[i + j - DEG] = add(r[i + j - DEG], mul(NR, t)); } } }
        E(r)
    }
    #[inline] pub fn mulb(self, s: u64) -> E { let mut r = self.0; for d in 0..DEG { r[d] = mul(r[d], s); } E(r) }
    pub fn inv(self) -> E {
        let a = &self.0;
        if DEG == 2 {
            let ni = inv(sub(mul(a[0], a[0]), mul(NR, mul(a[1], a[1])))); let mut r = [0u64; DEG]; r[0] = mul(a[0], ni); r[1] = mul(neg(a[1]), ni); E(r)
        } else {
            let (a0, a1, a2) = (a[0], a[1], a[DEG - 1]);
            let t0 = sub(mul(a0, a0), mul(NR, mul(a1, a2))); let t1 = sub(mul(NR, mul(a2, a2)), mul(a0, a1)); let t2 = sub(mul(a1, a1), mul(a0, a2));
            let ni = inv(add(mul(a0, t0), mul(NR, add(mul(a2, t1), mul(a1, t2)))));
            let mut r = [0u64; DEG]; r[0] = mul(t0, ni); r[1] = mul(t1, ni); r[DEG - 1] = mul(t2, ni); E(r)
        }
    }
    pub fn pow(self, mut e: u64) -> E {
        let mut r = E::ONE; let mut b = self;
        while e > 0 { if e & 1 == 1 { r = r.mul(b); } b = b.mul(b); e >>= 1; }
        r
    }
    pub fn is_zero(self) -> bool { self.0.iter().all(|x| *x == 0) }
}
/// Every field element on the wire must be the canonical integer in [0, p): a second 64-bit encoding of the same element (v + p for
/// v < 2^32 - 1) would pass all arithmetic checks but not word-level comparisons such as the occupancy and label tests of a reader.
pub fn canon(v: &[u64]) -> bool { v.iter().all(|x| *x < P) }
pub fn canon_e(v: &[E]) -> bool { v.iter().all(|e| e.0.iter().all(|x| *x < P)) }
pub fn batch_inv(v: &mut [E]) {
    let n = v.len(); if n == 0 { return; }
    let mut pre = vec![E::ONE; n]; let mut acc = E::ONE;
    for i in 0..n { pre[i] = acc; if !v[i].is_zero() { acc = acc.mul(v[i]); } }
    let mut ia = acc.inv();
    for i in (0..n).rev() { if !v[i].is_zero() { let t = v[i]; v[i] = ia.mul(pre[i]); ia = ia.mul(t); } }
}
